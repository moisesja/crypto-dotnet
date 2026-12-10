using System.Collections.Concurrent;
using System.Reflection;
using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #122. <see cref="Monitor.Enter(object)"/> is interruptible: a thread interrupted while it
/// waits for a lock gets <see cref="ThreadInterruptedException"/> before the lock is taken. Where
/// the lock body wipes secret material or takes a terminal state, a plain <c>lock</c> let the
/// interrupt skip both. Each test has another thread hold the object's lock, interrupts the thread
/// that is waiting to wipe, and checks that the interrupt did not end the wait, that the wipe and
/// the terminal state happened once the lock was free, and that the interrupt was still pending
/// on the thread afterwards.
/// </summary>
/// <remarks>
/// Regressions fail rather than hang (L15): every thread is a background thread, every wait is
/// bounded, the lock holder is released in a <c>finally</c>, and faults are captured and asserted
/// on the test thread.
/// </remarks>
public class InterruptSafeWipeTests
{
    private static readonly TimeSpan Bound = TimeSpan.FromSeconds(15);

    // How long a lock holder keeps the lock before giving up. Longer than any wait a test makes
    // while the lock is held, so a call that blocks on the lock fails its bounded join first. A
    // holder that does give up fails the test: once it has released the lock on its own, a call
    // that finishes proves nothing (PR #124 review P2-2).
    private static readonly TimeSpan HolderBound = TimeSpan.FromSeconds(60);
    private const string HolderGaveUp =
        "the lock holder's own deadline lapsed, so it released the lock before the test did";
    private static readonly byte[] Payload = "payload"u8.ToArray();

    // How long a call has to stay blocked after the interrupt to count as still waiting. Before
    // #122 the interrupted call returned at once, well inside this.
    private static readonly TimeSpan StillWaiting = TimeSpan.FromMilliseconds(500);

    public enum Timing
    {
        /// <summary>The thread is interrupted while it waits for the lock.</summary>
        WhileWaiting,

        /// <summary>
        /// The thread is interrupted while it waits, and again each time it is waiting once more:
        /// a call that survives only the first interrupt still skips its wipe.
        /// </summary>
        Repeatedly,

        /// <summary>
        /// An interrupt is already pending when the call starts: how a re-raised interrupt reaches
        /// the next wipe, for example the next pair in a store's disposal loop.
        /// </summary>
        AlreadyPending,
    }

    public static TheoryData<Timing> AllTimings() => new(Enum.GetValues<Timing>());

    public static TheoryData<string, Timing> MaterialDisposalsAndTimings()
    {
        var data = new TheoryData<string, Timing>();
        foreach (var member in new[] { nameof(TransferableKeyMaterial.Dispose), nameof(TransferableKeyMaterial.Discard) })
        foreach (var timing in Enum.GetValues<Timing>())
            data.Add(member, timing);
        return data;
    }

    // ---------------------------------------------------------- KeyPair

    [Theory]
    [MemberData(nameof(AllTimings))]
    public void KeyPairDispose_Interrupted_WhileABorrowHoldsTheLock_StillWipesTheKey(Timing timing)
    {
        var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var expected = pair.PrivateKey;
        byte[]? borrowed = null;

        try
        {
            var disposer = RunInterruptedWhileHeld(
                whileHeld => borrowed = pair.WithPrivateKey(privateKey =>
                {
                    whileHeld();
                    return privateKey.ToArray();
                }),
                pair.Dispose,
                timing);

            disposer.Fault.Should().BeNull("an interrupt must not make Dispose throw");
            disposer.InterruptPendingAfterwards.Should().BeTrue("the interrupt is delayed, not swallowed");
            BackingArray(pair, "_privateKey").Should().OnlyContain(b => b == 0, "Dispose wiped the private key");
            BackingArray(pair, "_publicKey").Should().OnlyContain(b => b == 0, "Dispose wiped the public key");
            CapableStoreTestSupport.ShouldBeWiped(pair, "Dispose reached its terminal state");
            borrowed.Should().Equal(expected, "the borrow in progress still read the intact key");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
            if (borrowed is not null)
                CryptographicOperations.ZeroMemory(borrowed);
        }
    }

    // ---------------------------------------------------------- TransferableKeyMaterial

    [Theory]
    [MemberData(nameof(MaterialDisposalsAndTimings))]
    public void MaterialDisposal_Interrupted_WhileAnotherThreadHoldsTheLock_StillLatchesAndWipes(string member, Timing timing)
    {
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(source);
        var gate = GateOf(material);
        Action dispose = member == nameof(TransferableKeyMaterial.Dispose) ? material.Dispose : material.Discard;

        var disposer = RunInterruptedWhileHeld(
            whileHeld =>
            {
                lock (gate)
                    whileHeld();
            },
            dispose,
            timing);

        disposer.Fault.Should().BeNull($"{member} is documented as non-throwing, interrupt or not");
        disposer.InterruptPendingAfterwards.Should().BeTrue("the interrupt is delayed, not swallowed");
        material.IsConsumed.Should().BeTrue($"{member} reached its terminal state");
        BackingArray(material, "_privateKey").Should().OnlyContain(b => b == 0, $"{member} wiped the private key");
        BackingArray(material, "_publicKey").Should().OnlyContain(b => b == 0, $"{member} wiped the public key");
        material.Invoking(m => m.KeyType).Should().Throw<ObjectDisposedException>();
        material.Invoking(m => m.Consume((_, _, _) => 0)).Should().ThrowExactly<ObjectDisposedException>(
            "disposed material refuses a read as disposed, not as a read in progress");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ConsumeCleanup_Interrupted_WhileAnotherThreadHoldsTheLock_StillLatchesAndWipes(bool readerThrows)
    {
        // The issue's Consume case: an interrupt here used to leave _reading set and _consumed
        // clear with the secret unwiped, so a later Consume threw "re-entered" and Dispose deferred
        // its wipe to a cleanup that would never run.
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var expected = source.PrivateKey;
        var material = TransferableKeyMaterial.FromKeyPair(source);
        var gate = GateOf(material);
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        using var readerReturning = new ManualResetEventSlim();
        Exception? holderFault = null;
        var holderTimedOut = false;
        Thread? holder = null;
        byte[]? readCopy = null;
        var result = 0;

        var consumer = new Worker(() => result = material.Consume((_, _, privateKey) =>
        {
            readCopy = privateKey.ToArray();

            // The reader runs with the material's lock released, so another thread can take it
            // now; Consume's cleanup then has to wait for it.
            holder = new Thread(() =>
            {
                try
                {
                    lock (gate)
                    {
                        held.Set();
                        holderTimedOut = !release.Wait(HolderBound);
                    }
                }
                catch (Exception ex)
                {
                    holderFault = ex;
                }
            }) { IsBackground = true };
            holder.Start();
            held.Wait(Bound);
            readerReturning.Set();
            if (readerThrows)
                throw new ReaderFault();
            return 42;
        }));

        try
        {
            try
            {
                consumer.Start();
                readerReturning.Wait(Bound).Should().BeTrue("the reader must run");
                held.IsSet.Should().BeTrue("another thread must hold the material's lock");
                WaitUntilBlocked(consumer.Thread).Should().BeTrue("Consume's cleanup must wait for the lock");
                consumer.Thread.Interrupt();
                consumer.Thread.Join(StillWaiting).Should().BeFalse(
                    "an interrupt must not end the cleanup's wait: it would skip the latch and the wipe");
            }
            finally
            {
                release.Set();
            }

            consumer.Thread.Join(Bound).Should().BeTrue("Consume must finish once the lock is free");
            holder!.Join(Bound).Should().BeTrue();
            holderFault.Should().BeNull();
            holderTimedOut.Should().BeFalse(HolderGaveUp);

            if (readerThrows)
                consumer.Fault.Should().BeOfType<ReaderFault>("the reader's own exception propagates, not the interrupt");
            else
            {
                consumer.Fault.Should().BeNull("an interrupt in the cleanup must not replace the reader's result");
                result.Should().Be(42);
            }

            consumer.InterruptPendingAfterwards.Should().BeTrue("the interrupt is delayed, not swallowed");
            readCopy.Should().Equal(expected, "the reader read the intact key");
            material.IsConsumed.Should().BeTrue("the read reached its terminal state");
            material.ReadCount.Should().Be(1);
            BackingArray(material, "_privateKey").Should().OnlyContain(b => b == 0, "the cleanup wiped the private key");
            BackingArray(material, "_publicKey").Should().OnlyContain(b => b == 0, "the cleanup wiped the public key");

            var secondReaderRan = false;
            material.Invoking(m => m.Consume((_, _, _) => secondReaderRan = true)).Should().ThrowExactly<ObjectDisposedException>(
                "a finished read leaves the material consumed, not stuck with a read in progress");
            secondReaderRan.Should().BeFalse();
            material.Invoking(m => m.Dispose()).Should().NotThrow("Dispose after a finished read is a no-op");
            material.ReadCount.Should().Be(1, "the material was read once");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
            if (readCopy is not null)
                CryptographicOperations.ZeroMemory(readCopy);
        }
    }

    [Fact]
    public void ConsumeClaim_Interrupted_LeavesTheMaterialUnreadAndUsable()
    {
        // The claim at the start of Consume stays interruptible: nothing has been read or changed
        // yet, so the documented outcome is ThreadInterruptedException and material the caller can
        // still import.
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var material = TransferableKeyMaterial.FromKeyPair(source);
        var gate = GateOf(material);
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        Exception? holderFault = null;
        var holderTimedOut = false;
        var readerRan = false;

        var holder = new Thread(() =>
        {
            try
            {
                lock (gate)
                {
                    held.Set();
                    holderTimedOut = !release.Wait(HolderBound);
                }
            }
            catch (Exception ex)
            {
                holderFault = ex;
            }
        }) { IsBackground = true };
        var consumer = new Worker(() => material.Consume((_, _, _) => readerRan = true));

        try
        {
            holder.Start();
            held.Wait(Bound).Should().BeTrue("the holder must take the material's lock");
            consumer.Start();
            WaitUntilBlocked(consumer.Thread).Should().BeTrue("the claim must wait for the lock");
            consumer.Thread.Interrupt();
            consumer.Thread.Join(Bound).Should().BeTrue("an interrupt ends the wait to claim the read");
        }
        finally
        {
            release.Set();
        }

        holder.Join(Bound).Should().BeTrue();
        holderFault.Should().BeNull();
        holderTimedOut.Should().BeFalse(HolderGaveUp);
        consumer.Fault.Should().BeOfType<ThreadInterruptedException>();
        readerRan.Should().BeFalse("the reader never ran");
        material.IsConsumed.Should().BeFalse("the material is still the caller's");
        material.ReadCount.Should().Be(0);
        material.Consume((_, _, privateKey) => privateKey.Length).Should().Be(32, "the caller can still use it once");
    }

    // ---------------------------------------------------------- the reference store's backend

    [Fact]
    public async Task BackendDispose_Interrupted_WhileAnOperationHoldsItsLock_StillWipesEveryKey()
    {
        var copies = new List<KeyPair>();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copies.Add,
        };
        await store.SeedAsync("a", KeyType.Ed25519);
        await store.SeedAsync("b", KeyType.P256);

        var disposer = RunInterruptedWhileHeld(
            whileHeld =>
            {
                lock (backend.Gate)
                    whileHeld();
            },
            backend.Dispose,
            Timing.WhileWaiting);

        disposer.Fault.Should().BeNull("an interrupt must not make Dispose throw");
        disposer.InterruptPendingAfterwards.Should().BeTrue("the interrupt is delayed, not swallowed");
        backend.Disposed.Should().BeTrue("Dispose reached its terminal state");
        backend.Keys.Should().BeEmpty();
        copies.Should().HaveCount(2);
        foreach (var stored in copies)
            CapableStoreTestSupport.ShouldBeWiped(stored, "disposing the backend wipes every stored key");
    }

    [Fact]
    public async Task StoreDispose_OfAnOwnedBackend_Interrupted_WhileAnOperationHoldsTheLock_StillWipesTheStoredKey()
    {
        // The store marks itself disposed before it waits to dispose the backend it owns. Before
        // #122 an interrupt in that wait left the backend undisposed for good: the backend is
        // private to the store, and a second Dispose returns early.
        var copies = new List<KeyPair>();
        using var blocking = new ManualResetEventSlim();
        Action? whileHeldInGenerator = null;
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copy =>
            {
                copies.Add(copy);
                if (blocking.IsSet)
                    whileHeldInGenerator!();
            },
        };
        await store.SeedAsync("a", KeyType.Ed25519);
        Exception? operationFault = null;

        var disposer = RunInterruptedWhileHeld(
            whileHeld =>
            {
                // A second generate holds the backend lock while it runs the injected generator.
                whileHeldInGenerator = whileHeld;
                blocking.Set();
                try
                {
                    store.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "b", KeyType.Ed25519))
                        .GetAwaiter().GetResult();
                }
                catch (Exception ex)
                {
                    operationFault = ex;
                }
            },
            store.Dispose,
            Timing.WhileWaiting);

        disposer.Fault.Should().BeNull("an interrupt must not make Dispose throw");
        disposer.InterruptPendingAfterwards.Should().BeTrue("the interrupt is delayed, not swallowed");
        copies.Should().HaveCount(2);
        CapableStoreTestSupport.ShouldBeWiped(copies[0], "disposing the store disposes the backend it owns, wiping its keys");
        operationFault.Should().BeOfType<ObjectDisposedException>("the store was disposed while the generator ran");
        CapableStoreTestSupport.ShouldBeWiped(copies[1], "the generate that was refused wiped its copy");
    }

    [Fact]
    public async Task RequestDelete_Interrupted_WhileAnotherThreadHoldsTheStoredPairsLock_WipesItAndRecordsTheDelete()
    {
        // Delete wipes through KeyPair.Dispose. Only a pair the legacy import stored is reachable
        // by another thread, which can then hold its lock. Before #122 the interrupt removed the
        // key without wiping it and wrote no receipt, so a retry reported Deleted: false.
        var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var store = CapableStoreTestSupport.NewStore();
        await store.ImportAsync("k", pair);
        var instanceId = (await store.GetInfoAsync("k"))!.InstanceId!.Value;
        var operationId = CapableStoreTestSupport.NewOperationId();
        KeyDeleteResult? result = null;

        var deleter = RunInterruptedWhileHeld(
            whileHeld => pair.WithPrivateKey(_ =>
            {
                whileHeld();
                return 0;
            }),
            () => result = store.DeleteAsync(new KeyDeleteRequest(operationId, "k", instanceId)).GetAwaiter().GetResult(),
            Timing.WhileWaiting);

        deleter.Fault.Should().BeNull("an interrupt while the delete wipes the key must not stop it");
        deleter.InterruptPendingAfterwards.Should().BeTrue("the interrupt is delayed, not swallowed");
        result.Should().Be(new KeyDeleteResult(Deleted: true, Replayed: false));
        CapableStoreTestSupport.ShouldBeWiped(pair, "delete destroys the key material");
        var receipt = await store.GetMutationOutcomeAsync(KeyMutationKind.Delete, operationId);
        receipt.Should().BeOfType<KeyDeletionOutcome>().Which.Deleted.Should().BeTrue("the delete was recorded");
        (await store.DeleteAsync(new KeyDeleteRequest(operationId, "k", instanceId)))
            .Should().Be(new KeyDeleteResult(Deleted: true, Replayed: true), "a retry replays the recorded delete");
    }

    // ---------------------------------------------------------- the legacy InMemoryKeyStore

    [Fact]
    public async Task LegacyStoreDispose_TakesNoneOfItsDictionarysLocks_SoAPendingInterruptCannotStopTheWipe()
    {
        // The legacy store keeps its keys in a ConcurrentDictionary. A wait for one of its internal
        // locks can be ended by an interrupt, and Dispose used to take them (Keys, TryRemove)
        // after marking the store disposed, so an interrupt left every key unwiped for good. Here
        // another thread holds all of them and an interrupt is already pending.
        var generator = new RecordingKeyGenerator();
        var store = new InMemoryKeyStore(generator, CapableStoreTestSupport.CryptoProvider);
        await store.GenerateAsync("a", KeyType.Ed25519);
        await store.GenerateAsync("b", KeyType.P256);
        var locks = DictionaryLocksOf(store);
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        Exception? holderFault = null;
        var holderTimedOut = false;
        var holder = new Thread(() =>
        {
            var taken = 0;
            try
            {
                foreach (var gate in locks)
                {
                    Monitor.Enter(gate);
                    taken++;
                }

                held.Set();
                holderTimedOut = !release.Wait(HolderBound);
            }
            catch (Exception ex)
            {
                holderFault = ex;
            }
            finally
            {
                for (var i = taken - 1; i >= 0; i--)
                    Monitor.Exit(locks[i]);
            }
        }) { IsBackground = true };
        var disposer = new Worker(store.Dispose, interruptFirst: true);

        try
        {
            holder.Start();
            held.Wait(Bound).Should().BeTrue("the holder must take every lock of the store's dictionary");
            disposer.Start();
            disposer.Thread.Join(Bound).Should().BeTrue("Dispose must not wait for the dictionary's locks");
        }
        finally
        {
            release.Set();
        }

        holder.Join(Bound).Should().BeTrue();
        holderFault.Should().BeNull();
        holderTimedOut.Should().BeFalse(HolderGaveUp);
        disposer.Fault.Should().BeNull("a pending interrupt must not make Dispose throw");
        disposer.InterruptPendingAfterwards.Should().BeTrue("the interrupt is left pending");
        generator.Returned.Should().HaveCount(2);
        foreach (var stored in generator.Returned)
            CapableStoreTestSupport.ShouldBeWiped(stored, "disposing the store wipes every stored key");
    }

    [Fact]
    public async Task LegacyStoreDispose_ReleasesItsKeyPairs_EvenWhileASignerKeepsTheStoreAlive()
    {
        // PR #124 review P2-1. A signer the store created references the store, so a signer that
        // outlives the store keeps the store reachable. Dispose must release the store's
        // references to its key pairs, not only wipe them; the first #122 revision left every
        // entry in the dictionary, and 64 of 64 pairs survived a full collection. Here the signer
        // is the only thing that keeps the disposed store alive.
        const int count = 64;
        var (signer, store, pairs) = await ImportPairsCreateASignerAndDispose(count);

        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);

        store.IsAlive.Should().BeTrue("the signer keeps the disposed store reachable");
        pairs.Count(pair => pair.IsAlive).Should().Be(0, "a disposed store keeps none of its key pairs reachable");

        // Members that race Dispose read the dictionary the store holds afterwards, so it must be a
        // usable empty one, not the original and not null.
        var held = DictionaryOf((InMemoryKeyStore)store.Target!);
        held.Should().NotBeNull("a call racing Dispose reads this dictionary");
        held.Should().BeEmpty("Dispose detached the dictionary that held the pairs");
        GC.KeepAlive(signer);
    }

    // Not inlined, so no local of the test method can keep the store or a pair reachable.
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static async Task<(ISigner Signer, WeakReference Store, WeakReference[] Pairs)> ImportPairsCreateASignerAndDispose(int count)
    {
        var store = new InMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
        var pairs = new WeakReference[count];
        for (var i = 0; i < count; i++)
            pairs[i] = await ImportOne(store, $"k{i}");
        var signer = await store.CreateSignerAsync("k0");
        store.Dispose();
        return (signer, new WeakReference(store), pairs);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static async Task<WeakReference> ImportOne(InMemoryKeyStore store, string alias)
    {
        var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        await store.ImportAsync(alias, pair);
        return new WeakReference(pair);
    }

    [Fact]
    public void LegacyStoreGenerate_InterruptedWhileWaitingForItsDictionary_WipesTheGeneratedPair()
    {
        // The pair the generator made is the call's to wipe until the dictionary holds it. An
        // interrupt that ends the wait for the dictionary's lock used to orphan it unwiped.
        var generator = new RecordingKeyGenerator();
        using var store = new InMemoryKeyStore(generator, CapableStoreTestSupport.CryptoProvider);
        var locks = DictionaryLocksOf(store);
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        Exception? holderFault = null;
        var holderTimedOut = false;
        var holder = new Thread(() =>
        {
            var taken = 0;
            try
            {
                foreach (var gate in locks)
                {
                    Monitor.Enter(gate);
                    taken++;
                }

                held.Set();
                holderTimedOut = !release.Wait(HolderBound);
            }
            catch (Exception ex)
            {
                holderFault = ex;
            }
            finally
            {
                for (var i = taken - 1; i >= 0; i--)
                    Monitor.Exit(locks[i]);
            }
        }) { IsBackground = true };
        var caller = new Worker(() => store.GenerateAsync("k", KeyType.Ed25519).GetAwaiter().GetResult());

        try
        {
            holder.Start();
            held.Wait(Bound).Should().BeTrue("the holder must take every lock of the store's dictionary");
            caller.Start();
            WaitUntilBlocked(caller.Thread).Should().BeTrue("the generate must wait to add its key");
            caller.Thread.Interrupt();
            caller.Thread.Join(Bound).Should().BeTrue("an interrupt ends the wait to add the key");
        }
        finally
        {
            release.Set();
        }

        holder.Join(Bound).Should().BeTrue();
        holderFault.Should().BeNull();
        holderTimedOut.Should().BeFalse(HolderGaveUp);
        caller.Fault.Should().BeOfType<ThreadInterruptedException>("the generate stopped before it stored anything");
        generator.Returned.Should().ContainSingle();
        CapableStoreTestSupport.ShouldBeWiped(generator.Returned[0], "a generated pair the store did not keep is wiped");
    }

    [Fact]
    public async Task LegacyStoreGenerate_InterruptedAfterStoringTheKey_LeavesTheStoredKeyIntact()
    {
        // Adversarial round 2 F1. ConcurrentDictionary.TryAdd stores the entry, releases its stripe
        // lock, and may then wait for its first lock to grow the table. An interrupt there makes
        // TryAdd throw although the dictionary already holds the pair. The cleanup must not wipe the
        // pair the store holds under the alias: that leaves an alias advertising a key it can no
        // longer sign with.
        // Another thread holds only the first lock, and the test generates aliases until one call
        // is seen waiting with its alias already stored.
        var generator = new RecordingKeyGenerator();
        using var store = new InMemoryKeyStore(generator, CapableStoreTestSupport.CryptoProvider);
        if (DictionaryLocksOf(store).Length < 2)
        {
            // The dictionary has one lock per CPU. With only one, every TryAdd waits for the first
            // lock before it stores anything, so no call could be caught waiting after storing.
            typeof(InMemoryKeyStore).GetField("_keys", BindingFlags.NonPublic | BindingFlags.Instance)!
                .SetValue(store, new ConcurrentDictionary<string, (KeyPair KeyPair, StoredKeyInfo Info)>(2, 31));
        }

        var dictionary = DictionaryOf(store);
        var firstLock = DictionaryLocksOf(store)[0];
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        Exception? holderFault = null;
        var holderTimedOut = false;
        var holder = new Thread(() =>
        {
            try
            {
                lock (firstLock)
                {
                    held.Set();
                    holderTimedOut = !release.Wait(HolderBound);
                }
            }
            catch (Exception ex)
            {
                holderFault = ex;
            }
        }) { IsBackground = true };

        string? alias = null;
        Worker? caller = null;
        try
        {
            holder.Start();
            held.Wait(Bound).Should().BeTrue("the holder must take the dictionary's first lock");
            for (var i = 0; i < 1000 && alias is null; i++)
            {
                var candidate = $"k{i}";
                var worker = new Worker(() => store.GenerateAsync(candidate, KeyType.Ed25519).GetAwaiter().GetResult());
                worker.Start();
                if (worker.Thread.Join(TimeSpan.FromMilliseconds(200)))
                {
                    worker.Fault.Should().BeNull($"generating {candidate} with the lock free elsewhere succeeds");
                    continue;
                }

                WaitUntilBlocked(worker.Thread).Should().BeTrue($"generating {candidate} is waiting for the held lock");
                if (dictionary.ContainsKey(candidate))
                {
                    alias = candidate;
                    caller = worker;
                    break;
                }

                // Waiting before it stored anything: the earlier case, covered by the test above.
                worker.Thread.Interrupt();
                worker.Thread.Join(Bound).Should().BeTrue();
            }

            alias.Should().NotBeNull("some call must wait to grow the table after storing its key");
            caller!.Thread.Interrupt();
            caller.Thread.Join(Bound).Should().BeTrue("an interrupt ends the wait to grow the table");
        }
        finally
        {
            release.Set();
        }

        holder.Join(Bound).Should().BeTrue();
        holderFault.Should().BeNull();
        holderTimedOut.Should().BeFalse(HolderGaveUp);
        caller.Fault.Should().BeOfType<ThreadInterruptedException>("TryAdd threw after storing the entry");
        dictionary.TryGetValue(alias!, out var entry).Should().BeTrue("the store holds the key");
        entry.KeyPair.Should().BeSameAs(generator.Returned[^1]);
        entry.KeyPair.Invoking(p => p.PublicKey).Should().NotThrow("the cleanup must not wipe the pair the store holds under the alias");
        var signature = await store.SignAsync(alias!, Payload);
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, entry.Info.PublicKey, Payload, signature)
            .Should().BeTrue("the stored key still signs under the key it advertises");
    }

    // ---------------------------------------------------------- harness

    /// <summary>
    /// Runs <paramref name="holdLock"/> on a holder thread and, while it holds the lock, runs
    /// <paramref name="call"/> on a worker thread, interrupting the worker as
    /// <paramref name="timing"/> says. Asserts that the worker is still waiting
    /// <see cref="StillWaiting"/> after the interrupt, then releases the holder and returns the
    /// finished worker.
    /// </summary>
    /// <param name="holdLock">Takes the lock, calls its argument while holding it, then releases.</param>
    private static Worker RunInterruptedWhileHeld(Action<Action> holdLock, Action call, Timing timing)
    {
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        Exception? holderFault = null;
        var holderTimedOut = false;
        var holder = new Thread(() =>
        {
            try
            {
                holdLock(() =>
                {
                    held.Set();
                    holderTimedOut = !release.Wait(HolderBound);
                });
            }
            catch (Exception ex)
            {
                holderFault = ex;
            }
        }) { IsBackground = true };
        var worker = new Worker(call, interruptFirst: timing == Timing.AlreadyPending);

        try
        {
            holder.Start();
            held.Wait(Bound).Should().BeTrue("the holder must take the lock");
            worker.Start();
            WaitUntilBlocked(worker.Thread).Should().BeTrue("the call must wait for the lock the holder has");
            if (timing != Timing.AlreadyPending)
                worker.Thread.Interrupt();
            if (timing == Timing.Repeatedly)
            {
                for (var i = 0; i < 2; i++)
                {
                    WaitUntilBlocked(worker.Thread).Should().BeTrue("the call must go back to waiting after an interrupt");
                    worker.Thread.Interrupt();
                }
            }

            worker.Thread.Join(StillWaiting).Should().BeFalse(
                "an interrupt must not end the wait while the lock is held: the call would skip its wipe");
        }
        finally
        {
            release.Set();
        }

        worker.Thread.Join(Bound).Should().BeTrue("the call must finish once the lock is free");
        holder.Join(Bound).Should().BeTrue("the holder must finish once released");
        holderFault.Should().BeNull();
        holderTimedOut.Should().BeFalse(HolderGaveUp);
        return worker;
    }

    /// <summary>
    /// A background thread that runs one call, records its exception, and then records whether an
    /// interrupt was still pending: <see cref="Thread.Sleep(int)"/> with 0 throws for a pending
    /// interrupt and never blocks, so a swallowed interrupt fails the test instead of hanging it.
    /// </summary>
    private sealed class Worker
    {
        internal Worker(Action call, bool interruptFirst = false)
        {
            Thread = new Thread(() =>
            {
                try
                {
                    if (interruptFirst)
                        Thread.CurrentThread.Interrupt();
                    call();
                }
                catch (Exception ex)
                {
                    Fault = ex;
                }

                try
                {
                    Thread.Sleep(0);
                }
                catch (ThreadInterruptedException)
                {
                    InterruptPendingAfterwards = true;
                }
            }) { IsBackground = true };
        }

        internal Thread Thread { get; }

        internal Exception? Fault { get; private set; }

        internal bool InterruptPendingAfterwards { get; private set; }

        internal void Start() => Thread.Start();
    }

    private sealed class ReaderFault() : Exception("The test reader failed.");

    /// <summary>
    /// Whether <paramref name="thread"/> is seen blocked for five polls in a row (about 50 ms).
    /// False at once if the thread has finished, as a call that throws out of its wait does.
    /// </summary>
    private static bool WaitUntilBlocked(Thread thread)
    {
        var deadline = Environment.TickCount64 + 10_000;
        var consecutive = 0;
        while (Environment.TickCount64 < deadline)
        {
            if (!thread.IsAlive)
                return false;
            consecutive = (thread.ThreadState & ThreadState.WaitSleepJoin) != 0 ? consecutive + 1 : 0;
            if (consecutive >= 5)
                return true;
            Thread.Sleep(10);
        }

        return false;
    }

    /// <summary>The material's private lock. No member holds it across caller code, so a test has to take it directly.</summary>
    private static object GateOf(TransferableKeyMaterial material)
    {
        var field = typeof(TransferableKeyMaterial).GetField("_gate", BindingFlags.NonPublic | BindingFlags.Instance);
        field.Should().NotBeNull("the test holds the material's own lock");
        return field!.GetValue(material)!;
    }

    /// <summary>
    /// The internal lock objects of the legacy store's <c>ConcurrentDictionary</c>, by reflection on
    /// runtime internals. If the runtime renames them, this fails loudly rather than letting the
    /// tests pass without holding anything.
    /// </summary>
    private static object[] DictionaryLocksOf(InMemoryKeyStore store)
    {
        var dictionary = DictionaryOf(store);
        var tablesField = dictionary.GetType().GetField("_tables", BindingFlags.NonPublic | BindingFlags.Instance);
        tablesField.Should().NotBeNull("the test reaches the dictionary's lock table");
        var tables = tablesField!.GetValue(dictionary)!;
        var locks = tables.GetType().GetFields(BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance)
            .Where(f => f.FieldType == typeof(object[]))
            .Select(f => (object[])f.GetValue(tables)!)
            .SingleOrDefault();
        locks.Should().NotBeNullOrEmpty("the test holds the dictionary's own locks");
        return locks!;
    }

    private static ConcurrentDictionary<string, (KeyPair KeyPair, StoredKeyInfo Info)> DictionaryOf(InMemoryKeyStore store)
    {
        var keysField = typeof(InMemoryKeyStore).GetField("_keys", BindingFlags.NonPublic | BindingFlags.Instance);
        keysField.Should().NotBeNull("the test reaches the store's dictionary");
        return (ConcurrentDictionary<string, (KeyPair KeyPair, StoredKeyInfo Info)>)keysField!.GetValue(store)!;
    }

    private static byte[] BackingArray(object owner, string name)
    {
        var field = owner.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance);
        field.Should().NotBeNull($"the test reads {owner.GetType().Name}.{name} to see the wipe");
        return (byte[])field!.GetValue(owner)!;
    }
}
