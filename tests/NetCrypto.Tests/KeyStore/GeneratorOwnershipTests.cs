using System.Runtime.InteropServices;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #39, adversarial rounds 1 and 2, request-based generate and import. The store must own
/// the key it keeps. A key generator is
/// injected code: it may keep the pair it returned, dispose it later or return it again, and it
/// (or the injected time provider) may dispose the store or its backend while the call runs
/// under the backend lock. None of that may leave the store holding a wiped key, wipe a key the
/// store holds, or commit a key to a backend whose <c>Dispose</c> has already run.
/// </summary>
public class GeneratorOwnershipTests
{
    private static readonly byte[] Payload = "payload"u8.ToArray();

    public enum Path
    {
        RequestGenerate,
        RequestImport,
    }

    public static TheoryData<Path> AllPaths() => new(Enum.GetValues<Path>());

    // ---------------------------------------------------------- the store keeps its own copy

    [Theory]
    [MemberData(nameof(AllPaths))]
    public async Task OnSuccess_TheStoreKeepsItsOwnCopy_AndWipesTheGeneratorsInstance(Path path)
    {
        var generator = new ScriptedKeyGenerator();
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, generator, copies: copies);
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);

        var info = await Through(store, path, "k", source);

        generator.Returned.Should().ContainSingle("the store obtained exactly one pair from the generator");
        CapableStoreTestSupport.ShouldBeWiped(
            generator.Returned[0], "the generator's instance is never stored, so the store wipes it");
        copies.Copies.Should().ContainSingle("the store made one copy");
        backend.Keys[("ns", "k")].KeyPair.Should().BeSameAs(
            copies.Copies[0], "the store keeps the copy that only it references");

        var signature = await store.SignAsync(
            new KeySignRequest("k", info.InstanceId!.Value, KeyStoreAlgorithms.Ed25519, Payload));
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, info.PublicKey, Payload, signature)
            .Should().BeTrue("the stored copy is the validated key");
    }

    // ---------------------------------------------------------- a generator that keeps its instance

    [Theory]
    [MemberData(nameof(AllPaths))]
    public async Task AnInstanceReturnedAgainAfterTheStoreWipedIt_IsRefused_AndTheStoredKeyIsUntouched(Path path)
    {
        // Round 1 F2: the store used to keep the generator's own instance. A generator that
        // returned it again, on a later call, made two aliases share one pair, and a second call
        // the store refused wiped the key the first call had stored. (Over one backend the
        // generator runs under the backend lock, so a second call always sees the wiped instance.
        // Two stores over different backends can each copy one instance before either wipes it;
        // the store does not track instance identity across backends.)
        var generator = new ScriptedKeyGenerator { ReuseInstance = true };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, generator);
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var secondSource = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var first = await Through(store, path, "a", source);

        var again = () => Through(store, path, "b", secondSource);

        var thrown = (await again.Should().ThrowAsync<KeyStoreException>(
            "the instance came back disposed, because the store wiped it after copying it")).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<ObjectDisposedException>();
        backend.Keys.Should().NotContainKey(("ns", "b"), "a rejected pair is not stored");
        backend.Keys[("ns", "a")].KeyPair.Should().NotBeSameAs(
            generator.Returned[0], "the first alias holds the store's copy, not the generator's instance");

        var signature = await store.SignAsync(
            new KeySignRequest("a", first.InstanceId!.Value, KeyStoreAlgorithms.Ed25519, Payload));
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, first.PublicKey, Payload, signature)
            .Should().BeTrue("the key stored under the first alias was neither shared nor wiped");
    }

    // ---------------------------------------------------------- validation covers what is stored

    [Theory]
    [MemberData(nameof(AllPaths))]
    public async Task AGeneratorThatRewritesItsInstanceAfterTheCopy_CannotGetAnUnvalidatedKeyStored(Path path)
    {
        // Round 3 F1. The generator returns a pair whose public half is key A's and whose private
        // half is key B's, and keeps it. Right after the store has copied it, the generator writes
        // A's private key into its own instance through a span it is lent (no unsafe code). The
        // instance now looks consistent and the copy does not. The store must validate the copy
        // it stores: it refuses the pair. Validating the instance instead would store a key whose
        // private half does not match the public key it advertises.
        using var keyA = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var keyB = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var generator = new RewritingKeyGenerator(publicFrom: keyA, privateFrom: keyB, rewriteTo: keyA);
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copy =>
            {
                copies.Record(copy);
                generator.Rewrite();
            },
        };

        var act = () => Through(store, path, "k", keyA);

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>(
            "the copy the store would keep has mismatched halves")).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<InvalidOperationException>();
        generator.Rewrote.Should().BeTrue("the generator rewrote its instance after the copy, before validation");
        backend.Keys.Should().BeEmpty("a pair whose copy fails validation is not stored");
        copies.Copies.Should().ContainSingle();
        CapableStoreTestSupport.ShouldBeWiped(copies.Copies[0], "the store wipes the copy it rejects");
    }

    [Theory]
    [MemberData(nameof(AllPaths))]
    public async Task AGeneratorThatCorruptsItsInstanceAfterTheCopy_CannotChangeTheStoredKey(Path path)
    {
        // Round 4 R4-1, the reverse of the test above. The generator returns key A, consistent, and
        // keeps it. Right after the store has copied it, the generator writes key B's private key
        // into its own instance. The store validated and stores its copy, so it keeps exactly key
        // A: the call succeeds and the stored key is A's private key under A's public key.
        using var keyA = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var keyB = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var generator = new RewritingKeyGenerator(publicFrom: keyA, privateFrom: keyA, rewriteTo: keyB);
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copy =>
            {
                copies.Record(copy);
                generator.Rewrite();
            },
        };

        var info = await Through(store, path, "k", keyA);

        generator.Rewrote.Should().BeTrue("the generator rewrote its instance after the copy");
        info.PublicKey.Should().Equal(keyA.PublicKey);
        var stored = backend.Keys[("ns", "k")].KeyPair;
        stored.Should().BeSameAs(copies.Copies.Single(), "the store keeps its own copy");
        var storedPrivate = stored.WithPrivateKey(privateKey => privateKey.ToArray());
        var expectedPrivate = keyA.WithPrivateKey(privateKey => privateKey.ToArray());
        try
        {
            storedPrivate.Should().Equal(expectedPrivate, "the stored private key is the one that was validated");
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(storedPrivate);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(expectedPrivate);
        }

        var signature = await store.SignAsync(
            new KeySignRequest("k", info.InstanceId!.Value, KeyStoreAlgorithms.Ed25519, Payload));
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, keyA.PublicKey, Payload, signature)
            .Should().BeTrue("the stored key signs under the public key it advertises");
    }

    [Theory]
    [MemberData(nameof(AllPaths))]
    public async Task AnInterruptWhileRetiringTheGeneratorsInstance_DoesNotStopTheRetirement(Path path)
    {
        // PR #121 review P2-1, then issue #122. The generator keeps its instance and, from another
        // thread, holds that instance's lock once the store has copied it. Retiring the instance
        // (Dispose) has to wait for that lock, and the store's thread is interrupted while it
        // waits. Before #122 the interrupt ended the wait and skipped the instance's wipe, and
        // #121 made sure the store's copy was wiped too. Now the interrupt does not end the wait:
        // the instance is wiped once the generator lets go, the call commits its copy, and the
        // interrupt is still pending on the store's thread afterwards.
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var generator = new ScriptedKeyGenerator();
        var copies = new CopyRecorder();
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        using var hookDone = new ManualResetEventSlim();
        Exception? holderFault = null;
        var holderTimedOut = false;
        Thread? holder = null;
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copy =>
            {
                copies.Record(copy);
                var kept = generator.Returned.Single();
                holder = new Thread(() =>
                {
                    try
                    {
                        kept.WithPrivateKey(_ =>
                        {
                            held.Set();
                            holderTimedOut = !release.Wait(TimeSpan.FromSeconds(60));
                            return 0;
                        });
                    }
                    catch (Exception ex)
                    {
                        holderFault = ex;
                    }
                }) { IsBackground = true };
                holder.Start();
                held.Wait(TimeSpan.FromSeconds(10)).Should().BeTrue("the generator must take its instance's lock");
                hookDone.Set();
            },
        };

        Exception? storeFault = null;
        StoredKeyInfo? info = null;
        var interruptPendingAfterwards = false;
        var storeThread = new Thread(() =>
        {
            try
            {
                info = Through(store, path, "k", source).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                storeFault = ex;
            }

            interruptPendingAfterwards = InterruptPending();
        }) { IsBackground = true };

        try
        {
            storeThread.Start();
            hookDone.Wait(TimeSpan.FromSeconds(10)).Should().BeTrue("the store must make its copy within 10 s");
            WaitUntilBlocked(storeThread).Should().BeTrue("the store must block retiring the generator's instance");
            storeThread.Interrupt();
            storeThread.Join(TimeSpan.FromMilliseconds(500)).Should().BeFalse(
                "an interrupt must not end the wait to retire the instance: its wipe would be skipped");
        }
        finally
        {
            release.Set();
        }

        storeThread.Join(TimeSpan.FromSeconds(10)).Should().BeTrue("the call must finish once the generator lets go");
        holder!.Join(TimeSpan.FromSeconds(10)).Should().BeTrue();
        holderFault.Should().BeNull();
        holderTimedOut.Should().BeFalse("the holder must not release the lock on its own deadline");
        storeFault.Should().BeNull("an interrupt while retiring the instance does not stop the call");
        interruptPendingAfterwards.Should().BeTrue("the interrupt is delayed, not swallowed");
        CapableStoreTestSupport.ShouldBeWiped(generator.Returned.Single(), "the generator's instance is retired");
        copies.Copies.Should().ContainSingle();
        backend.Keys[("ns", "k")].KeyPair.Should().BeSameAs(copies.Copies[0], "the call stored its copy");
        var signature = await store.SignAsync(
            new KeySignRequest("k", info!.InstanceId!.Value, KeyStoreAlgorithms.Ed25519, Payload));
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, info.PublicKey, Payload, signature)
            .Should().BeTrue("the stored copy is the validated key");
    }

    [Fact]
    public async Task RequestImport_AnInterruptInConsumesCleanup_DoesNotStopTheImport()
    {
        // PR #121 review, adversarial round 5 F1, then issue #122. On import the store's copy,
        // once validated, has to leave TransferableKeyMaterial.Consume, whose cleanup takes the
        // material's lock. Another thread of the caller's holds that lock (reading the material's
        // metadata, say) and the store's thread is interrupted while it waits. Before #122 the
        // interrupt ended the wait and left the material unlatched and unwiped. Now the cleanup
        // waits, latches and wipes, the import commits, and the interrupt is still pending on the
        // store's thread afterwards. The lock is private, so the test reaches it by reflection.
        var gateField = typeof(TransferableKeyMaterial).GetField(
            "_gate", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        gateField.Should().NotBeNull("the test holds the material's own lock");
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var material = TransferableKeyMaterial.FromKeyPair(source);
        var gate = gateField!.GetValue(material)!;
        var copies = new CopyRecorder();
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        using var hookDone = new ManualResetEventSlim();
        Exception? holderFault = null;
        var holderTimedOut = false;
        Thread? holder = null;
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), new RecordingKeyGenerator(), CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copy =>
            {
                // Runs inside the reader, which Consume runs with the material's lock released.
                copies.Record(copy);
                holder = new Thread(() =>
                {
                    try
                    {
                        lock (gate)
                        {
                            held.Set();
                            holderTimedOut = !release.Wait(TimeSpan.FromSeconds(60));
                        }
                    }
                    catch (Exception ex)
                    {
                        holderFault = ex;
                    }
                }) { IsBackground = true };
                holder.Start();
                held.Wait(TimeSpan.FromSeconds(10)).Should().BeTrue("the caller's thread must take the material's lock");
                hookDone.Set();
            },
        };

        Exception? storeFault = null;
        KeyMutationResult? result = null;
        var interruptPendingAfterwards = false;
        var storeThread = new Thread(() =>
        {
            try
            {
                result = store.ImportAsync(new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material))
                    .GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                storeFault = ex;
            }

            interruptPendingAfterwards = InterruptPending();
        }) { IsBackground = true };

        try
        {
            storeThread.Start();
            hookDone.Wait(TimeSpan.FromSeconds(10)).Should().BeTrue("the store must make its copy within 10 s");
            WaitUntilBlocked(storeThread).Should().BeTrue("the store must block in Consume's cleanup");
            storeThread.Interrupt();
            storeThread.Join(TimeSpan.FromMilliseconds(500)).Should().BeFalse(
                "an interrupt must not end the cleanup's wait: the latch and the wipe would be skipped");
        }
        finally
        {
            release.Set();
        }

        storeThread.Join(TimeSpan.FromSeconds(10)).Should().BeTrue("the call must finish once the lock is free");
        holder!.Join(TimeSpan.FromSeconds(10)).Should().BeTrue();
        holderFault.Should().BeNull();
        holderTimedOut.Should().BeFalse("the holder must not release the lock on its own deadline");
        storeFault.Should().BeNull("an interrupt in Consume's cleanup does not stop the import");
        interruptPendingAfterwards.Should().BeTrue("the interrupt is delayed, not swallowed");
        material.IsConsumed.Should().BeTrue("the import spent the material");
        material.ReadCount.Should().Be(1);
        copies.Copies.Should().ContainSingle();
        backend.Keys[("ns", "k")].KeyPair.Should().BeSameAs(copies.Copies[0], "the import stored its copy");
        var signature = await store.SignAsync(
            new KeySignRequest("k", result!.InstanceId, KeyStoreAlgorithms.Ed25519, Payload));
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, source.PublicKey, Payload, signature)
            .Should().BeTrue("the stored copy is the imported key");
    }

    public static TheoryData<Path, bool> WrongShapeCases()
    {
        var data = new TheoryData<Path, bool>();
        foreach (var path in Enum.GetValues<Path>())
        {
            data.Add(path, true);
            data.Add(path, false);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(WrongShapeCases))]
    public void AWrongShapePair_IsRefusedWithoutAllocatingAnythingItsSizeChooses(Path path, bool oversizedPrivate)
    {
        // PR #121 review P2-2, adversarial round 5 F4. The shape check must come before the
        // store allocates anything sized by the generator's output, not merely before the store
        // reports a copy. The pair is built before the call, so everything the call's thread
        // allocates is the store's; a 1 MiB half must not cost it anything near 1 MiB.
        using var ed25519 = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var blob = new byte[1024 * 1024];
        System.Security.Cryptography.RandomNumberGenerator.Fill(blob);
        var privateHalf = oversizedPrivate ? blob : ed25519.WithPrivateKey(privateKey => privateKey.ToArray());
        var publicHalf = oversizedPrivate ? ed25519.PublicKey : blob;
        var malformed = new KeyPair { KeyType = KeyType.Ed25519, PublicKey = publicHalf, PrivateKey = privateHalf };
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(privateHalf);
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), new FixedPairGenerator(malformed), CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copies.Record,
        };
        using var material = TransferableKeyMaterial.FromKeyPair(ed25519);
        var request = path == Path.RequestGenerate
            ? (object)new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519)
            : new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material);

        Exception? fault = null;
        long allocated = 0;
        var caller = new Thread(() =>
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            try
            {
                if (request is KeyGenerateRequest generate)
                    store.GenerateAsync(generate).GetAwaiter().GetResult();
                else
                    store.ImportAsync((KeyImportRequest)request).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                fault = ex;
            }

            allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        }) { IsBackground = true };
        caller.Start();
        caller.Join(TimeSpan.FromSeconds(10)).Should().BeTrue();

        fault.Should().BeOfType<KeyStoreException>().Which.Error.Should().Be(KeyStoreError.Unavailable);
        allocated.Should().BeLessThan(blob.Length / 4,
            "a pair of the wrong shape is refused before the store allocates anything sized by it");
        copies.Copies.Should().BeEmpty();
        CapableStoreTestSupport.ShouldBeWiped(malformed, "the store wipes the generator's instance");
        backend.Keys.Should().BeEmpty();
    }

    [Fact]
    public async Task RequestImport_WhoseTransferredPublicKeyDoesNotMatch_WipesTheStoresCopy()
    {
        // Round 3 F2: the request is the caller's fault (rule 13), but the store has already made
        // its own copy of the derived pair, and that copy must not be left unwiped.
        using var keyA = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var keyB = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, new RecordingKeyGenerator(), copies: copies);
        using var material = keyA.WithPrivateKey(
            privateKey => TransferableKeyMaterial.FromRawKey(KeyType.Ed25519, keyB.PublicKey, privateKey));

        var act = () => store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        (await act.Should().ThrowAsync<ArgumentException>("the transferred halves do not belong together"))
            .Which.ParamName.Should().Be("request");
        backend.Keys.Should().BeEmpty();
        copies.Copies.Should().ContainSingle("the store copied the derived pair before it compared it");
        CapableStoreTestSupport.ShouldBeWiped(copies.Copies[0], "the store wipes the copy it rejects");
    }

    // ---------------------------------------------------------- injected code disposes the store

    public static TheoryData<Path, string> DisposalTargets()
    {
        var data = new TheoryData<Path, string>();
        foreach (var path in Enum.GetValues<Path>())
        {
            data.Add(path, "store");
            data.Add(path, "backend");
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(DisposalTargets))]
    public async Task AGeneratorThatDisposesTheStoreOrBackend_GetsDisposal_AndNothingIsCommitted(
        Path path, string disposed)
    {
        // Round 1 F1: the request paths run the generator under the backend lock. Monitor is
        // reentrant and the operation scope does not refuse Dispose, so the generator could
        // dispose the store or the backend there. The call then wrote the key into a backend whose
        // Dispose had already run, where nothing would ever wipe it, and reported success.
        var generator = new ScriptedKeyGenerator();
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, generator, copies: copies);
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var material = path == Path.RequestImport ? TransferableKeyMaterial.FromKeyPair(source) : null;
        generator.During = disposed == "store" ? store.Dispose : backend.Dispose;

        var act = () => Through(store, path, "k", source, material);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>(
            $"the {disposed} was disposed by the generator before the store committed the key");
        generator.Returned.Should().ContainSingle("the store obtained exactly one pair");
        copies.Copies.Should().ContainSingle("the store made one copy of it");
        CapableStoreTestSupport.ShouldBeWiped(copies.Copies[0], "a copy the store did not keep is wiped");
        ShouldHaveCommittedNothing(backend, disposed);
    }

    public static TheoryData<Path, string> GeneratorPassThroughCandidates()
    {
        var data = new TheoryData<Path, string>();
        foreach (var path in Enum.GetValues<Path>())
        {
            data.Add(path, "cancels the caller's token");
            data.Add(path, "disposes the store");
            data.Add(path, "disposes the backend");
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(GeneratorPassThroughCandidates))]
    public async Task AGeneratorsCancellationOrDisposal_IsUnavailable_EvenWhenItIsTrue(Path path, string what)
    {
        // Issue #114 records, in FR-7b, that the generator wrappers (#39) differ from the clock's on
        // the two pass-through rows: a generator's OperationCanceledException or
        // ObjectDisposedException is Unavailable even when the caller's token is cancelled or the
        // store or backend is disposed. Adversarial round 5, F4, asked for that claim to be pinned.
        var generator = new ScriptedKeyGenerator();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, generator);
        using var cts = new CancellationTokenSource();
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var material = path == Path.RequestImport ? TransferableKeyMaterial.FromKeyPair(source) : null;
        Exception generatorFailure = what == "cancels the caller's token"
            ? new OperationCanceledException(cts.Token)
            : new ObjectDisposedException("the generator's session");
        generator.During = () =>
        {
            switch (what)
            {
                case "cancels the caller's token":
                    cts.Cancel();
                    break;
                case "disposes the store":
                    store.Dispose();
                    break;
                default:
                    backend.Dispose();
                    break;
            }

            throw generatorFailure;
        };
        var operationId = CapableStoreTestSupport.NewOperationId();
        Func<Task> act = path == Path.RequestGenerate
            ? () => store.GenerateAsync(new KeyGenerateRequest(operationId, "k", KeyType.Ed25519), cts.Token)
            : () => store.ImportAsync(new KeyImportRequest(operationId, "k", material!), cts.Token);

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>(
            $"the generator {what} and then throws, and the generator wrappers do not pass that through")).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeSameAs(generatorFailure, "the generator's exception is kept for diagnosis");
        backend.Keys.Should().BeEmpty("nothing was committed");
        backend.Ledger.Should().BeEmpty("no receipt was recorded");
        foreach (var pair in generator.Returned)
            pair.Dispose();
    }

    [Theory]
    [MemberData(nameof(DisposalTargets))]
    public async Task AClockThatDisposesTheStoreOrBackend_GetsDisposal_BeforeTheGeneratorRunsOrTheMaterialIsRead(
        Path path, string disposed)
    {
        // Round 1 F1 for the clock, which also runs under the backend lock. Issue #114 moved the
        // clock read ahead of the generator and of acceptance, and the store re-checks disposal
        // right after it. So the call stops there: no key is obtained, and an import's material is
        // left unread and still the caller's.
        var generator = new ScriptedKeyGenerator();
        var copies = new CopyRecorder();
        var clock = new CallbackTimeProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, generator, clock, copies);
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var material = path == Path.RequestImport ? TransferableKeyMaterial.FromKeyPair(source) : null;
        clock.OnRead = disposed == "store" ? store.Dispose : backend.Dispose;

        var act = () => Through(store, path, "k", source, material);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>(
            $"the {disposed} was disposed by the clock, and the store re-checks disposal right after reading it");
        clock.Reads.Should().Be(1, "the call reached the clock, so the disposal happened inside it");
        generator.Returned.Should().BeEmpty("the call stopped at the clock, before the generator ran");
        copies.Copies.Should().BeEmpty("the store obtained no pair, so it made no copy");
        if (material is not null)
        {
            material.IsConsumed.Should().BeFalse("the call stopped before acceptance, so the material is still the caller's");
            material.ReadCount.Should().Be(0, "the store never read the material");
        }

        ShouldHaveCommittedNothing(backend, disposed);
    }

    // ---------------------------------------------------------- caller-visible ordering

    [Fact]
    public async Task RequestGenerate_OfAnAliasThatExists_NeverRunsTheGenerator()
    {
        // Round 1 T1: the request overload checks the alias under the lock before it generates,
        // so a duplicate alias costs no key and leaves nothing to wipe.
        var generator = new RecordingKeyGenerator();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, generator);
        await store.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        var act = () => store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        await act.Should().ThrowExactlyAsync<InvalidOperationException>("a duplicate alias is the caller's fault");
        generator.GenerateCalls.Should().Be(1, "only the first call reached the generator");
    }

    // ---------------------------------------------------------- helpers

    /// <summary>
    /// Whether an interrupt is pending on the current thread, consuming it. <see cref="Thread.Sleep(int)"/>
    /// with 0 throws for a pending interrupt and never blocks, so a swallowed interrupt fails a test
    /// instead of hanging it.
    /// </summary>
    private static bool InterruptPending()
    {
        try
        {
            Thread.Sleep(0);
            return false;
        }
        catch (ThreadInterruptedException)
        {
            return true;
        }
    }

    /// <summary>Whether <paramref name="thread"/> is seen blocked for five polls in a row (about 50 ms).</summary>
    private static bool WaitUntilBlocked(Thread thread)
    {
        var deadline = Environment.TickCount64 + 10_000;
        var consecutive = 0;
        while (Environment.TickCount64 < deadline)
        {
            consecutive = (thread.ThreadState & ThreadState.WaitSleepJoin) != 0 ? consecutive + 1 : 0;
            if (consecutive >= 5)
                return true;
            Thread.Sleep(10);
        }

        return false;
    }

    private static CapableInMemoryKeyStore NewStore(
        InMemoryKeyStoreBackend backend, IKeyGenerator generator, TimeProvider? clock = null, CopyRecorder? copies = null) =>
        new(backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider,
            bbsProvider: null, timeProvider: clock)
        {
            OwnedCopyCreated = copies is null ? null : copies.Record,
        };

    private static void ShouldHaveCommittedNothing(InMemoryKeyStoreBackend backend, string disposed)
    {
        if (disposed == "backend")
        {
            backend.Keys.Should().BeEmpty("nothing is committed to a backend after its Dispose has run");
            backend.Ledger.Should().BeEmpty("nothing is recorded in a backend after its Dispose has run");
        }
        else
        {
            backend.Keys.Should().BeEmpty("a disposed store commits nothing");
            backend.Ledger.Should().BeEmpty("a disposed store records no receipt");
        }
    }

    private static async Task<StoredKeyInfo> Through(
        CapableInMemoryKeyStore store, Path path, string alias, KeyPair source, TransferableKeyMaterial? material = null)
    {
        switch (path)
        {
            case Path.RequestGenerate:
                return (await store.GenerateAsync(
                    new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), alias, KeyType.Ed25519))).Info;
            case Path.RequestImport:
                using (var owned = material is null ? TransferableKeyMaterial.FromKeyPair(source) : null)
                {
                    return (await store.ImportAsync(new KeyImportRequest(
                        CapableStoreTestSupport.NewOperationId(), alias, material ?? owned!))).Info;
                }

            default:
                throw new ArgumentOutOfRangeException(nameof(path));
        }
    }

    /// <summary>
    /// Delegates to the real generator and records every pair it returns. It can return the same
    /// instance every time, and run code just before it returns.
    /// </summary>
    private sealed class ScriptedKeyGenerator : IKeyGenerator
    {
        private readonly IKeyGenerator _inner = CapableStoreTestSupport.KeyGenerator;
        private KeyPair? _reused;

        /// <summary>Return the first pair made, every time, instead of a new one.</summary>
        internal bool ReuseInstance { get; init; }

        /// <summary>Runs inside <see cref="Generate"/> and <see cref="FromPrivateKey"/>, once.</summary>
        internal Action? During { get; set; }

        internal List<KeyPair> Returned { get; } = [];

        public KeyPair Generate(KeyType keyType) => Return(() => _inner.Generate(keyType));

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
        {
            if (ReuseInstance && _reused is { } reused)
                return Return(() => reused);

            var made = _inner.FromPrivateKey(keyType, privateKey);
            return Return(() => made);
        }

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => _inner.FromPublicKey(keyType, publicKey);

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair)
            => _inner.DeriveX25519FromEd25519(ed25519KeyPair);

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => _inner.DeriveX25519PublicKeyFromEd25519(ed25519PublicKey);

        private KeyPair Return(Func<KeyPair> make)
        {
            var pair = ReuseInstance ? _reused ??= make() : make();
            Returned.Add(pair);
            var during = During;
            During = null;
            during?.Invoke();
            return pair;
        }
    }

    /// <summary>
    /// Returns a pair with one key's public half and another's private half (possibly the same
    /// key), keeps the instance, and on request writes a third private key into it through the
    /// span <see cref="KeyPair.WithPrivateKey{T}"/> lends, which needs no unsafe code.
    /// </summary>
    private sealed class RewritingKeyGenerator(KeyPair publicFrom, KeyPair privateFrom, KeyPair rewriteTo) : IKeyGenerator
    {
        private KeyPair? _returned;

        internal bool Rewrote { get; private set; }

        public KeyPair Generate(KeyType keyType) => _returned = Combined();

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey) => _returned = Combined();

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => throw new NotSupportedException();

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair) => throw new NotSupportedException();

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => throw new NotSupportedException();

        internal void Rewrite()
        {
            var target = _returned!;
            var privateA = rewriteTo.WithPrivateKey(source => source.ToArray());
            try
            {
                target.WithPrivateKey(lent =>
                {
                    var writable = MemoryMarshal.CreateSpan(ref MemoryMarshal.GetReference(lent), lent.Length);
                    privateA.CopyTo(writable);
                    return 0;
                });
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(privateA);
            }

            Rewrote = true;
        }

        private KeyPair Combined() => privateFrom.WithPrivateKey(privateHalf =>
        {
            var privateCopy = privateHalf.ToArray();
            try
            {
                return new KeyPair { KeyType = KeyType.Ed25519, PublicKey = publicFrom.PublicKey, PrivateKey = privateCopy };
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(privateCopy);
            }
        });
    }

    /// <summary>Returns one prepared pair from every generating member, allocating nothing.</summary>
    private sealed class FixedPairGenerator(KeyPair pair) : IKeyGenerator
    {
        public KeyPair Generate(KeyType keyType) => pair;

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey) => pair;

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => throw new NotSupportedException();

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair) => throw new NotSupportedException();

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => throw new NotSupportedException();
    }

    /// <summary>A real clock that runs <see cref="OnRead"/> on the first read it sees.</summary>
    private sealed class CallbackTimeProvider : TimeProvider
    {
        internal Action? OnRead { get; set; }

        internal int Reads { get; private set; }

        public override DateTimeOffset GetUtcNow()
        {
            Reads++;
            var onRead = OnRead;
            OnRead = null;
            onRead?.Invoke();
            return TimeProvider.System.GetUtcNow();
        }
    }
}
