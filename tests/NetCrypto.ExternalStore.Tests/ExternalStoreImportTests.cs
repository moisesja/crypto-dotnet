using System.Collections.Concurrent;
using System.Diagnostics;
using FluentAssertions;
using NetCrypto;

namespace NetCrypto.ExternalStore.Tests;

/// <summary>
/// Issue #28's acceptance sketch, executed from an assembly with no <c>InternalsVisibleTo</c>
/// grant. Every call below is one a third-party custody provider makes; that this file compiles
/// is itself the primary assertion.
/// </summary>
public class ExternalStoreImportTests
{
    private static readonly DefaultKeyGenerator Generator = new();

    private static WrappingExternalKeyStore NewStore(Action<bool>? afterReplayMiss = null) =>
        new([0x5A, 0xC3, 0x11, 0xF0, 0x9E, 0x24, 0x7B, 0x86], afterReplayMiss);

    private static KeyOperationId NewOperationId() => new(Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task AnExternalStore_ReadsTheMaterialExactlyOnce_AndTheTrueSecretCrosses()
    {
        var store = NewStore();
        using var source = Generator.Generate(KeyType.Ed25519);
        var expectedPrivateKey = source.PrivateKey;
        var expectedPublicKey = source.PublicKey;
        var material = TransferableKeyMaterial.FromKeyPair(source);

        var result = await store.ImportAsync(new KeyImportRequest(NewOperationId(), "byok", material));

        store.ReaderEntries.Should().Be(1, "the acceptance path reads the material exactly once");
        result.Info.PublicKey.Should().Equal(expectedPublicKey);
        store.Unwrap("byok").Should().Equal(
            expectedPrivateKey,
            "the store must receive the real secret — a mid-read zeroization would hand it zeros");
    }

    [Fact]
    public async Task TheStore_DefensivelyCopiesItsWrappingKey()
    {
        byte[] wrappingKey = [0x5A, 0xC3, 0x11, 0xF0, 0x9E, 0x24, 0x7B, 0x86];
        var store = new WrappingExternalKeyStore(wrappingKey);
        using var source = Generator.Generate(KeyType.Ed25519);
        var expectedPrivateKey = source.PrivateKey;

        await store.ImportAsync(new KeyImportRequest(
            NewOperationId(), "byok", TransferableKeyMaterial.FromKeyPair(source)));
        wrappingKey[0] ^= 0xFF;

        store.Unwrap("byok").Should().Equal(expectedPrivateKey,
            "the caller cannot mutate the store's wrapping key after construction");
    }

    [Fact]
    public void TheStore_RejectsAMissingWrappingKey()
    {
        var nullKey = () => new WrappingExternalKeyStore(null!);
        var emptyKey = () => new WrappingExternalKeyStore([]);

        nullKey.Should().Throw<ArgumentNullException>().Which.ParamName.Should().Be("wrappingKey");
        emptyKey.Should().Throw<ArgumentException>().Which.ParamName.Should().Be("wrappingKey");
    }

    [Fact]
    public async Task AfterAnExternalStoreAccepts_TheMaterialIsLatchedUnreadable()
    {
        var store = NewStore();
        using var source = Generator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(source);

        await store.ImportAsync(new KeyImportRequest(NewOperationId(), "byok", material));

        material.IsConsumed.Should().BeTrue();
        material.Invoking(m => m.PublicKey).Should().Throw<ObjectDisposedException>();
        material.Invoking(m => m.KeyType).Should().Throw<ObjectDisposedException>();
        material.Invoking(m => m.Consume((_, _, _) => 0)).Should().Throw<ObjectDisposedException>(
            "a second read is exactly what the type exists to prevent");
    }

    [Fact]
    public void DiscardFromAnExternalAssembly_DestroysAnUnreadOwner()
    {
        using var source = Generator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(source);

        material.Discard();

        material.IsConsumed.Should().BeTrue();
        material.Invoking(m => m.PublicKey).Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public async Task AReplayedImport_SameOperationId_DestroysTheMaterialWithoutReadingIt()
    {
        var store = NewStore();
        using var source = Generator.Generate(KeyType.Ed25519);
        var operationId = NewOperationId();

        var original = await store.ImportAsync(
            new KeyImportRequest(operationId, "byok", TransferableKeyMaterial.FromKeyPair(source)));
        store.ReaderEntries.Should().Be(1);

        // The retry after a lost acknowledgement: SAME operation id, same request, a second
        // transfer object holding the same secret. Identity is the operation id (FR-7b rule 5)
        // — a fresh id with the same alias is a different request, not a replay.
        var retry = TransferableKeyMaterial.FromKeyPair(source);
        var replay = await store.ImportAsync(new KeyImportRequest(operationId, "byok", retry));

        replay.Replayed.Should().BeTrue();
        replay.Info.InstanceId.Should().Be(original.Info.InstanceId, "a replay returns the original receipt");
        store.ReaderEntries.Should().Be(1, "a recognized replay never re-reads private material");
        retry.IsConsumed.Should().BeTrue("but it is not left lying around with the caller either");
    }

    [Fact]
    public void ConcurrentExactReplays_CommitOnce_ReadOnce_AndReturnOneStableReceipt()
    {
        const int attempts = 16;
        var bound = TimeSpan.FromSeconds(15);
        using var unsynchronizedMisses = new CountdownEvent(attempts);
        var store = NewStore(transactionGateHeld =>
        {
            if (transactionGateHeld)
                return;

            // This branch is unreachable with the fix. If the gate is reverse-patched out,
            // force every caller past the empty-ledger lookup before any can accept or commit,
            // so the test fails deterministically rather than depending on thread scheduling.
            unsynchronizedMisses.Signal();
            if (!unsynchronizedMisses.Wait(bound))
                throw new TimeoutException("Not every unsynchronized caller reached the replay miss.");
        });
        using var source = Generator.Generate(KeyType.Ed25519);
        var operationId = NewOperationId();
        var materials = Enumerable.Range(0, attempts)
            .Select(_ => TransferableKeyMaterial.FromKeyPair(source))
            .ToArray();
        using var ready = new CountdownEvent(attempts);
        using var start = new ManualResetEventSlim();
        var results = new ConcurrentQueue<KeyMutationResult>();
        var failures = new ConcurrentQueue<Exception>();

        var workers = materials.Select(material => new Thread(() =>
        {
            ready.Signal();
            if (!start.Wait(bound))
            {
                failures.Enqueue(new TimeoutException("The concurrent replay start signal timed out."));
                return;
            }

            try
            {
                results.Enqueue(store.ImportAsync(
                    new KeyImportRequest(operationId, "byok", material)).GetAwaiter().GetResult());
            }
            catch (Exception ex)
            {
                failures.Enqueue(ex);
            }
        }) { IsBackground = true }).ToList();

        try
        {
            foreach (var worker in workers)
                worker.Start();
            ready.Wait(bound).Should().BeTrue("all exact retries must be poised before release");
            start.Set();
            var joinBudget = Stopwatch.StartNew();
            foreach (var worker in workers)
            {
                var remaining = bound - joinBudget.Elapsed;
                worker.Join(remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero)
                    .Should().BeTrue("all idempotent retries share one bounded deadlock budget");
            }

            failures.Should().BeEmpty("exact concurrent retries are the race idempotency must absorb");
            results.Should().HaveCount(attempts);
            results.Count(result => !result.Replayed).Should().Be(1, "the mutation commits once");
            results.Count(result => result.Replayed).Should().Be(attempts - 1);
            results.Select(result => result.Info.InstanceId).Distinct().Should().ContainSingle(
                "every retry returns the original stable receipt");
            store.ReaderEntries.Should().Be(1, "only the committing call may read private material");
            materials.Should().OnlyContain(material => material.IsConsumed,
                "the original is consumed and every recognized retry is discarded unread");
        }
        finally
        {
            foreach (var material in materials)
                material.Dispose();
        }
    }

    [Fact]
    public async Task AReusedOperationId_WithADifferentRequest_IsAConflict_AndTheMaterialStaysUsable()
    {
        var store = NewStore();
        using var first = Generator.Generate(KeyType.Ed25519);
        var operationId = NewOperationId();
        await store.ImportAsync(new KeyImportRequest(operationId, "byok", TransferableKeyMaterial.FromKeyPair(first)));

        using var second = Generator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(second);

        var act = () => store.ImportAsync(new KeyImportRequest(operationId, "other", material));
        (await act.Should().ThrowAsync<KeyStoreException>())
            .Which.Error.Should().Be(KeyStoreError.IdempotencyConflict);

        store.ReaderEntries.Should().Be(1, "a conflicting request is refused before the read");
        material.IsConsumed.Should().BeFalse("nothing was accepted, so nothing was spent");
    }

    [Fact]
    public async Task ADuplicateAlias_UnderAFreshOperationId_IsRefusedBeforeTheRead()
    {
        var store = NewStore();
        using var source = Generator.Generate(KeyType.Ed25519);
        await store.ImportAsync(new KeyImportRequest(NewOperationId(), "byok", TransferableKeyMaterial.FromKeyPair(source)));

        using var other = Generator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(other);

        var act = () => store.ImportAsync(new KeyImportRequest(NewOperationId(), "byok", material));
        await act.Should().ThrowAsync<InvalidOperationException>();

        store.ReaderEntries.Should().Be(1);
        material.IsConsumed.Should().BeFalse("a pre-acceptance failure leaves the material usable for one retry");
    }

    [Fact]
    public void AFailingReaderStillSpendsTheMaterial()
    {
        using var source = Generator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(source);

        material.Invoking(m => m.Consume<int>((_, _, _) => throw new InvalidOperationException("wrap failed")))
            .Should().Throw<InvalidOperationException>();

        material.IsConsumed.Should().BeTrue(
            "material exposed to a store is spent whether or not the store's ingestion completed");
    }

    [Fact]
    public void ANullReader_IsAParameterFault()
    {
        using var source = Generator.Generate(KeyType.Ed25519);
        using var material = TransferableKeyMaterial.FromKeyPair(source);

        material.Invoking(m => m.Consume<int>(null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("read");
    }

    [Fact]
    public async Task AnExternalStore_ListsItsKeysWithInstanceIds_AndCanBuildAKeyInstanceSigner()
    {
        // Issue #117: ListKeysAsync is the alias-to-instance discovery path, and KeyInstanceSigner's
        // public constructor is what a third-party store returns from CreateSignerAsync. This
        // assembly has no InternalsVisibleTo grant, so compiling the construction is the proof.
        var store = NewStore();
        using var source = Generator.Generate(KeyType.Ed25519);
        var result = await store.ImportAsync(new KeyImportRequest(
            NewOperationId(), "byok", TransferableKeyMaterial.FromKeyPair(source)));

        var listed = await store.ListKeysAsync();

        var info = listed.Should().ContainSingle().Subject;
        info.InstanceId.Should().Be(result.Info.InstanceId);
        // A store passes the Sign capability it advertises for the key; this one advertises none,
        // so the test builds the one a signing store would.
        var signer = new KeyInstanceSigner(
            store, info, new KeyStoreCapability(KeyType.Ed25519, KeyStoreOperation.Sign, KeyStoreAlgorithms.Ed25519, 1024));
        signer.PublicKey.ToArray().Should().Equal(source.PublicKey);

        // This store does not sign, and refuses with NotSupportedException rather than the
        // taxonomy; the signer reports that as Unavailable, with the store's exception inside.
        var thrown = await FluentActions.Awaiting(() => signer.SignAsync("x"u8.ToArray()))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        thrown.Which.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.Which.InnerException.Should().BeOfType<NotSupportedException>();
    }

    [Fact]
    public async Task AnExternalStore_ImplementsTheAliasOnlyLookup_ThroughTheInterface()
    {
        // Issue #118: GetInfoAsync(alias) moved from the removed IKeyStore onto ICapableKeyStore.
        // An out-of-assembly store implements it, and a caller holding only the interface learns
        // the instance id an alias holds from it.
        ICapableKeyStore store = NewStore();
        using var source = Generator.Generate(KeyType.Ed25519);
        using var material = TransferableKeyMaterial.FromKeyPair(source);
        var result = await store.ImportAsync(new KeyImportRequest(NewOperationId(), "byok", material));

        var info = await store.GetInfoAsync("byok");

        info.Should().NotBeNull();
        info!.InstanceId.Should().Be(result.Info.InstanceId);
        info.Should().Be(result.Info);
        (await store.GetInfoAsync("absent")).Should().BeNull();
    }

    [Theory]
    [InlineData("empty")]
    [InlineData("control character")]
    [InlineData("lone high surrogate")]
    [InlineData("257 ASCII bytes")]
    [InlineData("86 chars, 258 UTF-8 bytes")]
    public async Task TheAliasOnlyLookup_RefusesAnInvalidAlias_NamingIt_EvenOnAnEmptyStore(string @case)
    {
        // The documented contract, as a third-party store implements it: an invalid alias is an
        // argument fault naming `alias`, not a miss. Keyed by case name because xUnit's theory
        // serialization would turn a lone surrogate into U+FFFD.
        var alias = InvalidAlias(@case);
        ICapableKeyStore store = NewStore();

        await FluentActions.Awaiting(() => store.GetInfoAsync(alias))
            .Should().ThrowExactlyAsync<ArgumentException>(@case).WithParameterName("alias");
        await FluentActions.Awaiting(() => store.GetInfoAsync(null!))
            .Should().ThrowExactlyAsync<ArgumentNullException>().WithParameterName("alias");
    }

    [Theory]
    [InlineData("null")]
    [InlineData("empty")]
    [InlineData("control character")]
    [InlineData("lone high surrogate")]
    [InlineData("257 ASCII bytes")]
    [InlineData("86 chars, 258 UTF-8 bytes")]
    public async Task AnImportUnderAnInvalidAlias_IsRefusedBeforeTheRead_AndTheMaterialStaysUsable(string @case)
    {
        // #126 review follow-up: the import used to accept an alias its own lookup refuses (an
        // empty alias consumed the material and listed a key no lookup could reach). Import and
        // lookup now share one rule, and import applies it before accepting, as the reference
        // store does. Keyed by case name for the same xUnit serialization reason as above.
        var alias = InvalidAlias(@case);
        var store = NewStore();
        using var source = Generator.Generate(KeyType.Ed25519);
        var expectedPrivateKey = source.PrivateKey;
        var material = TransferableKeyMaterial.FromKeyPair(source);

        await FluentActions.Awaiting(() => store.ImportAsync(new KeyImportRequest(NewOperationId(), alias, material)))
            .Should().ThrowAsync<ArgumentException>(@case).WithParameterName("request");

        store.ReaderEntries.Should().Be(0, "a refused alias is refused before the read");
        material.IsConsumed.Should().BeFalse("nothing was accepted, so nothing was spent");
        (await store.ListKeysAsync()).Should().BeEmpty();

        // Usable, not merely unconsumed: the same material imports under a valid alias, and the
        // true secret crosses.
        await store.ImportAsync(new KeyImportRequest(NewOperationId(), "byok", material));
        store.ReaderEntries.Should().Be(1);
        store.Unwrap("byok").Should().Equal(expectedPrivateKey);
    }

    // The invalid aliases the import and lookup theories share, keyed by case name. The two
    // length rows sit just past the fixture's advertised Import bound: 257 ASCII bytes, and 86
    // three-byte characters (258 UTF-8 bytes) that a character count would let through.
    private static string InvalidAlias(string @case) => @case switch
    {
        "null" => null!,
        "empty" => "",
        "control character" => "a\u0000b",
        "lone high surrogate" => "a\uD800",
        "257 ASCII bytes" => new string('a', WrappingExternalKeyStore.MaxAliasBytes + 1),
        "86 chars, 258 UTF-8 bytes" => string.Concat(Enumerable.Repeat("€", 86)),
        _ => throw new ArgumentOutOfRangeException(nameof(@case), @case, null),
    };

    [Theory]
    [InlineData("256 ASCII bytes")]
    [InlineData("85 three-byte chars and one ASCII, 256 UTF-8 bytes")]
    public async Task AnAliasOfExactlyTheAdvertisedBound_IsImportedAndLookedUp(string @case)
    {
        var alias = @case.StartsWith("256", StringComparison.Ordinal)
            ? new string('a', WrappingExternalKeyStore.MaxAliasBytes)
            : string.Concat(Enumerable.Repeat("€", 85)) + "a";
        System.Text.Encoding.UTF8.GetByteCount(alias).Should().Be(WrappingExternalKeyStore.MaxAliasBytes);
        var store = NewStore();
        (await store.GetCapabilitiesAsync()).Capabilities.Should().ContainSingle()
            .Which.MaxInputBytes.Should().Be(WrappingExternalKeyStore.MaxAliasBytes, "the bound the store publishes");
        using var source = Generator.Generate(KeyType.Ed25519);

        var result = await store.ImportAsync(
            new KeyImportRequest(NewOperationId(), alias, TransferableKeyMaterial.FromKeyPair(source)));

        result.Info.Alias.Should().Be(alias);
        (await store.GetInfoAsync(alias)).Should().BeSameAs(result.Info);
    }

    [Fact]
    public async Task TheAliasOnlyLookup_HonorsAnAlreadyCancelledToken_AfterTheArgumentChecks()
    {
        ICapableKeyStore store = NewStore();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        (await FluentActions.Awaiting(() => store.GetInfoAsync("absent", cts.Token))
                .Should().ThrowAsync<OperationCanceledException>())
            .Which.CancellationToken.Should().Be(cts.Token);
        await FluentActions.Awaiting(() => store.GetInfoAsync("", cts.Token))
            .Should().ThrowExactlyAsync<ArgumentException>("an argument fault is reported ahead of the token")
            .WithParameterName("alias");
    }
}
