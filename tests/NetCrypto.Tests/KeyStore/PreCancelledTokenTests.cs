using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #48 — a token already cancelled when the call is made is honored by the key-store
/// members that used to ignore it: the call throws <see cref="OperationCanceledException"/>
/// before it reads a stored key, generates a key, or reaches a provider, and has no effect. The
/// store's own checks on the call (arguments, disposal, algorithm, capability, input bounds)
/// still run first, so an invalid request reports its own fault rather than the cancellation.
/// </summary>
public class PreCancelledTokenTests
{
    private static readonly byte[] Payload = "payload"u8.ToArray();

    // ------------------------------------------------------------ capable store: request-based members

    [Fact]
    public async Task SignAsync_Request_PreCancelled_ThrowsBeforeTheProvider()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload), cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
        crypto.SignCalls.Should().Be(0, "a token cancelled before the call must stop it before the provider");
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_Request_PreCancelled_ThrowsBeforeTheProvider()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, peer.PublicKey), cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
        crypto.AgreeCalls.Should().Be(0, "a token cancelled before the call must stop it before the provider");
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task SignBbsAsync_PreCancelled_ThrowsBeforeTheProvider()
    {
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Bls12381G2);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.SignBbsAsync(
            new KeyBbsSignRequest(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
                ["message"u8.ToArray()], "header"u8.ToArray()), cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
        bbs.SignCalls.Should().Be(0, "a token cancelled before the call must stop it before the provider");
    }

    [Fact]
    public async Task GetInfoAsync_ByInstance_PreCancelled_Throws()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.GetInfoAsync(alias, instanceId, cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    [Fact]
    public async Task GetInfoAsync_ByAlias_PreCancelled_Throws()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, _) = await store.SeedAsync("k", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.GetInfoAsync(alias, cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    // ------------------------------------------------------------ capable store: once the provider has the call

    [Fact]
    public async Task SignAsync_Request_CancelledWhileTheProviderRuns_StillReturnsTheSignature()
    {
        using var cts = new CancellationTokenSource();
        var crypto = new HostileCryptoProvider { ObserveKey = _ => cts.Cancel() };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var signature = await store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload), cts.Token);

        cts.IsCancellationRequested.Should().BeTrue("the provider cancelled the token while it held the call");
        crypto.SignCalls.Should().Be(1);
        var info = await store.GetInfoAsync(alias, instanceId);
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.P256, info!.PublicKey, Payload, signature, EcdsaSignatureFormat.IeeeP1363)
            .Should().BeTrue("the token is not consulted again once the provider has been invoked");
    }

    [Fact]
    public async Task SignAsync_Request_ProviderHonoringACancelledToken_SurfacesTheCancellation()
    {
        using var cts = new CancellationTokenSource();
        var crypto = new HostileCryptoProvider
        {
            ObserveKey = _ => cts.Cancel(),
            SignThrows = () => new OperationCanceledException(),
        };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var act = () => store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload), cts.Token);

        // The documented second case of the OperationCanceledException tag: the caller's token
        // really was cancelled, so the provider's cancellation is not translated to Unavailable.
        await act.Should().ThrowExactlyAsync<OperationCanceledException>();
        crypto.SignCalls.Should().Be(1);
    }

    // ------------------------------------------------------------ capable store: before the key lookup

    [Fact]
    public async Task SignAsync_Request_UnknownAlias_PreCancelled_ReportsCancellation_NotAMissingKey()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.SignAsync(
            new KeySignRequest("missing", NewInstanceId(), KeyStoreAlgorithms.Es256P1363, Payload), cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_Request_UnknownAlias_PreCancelled_ReportsCancellation_NotAMissingKey()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest("missing", NewInstanceId(), KeyStoreAlgorithms.EcdhX25519, peer.PublicKey), cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task SignBbsAsync_UnknownAlias_PreCancelled_ReportsCancellation_NotAMissingKey()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.SignBbsAsync(
            new KeyBbsSignRequest("missing", NewInstanceId(), KeyStoreAlgorithms.BbsBls12381Sha256,
                ["message"u8.ToArray()], "header"u8.ToArray()), cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    // ------------------------------------------------------------ capable store: the store's own faults win

    [Fact]
    public async Task SignAsync_Request_OversizeInput_PreCancelled_ReportsTheBound()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);
        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.P256, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es256P1363)!;
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, new byte[capability.MaxInputBytes + 1]),
            cts.Token);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        crypto.SignCalls.Should().Be(0);
    }

    [Fact]
    public async Task SignAsync_Request_UnadvertisedAlgorithm_PreCancelled_ReportsUnsupported()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.SignAsync(
            new KeySignRequest(alias, instanceId, new KeyStoreAlgorithmId("es256-nonexistent"), Payload), cts.Token);

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_Request_OversizePeerKey_PreCancelled_ReportsTheBound()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);
        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.X25519, KeyStoreOperation.KeyAgreement, KeyStoreAlgorithms.EcdhX25519)!;
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, new byte[capability.MaxInputBytes + 1]),
            cts.Token);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        crypto.AgreeCalls.Should().Be(0);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task SignBbsAsync_OversizeMessages_PreCancelled_ReportsTheBound()
    {
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Bls12381G2);
        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.Bls12381G2, KeyStoreOperation.BbsSign, KeyStoreAlgorithms.BbsBls12381Sha256)!;
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        // One header byte plus a message of exactly the bound: the excess is only visible once
        // the message loop has summed it, which is the check the token must not pre-empt.
        var act = () => store.SignBbsAsync(
            new KeyBbsSignRequest(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
                [new byte[capability.MaxInputBytes]], new byte[1]), cts.Token);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        bbs.SignCalls.Should().Be(0);
    }

    [Fact]
    public async Task GetInfoAsync_ByInstance_EmptyAlias_PreCancelled_ReportsTheAlias()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.GetInfoAsync("", NewInstanceId(), cts.Token);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("alias");
    }

    [Fact]
    public async Task SignAsync_Request_DisposedStore_PreCancelled_ReportsDisposal()
    {
        var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);
        store.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload), cts.Token);

        await act.Should().ThrowAsync<ObjectDisposedException>();
    }

    // ------------------------------------------------------------ capable store: request-based mutations

    // How long a holder keeps the store's lock before giving up. Longer than every wait the
    // helpers make while it holds (at most about 40 s), so a call that queues for the lock fails
    // its bounded join first. A holder that does give up fails the test: once it has released
    // the lock on its own, a call that finishes proves nothing (the PR #124 review P2-2 pattern).
    private static readonly TimeSpan HolderBound = TimeSpan.FromSeconds(60);

    public static TheoryData<string> RequestMutations() => new(GenerateRequest, ImportRequest, DeleteRequest);

    [Theory]
    [MemberData(nameof(RequestMutations))]
    public async Task RequestMutation_PreCancelled_ReportsTheCallersCancellation_AndHasNoEffect(string member)
    {
        // The request-based mutations check the token only under the backend lock, after the
        // replay lookup, so a replay is still answered (CapableKeyStoreBoundaryTests,
        // MutationClockTests). A fresh request with a cancelled token reports the caller's own
        // cancellation there: no key is generated, the material is not read, nothing is deleted
        // and no receipt is written.
        using var fixture = new Fixture();
        using var seeded = await SeedKeysAsync(fixture.Store);
        var generatedBefore = fixture.Generator.GenerateCalls;
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await ShouldBeCancelledBy(() => Call(fixture.Store, member, seeded, cts.Token), cts.Token);

        await ShouldHaveChangedNothingAsync(fixture, seeded, generatedBefore, "ed", "k1", "x");
    }

    // ------------------------------------------------------------ capable store: argument faults win on every member

    public static TheoryData<string, string> AliasTakingMembers() => new()
    {
        { GenerateRequest, "request" },
        { ImportRequest, "request" },
        { DeleteRequest, "request" },
        { GetInfoByAlias, "alias" },
        { SignRequest, "request" },
        { SignDigestRequest, "request" },
        { CreateSignerRequest, "alias" },
        { AgreeRequest, "request" },
        // The alias is checked before the BBS capability lookup, so this needs no native library.
        { SignBbsRequest, "request" },
    };

    [Theory]
    [MemberData(nameof(AliasTakingMembers))]
    public async Task EmptyAlias_PreCancelled_ReportsTheAlias(string member, string parameterName)
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var material = TransferableKeyMaterial.FromKeyPair(source);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => CallWithAlias(store, member, "", material, cts.Token);

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName(parameterName);
        material.IsConsumed.Should().BeFalse("an import refused for its alias leaves the material with the caller");
    }

    [Fact]
    public async Task ImportAsync_Request_NullMaterial_PreCancelled_ReportsTheRequest()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", null!), cts.Token);

        await act.Should().ThrowExactlyAsync<ArgumentNullException>().WithParameterName("request");
    }

    [Fact]
    public async Task SignDigestAsync_Request_ShortDigest_PreCancelled_ReportsTheRequest()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k1", KeyType.Secp256k1);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, new byte[31]), cts.Token);

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
    }

    [Fact]
    public async Task GenerateAsync_Request_UndefinedKeyType_PreCancelled_ReportsTheRequest()
    {
        var generator = new RecordingKeyGenerator();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId(Namespace), generator, CapableStoreTestSupport.CryptoProvider);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        // Built past the record's own accessor, which refuses (KeyType)999 (issue #78).
        var act = () => store.GenerateAsync(
            CapableStoreTestSupport.GenerateRequestBypassingValidation("k", (KeyType)999), cts.Token);

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
        generator.GenerateCalls.Should().Be(0);
    }

    // ------------------------------------------------------------ disposal is reported before cancellation

    public static TheoryData<string> StoreDisposalCases() => new(
        SignRequest, SignBbsRequest, AgreeRequest, GetInfoByAlias, GetInfoByInstance, GetMutationOutcome,
        SignDigestRequest, CreateSignerRequest, ListKeys, GenerateRequest, ImportRequest, DeleteRequest);

    [Theory]
    [MemberData(nameof(StoreDisposalCases))]
    public async Task DisposedStore_PreCancelled_ReportsDisposal(string member)
    {
        using var fixture = new Fixture();
        using var seeded = await SeedKeysAsync(fixture.Store);
        // The store sits over a shared backend that stays alive, so only the store's own check can
        // report this.
        fixture.DisposeStore();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => Call(fixture.Store, member, seeded, cts.Token);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    public static TheoryData<string> BackendDisposalCases() => new(
        SignRequest, AgreeRequest, GetInfoByAlias, GetInfoByInstance, GetMutationOutcome,
        SignDigestRequest, CreateSignerRequest, ListKeys, GenerateRequest, ImportRequest, DeleteRequest);

    [Theory]
    [MemberData(nameof(BackendDisposalCases))]
    public async Task DisposedSharedBackend_PreCancelled_ReportsDisposal(string member)
    {
        using var fixture = new Fixture();
        using var seeded = await SeedKeysAsync(fixture.Store);
        fixture.Backend.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => Call(fixture.Store, member, seeded, cts.Token);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task DisposedSharedBackend_PreCancelled_SignBbsAsync_ReportsDisposal()
    {
        // Separate from the theory: this member reaches its backend check only after the BBS
        // capability lookup, which needs the native library.
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: CapableStoreTestSupport.BbsProvider);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Bls12381G2);
        backend.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.SignBbsAsync(
            new KeyBbsSignRequest(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
                ["message"u8.ToArray()], "header"u8.ToArray()), cts.Token);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    // ------------------------------------------------------------ remaining argument faults win

    [Fact]
    public async Task GetInfoAsync_ByInstance_DefaultInstanceId_PreCancelled_ReportsTheInstanceId()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.GetInfoAsync("k", default, cts.Token);

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("instanceId");
    }

    // ------------------------------------------------------------ interrupted while waiting for the lock

    [Fact]
    public async Task RequestGenerate_InterruptedWhileWaitingForTheLock_GeneratesNothing_AndHasNoEffect()
    {
        // A request generate runs the key generator only under the backend lock, after its replay,
        // token and alias checks, so an interrupt that ends its wait for the lock leaves no
        // generated pair behind to wipe, and stores and records nothing.
        using var fixture = new Fixture();
        var holder = await fixture.Store.SeedAsync("holder", KeyType.P256);
        var generatedBefore = fixture.Generator.GenerateCalls;
        var operationId = CapableStoreTestSupport.NewOperationId();

        var waiterFault = RunAgainstAHeldLock(
            fixture.Store, fixture.Crypto, holder,
            () => fixture.Store.GenerateAsync(
                new KeyGenerateRequest(operationId, "generated", KeyType.Ed25519), CancellationToken.None),
            onWaiterBlocked: waiter => waiter.Interrupt());

        waiterFault.Should().BeOfType<ThreadInterruptedException>("the interrupt reached the call while it waited for the lock");
        fixture.Generator.GenerateCalls.Should().Be(generatedBefore, "the generator runs only once the lock is held");
        (await fixture.Store.ListAliasesAsync()).Should().BeEquivalentTo(new[] { "holder" }, "the interrupted generate added nothing");
        (await fixture.Store.GetMutationOutcomeAsync(KeyMutationKind.Generate, operationId))
            .Should().BeNull("the interrupted generate recorded nothing");
    }

    // ------------------------------------------------------------ cancelled while waiting for the lock

    /// <summary>
    /// Every member that takes the backend lock, the request-based mutations included. An alias
    /// that already exists is state the waiter may only reach after the checks under the lock,
    /// so the duplicate-alias fault must not win over them.
    /// </summary>
    private static readonly string[] InLockMembers =
    [
        SignRequest, AgreeRequest, GetInfoByAlias, GetInfoByInstance, GetMutationOutcome,
        SignDigestRequest, CreateSignerRequest, ListKeys,
        GenerateRequest, ImportRequest, DeleteRequest,
        GenerateExistingAlias, ImportExistingAlias,
    ];

    public static TheoryData<string> LockWaitCases() => new(InLockMembers);

    [Theory]
    [MemberData(nameof(LockWaitCases))]
    public async Task CancelledWhileWaitingForTheLock_ReportsCancellation_AndHasNoEffect(string member)
    {
        using var fixture = new Fixture();
        using var seeded = await SeedKeysAsync(fixture.Store);
        var holder = await fixture.Store.SeedAsync("holder", KeyType.P256);
        var generatedBefore = fixture.Generator.GenerateCalls;
        using var cts = new CancellationTokenSource();

        var waiterFault = CallWhileAnotherCallHoldsTheLock(
            fixture.Store, fixture.Crypto, holder, ct => Call(fixture.Store, member, seeded, ct), cts);

        // The token is re-checked under the lock: for the mutations, before the generator runs,
        // the material is read, the alias is checked, or the key is removed.
        waiterFault.Should().BeOfType<OperationCanceledException>()
            .Which.CancellationToken.Should().Be(cts.Token, "the waiter's own token was cancelled while it waited");
        fixture.Crypto.SignCalls.Should().Be(1, "only the call holding the lock reached the signing provider");
        fixture.Crypto.AgreeCalls.Should().Be(0, "the cancelled call did not reach the agreement provider");
        await ShouldHaveChangedNothingAsync(fixture, seeded, generatedBefore, "ed", "k1", "x", "holder");
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task SignBbsAsync_CancelledWhileWaitingForTheLock_ReportsCancellation_AndHasNoEffect()
    {
        var crypto = new HostileCryptoProvider();
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto, bbs);
        var holder = await store.SeedAsync("holder", KeyType.P256);
        var (alias, instanceId) = await store.SeedAsync("bbs", KeyType.Bls12381G2);
        using var cts = new CancellationTokenSource();

        var waiterFault = CallWhileAnotherCallHoldsTheLock(
            store, crypto, holder,
            ct => store.SignBbsAsync(
                new KeyBbsSignRequest(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
                    ["message"u8.ToArray()], "header"u8.ToArray()), ct),
            cts);

        waiterFault.Should().BeOfType<OperationCanceledException>()
            .Which.CancellationToken.Should().Be(cts.Token, "the waiter's own token was cancelled while it waited");
        bbs.SignCalls.Should().Be(0, "the cancelled call did not reach the BBS provider");
        crypto.SignCalls.Should().Be(1, "only the call holding the lock reached the signing provider");
    }

    // ------------------------------------------------------------ disposed while waiting for the lock

    private static readonly string[] Disposals = ["store", "backend"];

    public static TheoryData<string, string> InLockDisposalCases()
    {
        var data = new TheoryData<string, string>();
        foreach (var disposed in Disposals)
        {
            foreach (var member in InLockMembers)
                data.Add(disposed, member);
        }

        return data;
    }

    public static TheoryData<string> DisposalKinds() => new(Disposals);

    [Theory]
    [MemberData(nameof(InLockDisposalCases))]
    public async Task DisposedWhileWaitingForTheLock_ReportsDisposalAheadOfCancellation_AndHasNoEffect(
        string disposed, string member)
    {
        using var fixture = new Fixture();
        using var seeded = await SeedKeysAsync(fixture.Store);
        var holder = await fixture.Store.SeedAsync("holder", KeyType.P256);
        var generatedBefore = fixture.Generator.GenerateCalls;
        using var cts = new CancellationTokenSource();

        // The waiter passes its checks before the lock with a live token, store and backend.
        // While it is blocked on the lock, the test cancels its token and the holder, still
        // holding the lock, disposes the store (over a shared backend, so the backend lives on)
        // or the backend. Only the checks made under the lock see either event, and disposal must
        // win over the cancellation. Without the backend check, a request mutation would commit
        // a key to a backend whose Dispose has already run, where it would never be wiped.
        var waiterFault = RunAgainstAHeldLock(
            fixture.Store, fixture.Crypto, holder,
            () => Call(fixture.Store, member, seeded, cts.Token),
            onWaiterBlocked: _ => cts.Cancel(),
            holderBeforeReturning: disposed == "store" ? fixture.DisposeStore : fixture.Backend.Dispose);

        waiterFault.Should().BeOfType<ObjectDisposedException>(
            $"a {disposed} disposed while the call waited is reported ahead of the cancellation");
        fixture.Crypto.SignCalls.Should().Be(1, "only the call holding the lock reached the signing provider");
        fixture.Crypto.AgreeCalls.Should().Be(0, "the waiter did not reach the agreement provider");

        if (disposed == "backend")
        {
            // Dispose emptied the backend's maps under the lock; nothing the waiter did may have
            // written to them since.
            fixture.Generator.GenerateCalls.Should().Be(generatedBefore, "the refused call ran no key generator");
            seeded.ImportMaterial.IsConsumed.Should().BeFalse("transferred material that never reached acceptance stays the caller's");
            seeded.ImportMaterial.ReadCount.Should().Be(0, "a refused import never reads the material");
            fixture.Backend.Keys.Should().BeEmpty("nothing is stored in a backend after its Dispose has run");
            fixture.Backend.Ledger.Should().BeEmpty("nothing is recorded in a backend after its Dispose has run");
        }
        else
        {
            await ShouldHaveChangedNothingAsync(fixture, seeded, generatedBefore, "ed", "k1", "x", "holder");
        }
    }

    [Theory]
    [Trait("Category", "NativeFFI")]
    [MemberData(nameof(DisposalKinds))]
    public async Task SignBbsAsync_DisposedWhileWaitingForTheLock_ReportsDisposalAheadOfCancellation(string disposed)
    {
        var crypto = new HostileCryptoProvider();
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto, bbs);
        var holder = await store.SeedAsync("holder", KeyType.P256);
        var (alias, instanceId) = await store.SeedAsync("bbs", KeyType.Bls12381G2);
        using var cts = new CancellationTokenSource();

        var waiterFault = RunAgainstAHeldLock(
            store, crypto, holder,
            () => store.SignBbsAsync(
                new KeyBbsSignRequest(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
                    ["message"u8.ToArray()], "header"u8.ToArray()), cts.Token),
            onWaiterBlocked: _ => cts.Cancel(),
            holderBeforeReturning: disposed == "store" ? store.Dispose : backend.Dispose);

        waiterFault.Should().BeOfType<ObjectDisposedException>(
            $"a {disposed} disposed while the call waited is reported ahead of the cancellation");
        bbs.SignCalls.Should().Be(0, "the waiter did not reach the BBS provider");
    }

    public static TheoryData<string, bool> ReplayCases()
    {
        var data = new TheoryData<string, bool>();
        foreach (var member in new[] { GenerateRequest, ImportRequest, DeleteRequest })
        {
            data.Add(member, false);
            data.Add(member, true);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(ReplayCases))]
    public async Task StoreDisposedWhileAReplayWaits_ReportsDisposal_AndAnswersNothing(string member, bool conflicting)
    {
        using var fixture = new Fixture();
        using var seeded = await SeedKeysAsync(fixture.Store);
        var holder = await fixture.Store.SeedAsync("holder", KeyType.P256);

        // Commit the mutation once, so the waiter's request reuses an operation id the store has a
        // receipt for. The identical request is a replay; a different one under the same id is an
        // idempotency conflict. Disposal is checked before that lookup, so a store disposed while
        // the request waited answers neither. A replayed import would otherwise destroy the
        // caller's material.
        await CommitOriginalAsync(fixture.Store, member, seeded);
        var aliasesBefore = await fixture.Store.ListAliasesAsync();
        using var cts = new CancellationTokenSource();

        var waiterFault = RunAgainstAHeldLock(
            fixture.Store, fixture.Crypto, holder,
            conflicting
                ? () => CallConflicting(fixture.Store, member, seeded, cts.Token)
                : () => Call(fixture.Store, member, seeded, cts.Token),
            onWaiterBlocked: _ => cts.Cancel(),
            holderBeforeReturning: fixture.DisposeStore);

        waiterFault.Should().BeOfType<ObjectDisposedException>(
            "a store disposed while the request waited answers no replay and reports no conflict");
        if (member == ImportRequest)
        {
            // An answered import replay discards (destroys) the offered material without reading
            // it, so IsConsumed is the observable that distinguishes refused from answered.
            seeded.ImportMaterial.IsConsumed.Should().BeFalse("a refused replay does not destroy the caller's material");
        }
        using var observer = CapableStoreTestSupport.NewStore(fixture.Backend, Namespace);
        (await observer.ListAliasesAsync()).Should().BeEquivalentTo(aliasesBefore, "the refused request changed nothing");
    }

    [Fact]
    public async Task OwnedStoreDisposedWhileACallWaits_ReportsDisposal()
    {
        var crypto = new HostileCryptoProvider();
        // The default constructor: the store owns its backend, so Dispose also disposes the
        // backend, and that needs the lock the holder has.
        var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto);
        var holder = await store.SeedAsync("holder", KeyType.P256);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);
        Exception? disposerFault = null;
        var disposer = new Thread(() =>
        {
            try
            {
                store.Dispose();
            }
            catch (Exception ex)
            {
                disposerFault = ex;
            }
        }) { IsBackground = true };

        // Dispose marks the store disposed at once, then blocks on the lock to dispose the backend.
        // Whichever of the waiter and the disposer gets the lock first, the waiter must find the
        // store already disposed.
        var waiterFault = RunAgainstAHeldLock(
            store, crypto, holder,
            () => store.SignAsync(
                new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload), CancellationToken.None),
            onWaiterBlocked: _ =>
            {
                disposer.Start();
                WaitUntilBlocked(disposer).Should().BeTrue("Dispose must block on the lock the holder has, within 10 s");
            });

        disposer.Join(TimeSpan.FromSeconds(10)).Should().BeTrue("Dispose must finish once the lock is free");
        disposerFault.Should().BeNull("disposing the store must succeed");
        waiterFault.Should().BeOfType<ObjectDisposedException>(
            "a store disposed while the call waited is reported, whether or not the store owns its backend");
        crypto.SignCalls.Should().Be(1, "only the call holding the lock reached the signing provider");
    }

    /// <summary>The committed request's operation id, with a different alias: an idempotency conflict.</summary>
    private static Task CallConflicting(CapableInMemoryKeyStore store, string member, Seeded seeded, CancellationToken ct) => member switch
    {
        GenerateRequest => store.GenerateAsync(
            new KeyGenerateRequest(seeded.GenerateOperationId, "conflicting", KeyType.Ed25519), ct),
        ImportRequest => store.ImportAsync(
            new KeyImportRequest(seeded.ImportOperationId, "conflicting", seeded.ImportMaterial), ct),
        DeleteRequest => store.DeleteAsync(
            new KeyDeleteRequest(seeded.DeleteOperationId, seeded.Secp256k1.Alias, seeded.Secp256k1.InstanceId), ct),
        _ => throw new ArgumentOutOfRangeException(nameof(member), member, "Not a request-based mutation."),
    };

    private static Task CommitOriginalAsync(CapableInMemoryKeyStore store, string member, Seeded seeded) => member switch
    {
        GenerateRequest => store.GenerateAsync(
            new KeyGenerateRequest(seeded.GenerateOperationId, "generated-request", KeyType.Ed25519)),
        ImportRequest => store.ImportAsync(
            new KeyImportRequest(seeded.ImportOperationId, "imported-request",
                TransferableKeyMaterial.FromKeyPair(seeded.ImportMaterialPair))),
        DeleteRequest => store.DeleteAsync(
            new KeyDeleteRequest(seeded.DeleteOperationId, seeded.Ed25519.Alias, seeded.Ed25519.InstanceId)),
        _ => throw new ArgumentOutOfRangeException(nameof(member), member, "Not a request-based mutation."),
    };

    // ------------------------------------------------------------ cancelled while waiting, for an alias that does not exist

    public static TheoryData<string> KeyLookupCases() => new(
        SignRequest, AgreeRequest, GetInfoByAlias, GetInfoByInstance, SignDigestRequest, CreateSignerRequest, DeleteRequest);

    [Theory]
    [MemberData(nameof(KeyLookupCases))]
    public async Task CancelledWhileWaitingForTheLock_UnknownAlias_ReportsCancellation_NotAMissingKey(string member)
    {
        using var fixture = new Fixture();
        var holder = await fixture.Store.SeedAsync("holder", KeyType.P256);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        using var missing = Seeded.Missing(peer.PublicKey);
        using var cts = new CancellationTokenSource();

        var waiterFault = CallWhileAnotherCallHoldsTheLock(
            fixture.Store, fixture.Crypto, holder, ct => Call(fixture.Store, member, missing, ct), cts);

        // The token is re-checked under the lock before the alias is looked up, so the caller
        // learns about its own cancellation, not about a missing key (or a null result, or a
        // delete that found nothing to delete).
        waiterFault.Should().BeOfType<OperationCanceledException>()
            .Which.CancellationToken.Should().Be(cts.Token, "the waiter's own token was cancelled while it waited");
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task SignBbsAsync_CancelledWhileWaitingForTheLock_UnknownAlias_ReportsCancellation_NotAMissingKey()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto, new HostileBbsProvider());
        var holder = await store.SeedAsync("holder", KeyType.P256);
        using var cts = new CancellationTokenSource();

        var waiterFault = CallWhileAnotherCallHoldsTheLock(
            store, crypto, holder,
            ct => store.SignBbsAsync(
                new KeyBbsSignRequest("missing", NewInstanceId(), KeyStoreAlgorithms.BbsBls12381Sha256,
                    ["message"u8.ToArray()], "header"u8.ToArray()), ct),
            cts);

        waiterFault.Should().BeOfType<OperationCanceledException>()
            .Which.CancellationToken.Should().Be(cts.Token, "the waiter's own token was cancelled while it waited");
    }

    // ------------------------------------------------------------ an already-cancelled call does not queue for the lock

    /// <summary>
    /// The members that check the token before they take the lock. The request-based mutations
    /// are absent by contract: they check it only under the lock, after the replay lookup, so a
    /// recognized replay is still answered (the cancellation paragraph of the
    /// <see cref="CapableInMemoryKeyStore"/> remarks). A cancelled one therefore waits for the
    /// lock, and <see cref="RequestMutation_PreCancelled_ReportsTheCallersCancellation_AndHasNoEffect"/>
    /// pins what it reports once it has it.
    /// </summary>
    public static TheoryData<string> PreLockCases() => new(
        SignRequest, AgreeRequest, GetInfoByAlias, GetInfoByInstance, GetMutationOutcome,
        SignDigestRequest, CreateSignerRequest, ListKeys);

    [Theory]
    [MemberData(nameof(PreLockCases))]
    public async Task PreCancelled_ReturnsWhileAnotherCallHoldsTheLock(string member)
    {
        using var fixture = new Fixture();
        using var seeded = await SeedKeysAsync(fixture.Store);
        var holder = await fixture.Store.SeedAsync("holder", KeyType.P256);
        var generated = fixture.Generator.GenerateCalls;
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var (finishedWhileHeld, waiterFault) = CallWhileTheLockIsHeld(
            fixture.Store, fixture.Crypto, holder, () => Call(fixture.Store, member, seeded, cts.Token));

        finishedWhileHeld.Should().BeTrue(
            "an already-cancelled call is refused before it takes the lock, so it does not queue behind the holder");
        waiterFault.Should().BeOfType<OperationCanceledException>()
            .Which.CancellationToken.Should().Be(cts.Token, "the waiter's own token was already cancelled");
        fixture.Crypto.SignCalls.Should().Be(1, "only the call holding the lock reached the signing provider");
        fixture.Crypto.AgreeCalls.Should().Be(0, "the cancelled call did not reach the agreement provider");
        fixture.Generator.GenerateCalls.Should().Be(generated, "the cancelled call generated nothing");
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task SignBbsAsync_PreCancelled_ReturnsWhileAnotherCallHoldsTheLock()
    {
        var crypto = new HostileCryptoProvider();
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto, bbs);
        var holder = await store.SeedAsync("holder", KeyType.P256);
        var (alias, instanceId) = await store.SeedAsync("bbs", KeyType.Bls12381G2);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var (finishedWhileHeld, waiterFault) = CallWhileTheLockIsHeld(
            store, crypto, holder,
            () => store.SignBbsAsync(
                new KeyBbsSignRequest(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
                    ["message"u8.ToArray()], "header"u8.ToArray()), cts.Token));

        finishedWhileHeld.Should().BeTrue(
            "an already-cancelled call is refused before it takes the lock, so it does not queue behind the holder");
        waiterFault.Should().BeOfType<OperationCanceledException>()
            .Which.CancellationToken.Should().Be(cts.Token, "the waiter's own token was already cancelled");
        bbs.SignCalls.Should().Be(0, "the cancelled call did not reach the BBS provider");
    }

    // ------------------------------------------------------------ KeyPairSigner

    [Fact]
    public async Task KeyPairSigner_SignAsync_PreCancelled_ThrowsBeforeTheProvider()
    {
        var crypto = new HostileCryptoProvider();
        using var signer = new KeyPairSigner(CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519), crypto);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await ShouldBeCancelledBy(() => signer.SignAsync(Payload, cts.Token), cts.Token);
        crypto.SignCalls.Should().Be(0, "a token cancelled before the call stops it before the provider");
    }

    [Fact]
    public async Task KeyPairSigner_SignDigestAsync_PreCancelled_Throws()
    {
        using var signer = new KeyPairSigner(
            CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1), CapableStoreTestSupport.CryptoProvider);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await ShouldBeCancelledBy(() => signer.SignDigestAsync(SHA256.HashData(Payload), cts.Token), cts.Token);
    }

    // A key pair the signer does not own, which its owner disposed elsewhere, is a fault that only
    // taking the private key out of the pair can reveal: the pair refuses to lend it. The token is
    // checked before that, so a cancelled call reports the cancellation, not the pair's disposal.
    // A check placed after the provider call, or inside the lending callback, would report the
    // disposal instead. (SignDigestAsync still reads the key type first, from the pair's public
    // metadata, which a disposed pair still answers.)

    [Fact]
    public async Task KeyPairSigner_SignAsync_PreCancelled_ReportsCancellation_NotTheKeyPairsDisposal()
    {
        var crypto = new HostileCryptoProvider();
        var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var signer = new KeyPairSigner(pair, crypto, ownsKeyPair: false);
        pair.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await ShouldBeCancelledBy(() => signer.SignAsync(Payload, cts.Token), cts.Token);
        crypto.SignCalls.Should().Be(0, "nothing is signed");
    }

    [Fact]
    public async Task KeyPairSigner_SignDigestAsync_PreCancelled_ReportsCancellation_NotTheKeyPairsDisposal()
    {
        var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        using var signer = new KeyPairSigner(pair, CapableStoreTestSupport.CryptoProvider, ownsKeyPair: false);
        pair.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await ShouldBeCancelledBy(() => signer.SignDigestAsync(SHA256.HashData(Payload), cts.Token), cts.Token);
    }

    [Fact]
    public async Task KeyPairSigner_SignAsync_DisposedSigner_PreCancelled_ReportsDisposal()
    {
        var signer = new KeyPairSigner(
            CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1), CapableStoreTestSupport.CryptoProvider);
        signer.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => signer.SignAsync(Payload, cts.Token);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>("the signer's disposal is reported before the cancellation");
    }

    [Fact]
    public async Task KeyPairSigner_SignDigestAsync_DisposedSigner_PreCancelled_ReportsDisposal()
    {
        var signer = new KeyPairSigner(
            CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1), CapableStoreTestSupport.CryptoProvider);
        signer.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => signer.SignDigestAsync(SHA256.HashData(Payload), cts.Token);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>("the signer's disposal is reported before the cancellation");
    }

    [Fact]
    public async Task KeyPairSigner_SignDigestAsync_ShortDigest_PreCancelled_ReportsTheDigest()
    {
        using var signer = new KeyPairSigner(
            CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1), CapableStoreTestSupport.CryptoProvider);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => signer.SignDigestAsync(new byte[31], cts.Token);

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("digest32");
    }

    [Fact]
    public async Task KeyPairSigner_SignDigestAsync_NotSecp256k1_PreCancelled_ReportsUnsupported()
    {
        using var signer = new KeyPairSigner(
            CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519), CapableStoreTestSupport.CryptoProvider);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => signer.SignDigestAsync(SHA256.HashData(Payload), cts.Token);

        await act.Should().ThrowExactlyAsync<NotSupportedException>(
            "a key that cannot do recoverable signing is reported before the cancellation");
    }

    [Fact]
    public async Task KeyPairSigner_SignAsync_CancelledWhileTheProviderRuns_StillReturnsTheSignature()
    {
        using var cts = new CancellationTokenSource();
        var crypto = new HostileCryptoProvider { ObserveKey = _ => cts.Cancel() };
        using var signer = new KeyPairSigner(CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519), crypto);

        var signature = await signer.SignAsync(Payload, cts.Token);

        cts.IsCancellationRequested.Should().BeTrue("the provider cancelled the token while it held the call");
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.Ed25519, signer.PublicKey.Span, Payload, signature)
            .Should().BeTrue("a signing call that has started is not interrupted");
    }

    // ------------------------------------------------------------ KeyInstanceSigner inherits it

    // KeyInstanceSigner adds no token check of its own: it hands the token to its store, so the
    // store's order applies. KeyInstanceSignerTests pins that a disposed store is reported ahead
    // of the cancellation (ASignerOverADisposedStore_ReportsDisposal_EvenWithACancelledToken) and
    // that both members report the caller's cancellation
    // (ASignerOverALiveStore_ReportsTheCallersCancellation). These add that the cancellation stops
    // the call before the provider or the recoverable producer runs.

    [Fact]
    public async Task KeyInstanceSigner_SignAsync_PreCancelled_ThrowsBeforeTheProvider()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, Namespace, crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Secp256k1);
        var signer = await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256K);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await ShouldBeCancelledBy(() => signer.SignAsync(Payload, cts.Token), cts.Token);
        crypto.SignCalls.Should().Be(0, "the signer passes its token to the store, which stops before the provider");
    }

    [Fact]
    public async Task KeyInstanceSigner_SignDigestAsync_PreCancelled_ThrowsBeforeTheProducer()
    {
        var calls = 0;
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = (privateKey, digest) =>
            {
                calls++;
                return Secp256k1Recoverable.Sign(privateKey, digest);
            },
        };
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Secp256k1);
        var signer = (await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256K))
            .Should().BeAssignableTo<IRecoverableDigestSigner>().Subject;
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await ShouldBeCancelledBy(() => signer.SignDigestAsync(SHA256.HashData(Payload), cts.Token), cts.Token);
        calls.Should().Be(0, "the signer passes its token to the store, which stops before the producer");
    }

    // ------------------------------------------------------------ helpers

    private const string Namespace = "ns";

    private static KeyInstanceId NewInstanceId() => new(Guid.NewGuid().ToString("N"));

    /// <summary>
    /// Exactly <see cref="OperationCanceledException"/>, carrying the caller's token — not a
    /// subclass, and not a cancellation some other component made up.
    /// </summary>
    private static async Task ShouldBeCancelledBy(Func<Task> act, CancellationToken token)
    {
        var thrown = await act.Should().ThrowExactlyAsync<OperationCanceledException>();
        thrown.Which.CancellationToken.Should().Be(token, "the cancellation must come from the caller's token");
    }

    /// <summary>Generates the keys <see cref="Call"/> runs against, through the request path.</summary>
    private static async Task<Seeded> SeedKeysAsync(CapableInMemoryKeyStore store)
    {
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        return new Seeded
        {
            Ed25519 = await GenerateAsync(store, "ed", KeyType.Ed25519),
            Secp256k1 = await GenerateAsync(store, "k1", KeyType.Secp256k1),
            X25519 = await GenerateAsync(store, "x", KeyType.X25519),
            PeerPublicKey = peer.PublicKey,
        };

        static async Task<StoredKeyInfo> GenerateAsync(CapableInMemoryKeyStore store, string alias, KeyType keyType)
            => (await store.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), alias, keyType))).Info;
    }

    /// <summary>
    /// Asserts that a refused call changed nothing: it ran no key generator, left the offered
    /// import material unread and the caller's, stored and deleted no key (read through a second
    /// store over the same backend, so a disposed store under test does not matter), left the
    /// seeded Ed25519 key unwiped, and recorded no receipt under any request mutation's id.
    /// </summary>
    private static async Task ShouldHaveChangedNothingAsync(
        Fixture fixture, Seeded seeded, int generatedBefore, params string[] aliases)
    {
        fixture.Generator.GenerateCalls.Should().Be(generatedBefore, "the refused call ran no key generator");
        seeded.ImportMaterial.IsConsumed.Should().BeFalse("transferred material that never reached acceptance stays the caller's");
        seeded.ImportMaterial.ReadCount.Should().Be(0, "a refused import never reads the material");

        using var observer = CapableStoreTestSupport.NewStore(fixture.Backend, Namespace);
        (await observer.ListAliasesAsync()).Should().BeEquivalentTo(aliases, "the refused call neither stored nor deleted a key");
        fixture.Backend.Keys[(Namespace, seeded.Ed25519.Alias)].KeyPair.Invoking(pair => pair.PublicKey)
            .Should().NotThrow("the refused call did not wipe the stored key");
        (await observer.GetMutationOutcomeAsync(KeyMutationKind.Generate, seeded.GenerateOperationId))
            .Should().BeNull("a refused generate leaves no receipt");
        (await observer.GetMutationOutcomeAsync(KeyMutationKind.Import, seeded.ImportOperationId))
            .Should().BeNull("a refused import leaves no receipt");
        (await observer.GetMutationOutcomeAsync(KeyMutationKind.Delete, seeded.DeleteOperationId))
            .Should().BeNull("a refused delete leaves no receipt");
    }

    private const string SignRequest = "SignAsync(KeySignRequest)";
    private const string SignBbsRequest = "SignBbsAsync(KeyBbsSignRequest)";
    private const string AgreeRequest = "DeriveSharedSecretAsync(KeyAgreementRequest)";
    private const string GetInfoByAlias = "GetInfoAsync(alias)";
    private const string GetInfoByInstance = "GetInfoAsync(alias, instanceId)";
    private const string GetMutationOutcome = "GetMutationOutcomeAsync";
    private const string SignDigestRequest = "SignDigestAsync(KeySignDigestRequest)";
    private const string CreateSignerRequest = "CreateSignerAsync(alias, instanceId, algorithm)";
    private const string ListKeys = "ListKeysAsync";
    private const string GenerateRequest = "GenerateAsync(KeyGenerateRequest)";
    private const string ImportRequest = "ImportAsync(KeyImportRequest)";
    private const string DeleteRequest = "DeleteAsync(KeyDeleteRequest)";
    private const string GenerateExistingAlias = "GenerateAsync(KeyGenerateRequest for an alias that exists)";
    private const string ImportExistingAlias = "ImportAsync(KeyImportRequest for an alias that exists)";

    /// <summary>
    /// Calls <paramref name="member"/> with arguments that are otherwise valid, against the keys in
    /// <paramref name="seeded"/>. The BBS request names an alias nothing seeded, because generating
    /// a BLS key needs the native library and every caller of this case fails before the key
    /// lookup. The mutations use <paramref name="seeded"/>'s operation ids, so a test can check
    /// that a refused one left no receipt.
    /// </summary>
    private static Task Call(CapableInMemoryKeyStore store, string member, Seeded seeded, CancellationToken ct) => member switch
    {
        SignRequest => store.SignAsync(
            new KeySignRequest(seeded.Ed25519.Alias, seeded.Ed25519.InstanceId, KeyStoreAlgorithms.Ed25519, Payload), ct),
        SignBbsRequest => store.SignBbsAsync(
            new KeyBbsSignRequest("bbs", NewInstanceId(), KeyStoreAlgorithms.BbsBls12381Sha256,
                [Payload], "header"u8.ToArray()), ct),
        AgreeRequest => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(seeded.X25519.Alias, seeded.X25519.InstanceId, KeyStoreAlgorithms.EcdhX25519,
                seeded.PeerPublicKey), ct),
        GetInfoByAlias => store.GetInfoAsync(seeded.Ed25519.Alias, ct),
        GetInfoByInstance => store.GetInfoAsync(seeded.Ed25519.Alias, seeded.Ed25519.InstanceId, ct),
        GetMutationOutcome => store.GetMutationOutcomeAsync(
            KeyMutationKind.Generate, CapableStoreTestSupport.NewOperationId(), ct),
        SignDigestRequest => store.SignDigestAsync(
            new KeySignDigestRequest(seeded.Secp256k1.Alias, seeded.Secp256k1.InstanceId, SHA256.HashData(Payload)), ct),
        CreateSignerRequest => store.CreateSignerAsync(
            seeded.Ed25519.Alias, seeded.Ed25519.InstanceId, KeyStoreAlgorithms.Ed25519, ct),
        ListKeys => store.ListKeysAsync(ct),
        GenerateRequest => store.GenerateAsync(
            new KeyGenerateRequest(seeded.GenerateOperationId, "generated-request", KeyType.Ed25519), ct),
        ImportRequest => store.ImportAsync(
            new KeyImportRequest(seeded.ImportOperationId, "imported-request", seeded.ImportMaterial), ct),
        DeleteRequest => store.DeleteAsync(
            new KeyDeleteRequest(seeded.DeleteOperationId, seeded.Ed25519.Alias, seeded.Ed25519.InstanceId), ct),
        GenerateExistingAlias => store.GenerateAsync(
            new KeyGenerateRequest(seeded.GenerateOperationId, seeded.Ed25519.Alias, KeyType.Ed25519), ct),
        ImportExistingAlias => store.ImportAsync(
            new KeyImportRequest(seeded.ImportOperationId, seeded.Ed25519.Alias, seeded.ImportMaterial), ct),
        _ => throw new ArgumentOutOfRangeException(nameof(member), member, "Not a key-store member this suite calls."),
    };

    /// <summary>Calls <paramref name="member"/> with <paramref name="alias"/> and otherwise valid arguments.</summary>
    private static Task CallWithAlias(
        CapableInMemoryKeyStore store, string member, string alias, TransferableKeyMaterial material, CancellationToken ct) => member switch
    {
        GenerateRequest => store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), alias, KeyType.Ed25519), ct),
        ImportRequest => store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), alias, material), ct),
        DeleteRequest => store.DeleteAsync(
            new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), alias, NewInstanceId()), ct),
        GetInfoByAlias => store.GetInfoAsync(alias, ct),
        SignRequest => store.SignAsync(
            new KeySignRequest(alias, NewInstanceId(), KeyStoreAlgorithms.Ed25519, Payload), ct),
        SignDigestRequest => store.SignDigestAsync(
            new KeySignDigestRequest(alias, NewInstanceId(), SHA256.HashData(Payload)), ct),
        CreateSignerRequest => store.CreateSignerAsync(alias, NewInstanceId(), KeyStoreAlgorithms.Ed25519, ct),
        AgreeRequest => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, NewInstanceId(), KeyStoreAlgorithms.EcdhX25519, new byte[32]), ct),
        SignBbsRequest => store.SignBbsAsync(
            new KeyBbsSignRequest(alias, NewInstanceId(), KeyStoreAlgorithms.BbsBls12381Sha256,
                [Payload], "header"u8.ToArray()), ct),
        _ => throw new ArgumentOutOfRangeException(nameof(member), member, "Not an alias-taking member this suite calls."),
    };

    /// <summary>
    /// Runs <paramref name="waiterCall"/> while another call holds the store's lock, cancels
    /// <paramref name="cts"/> once the waiter is blocked on that lock, then lets the holder go.
    /// Returns what the waiter threw, or <c>null</c>.
    /// </summary>
    /// <remarks>
    /// The holder is a P-256 signing call that parks inside the provider — so inside the lock —
    /// until released. Both calls run on background threads with bounded waits, and every
    /// exception is captured and handed back to the test thread, so a regression fails the test
    /// rather than hanging the run (L15).
    /// </remarks>
    private static Exception? CallWhileAnotherCallHoldsTheLock(
        CapableInMemoryKeyStore store,
        HostileCryptoProvider crypto,
        (string Alias, KeyInstanceId InstanceId) holder,
        Func<CancellationToken, Task> waiterCall,
        CancellationTokenSource cts)
        => RunAgainstAHeldLock(store, crypto, holder, () => waiterCall(cts.Token), onWaiterBlocked: _ => cts.Cancel());

    /// <summary>
    /// The general form of <see cref="CallWhileAnotherCallHoldsTheLock"/>: once the waiter is
    /// blocked on the lock, runs <paramref name="onWaiterBlocked"/> on the test thread (it is
    /// given the blocked waiter's thread), then releases the holder, which runs
    /// <paramref name="holderBeforeReturning"/> on its own thread while it still holds the lock.
    /// </summary>
    private static Exception? RunAgainstAHeldLock(
        CapableInMemoryKeyStore store,
        HostileCryptoProvider crypto,
        (string Alias, KeyInstanceId InstanceId) holder,
        Func<Task> waiterCall,
        Action<Thread> onWaiterBlocked,
        Action? holderBeforeReturning = null)
    {
        var entered = new ManualResetEventSlim();
        var release = new ManualResetEventSlim();
        var armed = 1;
        var holderTimedOut = false;
        crypto.ObserveKey = _ =>
        {
            // Only the first provider call parks: a waiter that wrongly gets through must run on
            // and fail its assertions, not block behind a holder that is already gone.
            if (Interlocked.Exchange(ref armed, 0) == 1)
            {
                entered.Set();
                holderTimedOut = !release.Wait(HolderBound);
                holderBeforeReturning?.Invoke();
            }
        };

        Exception? holderFault = null;
        Exception? waiterFault = null;
        var holderThread = new Thread(() =>
        {
            try
            {
                store.SignAsync(
                    new KeySignRequest(holder.Alias, holder.InstanceId, KeyStoreAlgorithms.Es256P1363, Payload),
                    CancellationToken.None).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                holderFault = ex;
            }
        }) { IsBackground = true };
        var waiterThread = new Thread(() =>
        {
            try
            {
                waiterCall().GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                waiterFault = ex;
            }
        }) { IsBackground = true };

        try
        {
            holderThread.Start();
            entered.Wait(TimeSpan.FromSeconds(10))
                .Should().BeTrue("the holder must reach the provider, and so hold the store's lock, within 10 s");

            waiterThread.Start();
            WaitUntilBlocked(waiterThread)
                .Should().BeTrue("the waiter must block on the store's lock within 10 s");

            onWaiterBlocked(waiterThread);
        }
        finally
        {
            release.Set();
        }

        holderThread.Join(TimeSpan.FromSeconds(10)).Should().BeTrue("the holder must finish once released");
        waiterThread.Join(TimeSpan.FromSeconds(10)).Should().BeTrue("the waiter must finish once the lock is free");
        holderFault.Should().BeNull("the call holding the lock had an uncancelled token and must succeed");
        holderTimedOut.Should().BeFalse(
            "the holder's own deadline lapsed, so it released the lock before the test did");
        return waiterFault;
    }

    /// <summary>
    /// Runs <paramref name="waiterCall"/> while another call holds the store's lock, and reports
    /// whether it finished <em>before</em> the holder was released, plus what it threw.
    /// </summary>
    /// <remarks>
    /// A call refused before it takes the lock returns at once. One that queues for the lock
    /// cannot finish until the holder lets go, so the 10 s join times out and reports
    /// <c>false</c>. The holder is released in a <c>finally</c> either way, and every wait is
    /// bounded (L15).
    /// </remarks>
    private static (bool FinishedWhileHeld, Exception? Fault) CallWhileTheLockIsHeld(
        CapableInMemoryKeyStore store,
        HostileCryptoProvider crypto,
        (string Alias, KeyInstanceId InstanceId) holder,
        Func<Task> waiterCall)
    {
        var entered = new ManualResetEventSlim();
        var release = new ManualResetEventSlim();
        var armed = 1;
        var holderTimedOut = false;
        crypto.ObserveKey = _ =>
        {
            if (Interlocked.Exchange(ref armed, 0) == 1)
            {
                entered.Set();
                holderTimedOut = !release.Wait(HolderBound);
            }
        };

        Exception? holderFault = null;
        Exception? waiterFault = null;
        var holderThread = new Thread(() =>
        {
            try
            {
                store.SignAsync(
                    new KeySignRequest(holder.Alias, holder.InstanceId, KeyStoreAlgorithms.Es256P1363, Payload),
                    CancellationToken.None).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                holderFault = ex;
            }
        }) { IsBackground = true };
        var waiterThread = new Thread(() =>
        {
            try
            {
                waiterCall().GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                waiterFault = ex;
            }
        }) { IsBackground = true };

        bool finishedWhileHeld;
        try
        {
            holderThread.Start();
            entered.Wait(TimeSpan.FromSeconds(10))
                .Should().BeTrue("the holder must reach the provider, and so hold the store's lock, within 10 s");

            waiterThread.Start();
            finishedWhileHeld = waiterThread.Join(TimeSpan.FromSeconds(10));
        }
        finally
        {
            release.Set();
        }

        holderThread.Join(TimeSpan.FromSeconds(10)).Should().BeTrue("the holder must finish once released");
        waiterThread.Join(TimeSpan.FromSeconds(10)).Should().BeTrue("the waiter must finish once the lock is free");
        holderFault.Should().BeNull("the call holding the lock had an uncancelled token and must succeed");
        holderTimedOut.Should().BeFalse(
            "the holder's own deadline lapsed, so it released the lock before the test did");
        return (finishedWhileHeld, waiterFault);
    }

    /// <summary>
    /// Whether <paramref name="thread"/> is seen blocked for five polls in a row (about 50 ms), so
    /// a passing wait elsewhere on its way to the lock is not mistaken for the lock itself.
    /// </summary>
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

    /// <summary>One store under test, over a shared backend, with the doubles its assertions read.</summary>
    /// <remarks>
    /// The store sits over a shared backend, so disposing the store leaves the backend alive: a
    /// disposal fault the store then reports comes from its own check, not from the backend's.
    /// Disposing the backend instead isolates the backend's check.
    /// </remarks>
    private sealed class Fixture : IDisposable
    {
        internal Fixture()
        {
            Store = new CapableInMemoryKeyStore(Backend, new KeyStoreNamespaceId(Namespace), Generator, Crypto);
        }

        internal InMemoryKeyStoreBackend Backend { get; } = new();

        internal CapableInMemoryKeyStore Store { get; }

        internal HostileCryptoProvider Crypto { get; } = new();

        internal RecordingKeyGenerator Generator { get; } = new();

        internal void DisposeStore() => Store.Dispose();

        public void Dispose()
        {
            Store.Dispose();
            Backend.Dispose();
        }
    }

    /// <summary>Keys seeded through the request path, plus the inputs <see cref="Call"/> needs.</summary>
    private sealed class Seeded : IDisposable
    {
        internal required StoredKeyInfo Ed25519 { get; init; }

        internal required StoredKeyInfo Secp256k1 { get; init; }

        internal required StoredKeyInfo X25519 { get; init; }

        internal required byte[] PeerPublicKey { get; init; }

        internal Seeded()
        {
            ImportMaterial = TransferableKeyMaterial.FromKeyPair(ImportMaterialPair);
        }

        /// <summary>The key pair behind <see cref="ImportMaterial"/>, so a replay can offer the same key.</summary>
        internal KeyPair ImportMaterialPair { get; } = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);

        /// <summary>The caller's material for a request-based import; never seeded.</summary>
        internal TransferableKeyMaterial ImportMaterial { get; }

        /// <summary>The idempotency keys the request-based mutation cases use, so receipts can be checked.</summary>
        internal KeyOperationId GenerateOperationId { get; } = CapableStoreTestSupport.NewOperationId();

        internal KeyOperationId ImportOperationId { get; } = CapableStoreTestSupport.NewOperationId();

        internal KeyOperationId DeleteOperationId { get; } = CapableStoreTestSupport.NewOperationId();

        /// <summary>
        /// Infos naming aliases and instances that no store holds, for the cases that must report
        /// the cancellation before they look a key up.
        /// </summary>
        internal static Seeded Missing(byte[] peerPublicKey) => new()
        {
            Ed25519 = MissingInfo("missing-ed", KeyType.Ed25519),
            Secp256k1 = MissingInfo("missing-k1", KeyType.Secp256k1),
            X25519 = MissingInfo("missing-x", KeyType.X25519),
            PeerPublicKey = peerPublicKey,
        };

        public void Dispose()
        {
            ImportMaterial.Dispose();
            ImportMaterialPair.Dispose();
        }

        private static StoredKeyInfo MissingInfo(string alias, KeyType keyType) => new()
        {
            Alias = alias,
            KeyType = keyType,
            PublicKey = new byte[32],
            InstanceId = NewInstanceId(),
        };
    }
}
