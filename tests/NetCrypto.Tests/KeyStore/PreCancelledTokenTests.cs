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

    // ------------------------------------------------------------ legacy IKeyStore members, both stores

    /// <summary>Which <see cref="IKeyStore"/> implementation a legacy-surface case runs against.</summary>
    public enum LegacyStore
    {
        CapableInMemoryKeyStore,
        InMemoryKeyStore,
    }

    public static TheoryData<LegacyStore> BothStores() => new()
    {
        LegacyStore.CapableInMemoryKeyStore,
        LegacyStore.InMemoryKeyStore,
    };

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_GenerateAsync_PreCancelled_GeneratesAndStoresNothing(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.GenerateAsync("k", KeyType.Ed25519, cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
        fixture.Generator.GenerateCalls.Should().Be(0, "the token is checked before the key generator runs");
        (await fixture.Store.ListAsync()).Should().BeEmpty("a cancelled generate stores nothing");
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_ImportAsync_PreCancelled_StoresNothing_AndTheKeyPairStaysTheCallers(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        using var keyPair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.ImportAsync("k", keyPair, cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
        (await fixture.Store.ListAsync()).Should().BeEmpty("a cancelled import stores nothing");

        // Still usable, so not disposed: the store never took ownership.
        var signature = keyPair.WithPrivateKey(
            privateKey => CapableStoreTestSupport.CryptoProvider.Sign(KeyType.Ed25519, privateKey, Payload));
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.Ed25519, keyPair.PublicKey, Payload, signature)
            .Should().BeTrue("the caller's key pair still holds its key material after a cancelled import");
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_GetInfoAsync_PreCancelled_Throws(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        await fixture.Store.GenerateAsync("k", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.GetInfoAsync("k", cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_CreateSignerAsync_PreCancelled_Throws(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        await fixture.Store.GenerateAsync("k", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.CreateSignerAsync("k", cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_ListAsync_PreCancelled_Throws(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        await fixture.Store.GenerateAsync("k", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.ListAsync(cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_SignAsync_PreCancelled_ThrowsBeforeTheProvider(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        await fixture.Store.GenerateAsync("k", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.SignAsync("k", Payload, cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
        fixture.Crypto.SignCalls.Should().Be(0, "a token cancelled before the call must stop it before the provider");
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_SignDigestAsync_PreCancelled_Throws(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        await fixture.Store.GenerateAsync("k", KeyType.Secp256k1);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.SignDigestAsync("k", SHA256.HashData(Payload), cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_DeriveSharedSecretAsync_PreCancelled_ThrowsBeforeTheProvider(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        await fixture.Store.GenerateAsync("k", KeyType.X25519);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.DeriveSharedSecretAsync("k", peer.PublicKey, cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
        fixture.Crypto.AgreeCalls.Should().Be(0, "a token cancelled before the call must stop it before the provider");
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_DeleteAsync_PreCancelled_DeletesNothing(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        await fixture.Store.GenerateAsync("k", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.DeleteAsync("k", cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
        (await fixture.Store.GetInfoAsync("k")).Should().NotBeNull("a cancelled delete leaves the key in place");
    }

    // ------------------------------------------------------------ legacy: before the key lookup

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_SignAsync_UnknownAlias_PreCancelled_ReportsCancellation_NotAMissingKey(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.SignAsync("missing", Payload, cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_DeriveSharedSecretAsync_UnknownAlias_PreCancelled_ReportsCancellation_NotAMissingKey(
        LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.DeriveSharedSecretAsync("missing", peer.PublicKey, cts.Token);

        await ShouldBeCancelledBy(act, cts.Token);
    }

    // ------------------------------------------------------------ legacy: the store's own faults win

    public static TheoryData<LegacyStore, string> AliasTakingMembers()
    {
        var data = new TheoryData<LegacyStore, string>();
        foreach (var store in Enum.GetValues<LegacyStore>())
        {
            foreach (var member in new[]
            {
                nameof(IKeyStore.GenerateAsync), nameof(IKeyStore.ImportAsync), nameof(IKeyStore.GetInfoAsync),
                nameof(IKeyStore.SignAsync), nameof(IKeyStore.SignDigestAsync), nameof(IKeyStore.CreateSignerAsync),
                nameof(IKeyStore.DeriveSharedSecretAsync), nameof(IKeyStore.DeleteAsync),
            })
            {
                data.Add(store, member);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(AliasTakingMembers))]
    public async Task Legacy_EmptyAlias_PreCancelled_ReportsTheAlias(LegacyStore kind, string member)
    {
        using var fixture = new LegacyFixture(kind);
        using var keyPair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => InvokeWithAlias(fixture.Store, member, "", keyPair, cts.Token);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("alias");
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_ImportAsync_NullKeyPair_PreCancelled_ReportsTheKeyPair(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.ImportAsync("k", null!, cts.Token);

        await act.Should().ThrowAsync<ArgumentNullException>().WithParameterName("keyPair");
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_SignDigestAsync_ShortDigest_PreCancelled_ReportsTheDigest(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.SignDigestAsync("k", new byte[31], cts.Token);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("digest32");
    }

    [Theory]
    [MemberData(nameof(BothStores))]
    public async Task Legacy_ListAsync_DisposedStore_PreCancelled_ReportsDisposal(LegacyStore kind)
    {
        using var fixture = new LegacyFixture(kind);
        fixture.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => fixture.Store.ListAsync(cts.Token);

        await act.Should().ThrowAsync<ObjectDisposedException>();
    }

    // ------------------------------------------------------------ disposal is reported before cancellation

    public static TheoryData<LegacyStore, string> StoreDisposalCases()
    {
        var data = new TheoryData<LegacyStore, string>();
        foreach (var member in new[] { SignRequest, SignBbsRequest, AgreeRequest, GetInfoByInstance, GetMutationOutcome })
            data.Add(LegacyStore.CapableInMemoryKeyStore, member);
        foreach (var kind in Enum.GetValues<LegacyStore>())
        {
            foreach (var member in LegacyMembers)
                data.Add(kind, member);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(StoreDisposalCases))]
    public async Task DisposedStore_PreCancelled_ReportsDisposal(LegacyStore kind, string member)
    {
        using var fixture = new LegacyFixture(kind);
        using var seeded = await SeedLegacyKeysAsync(fixture.Store);
        // The capable store's backend stays alive, so only the store's own check can report this.
        fixture.DisposeStore();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => Call(fixture.Store, member, seeded, cts.Token);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    public static TheoryData<string> BackendDisposalCases()
    {
        var data = new TheoryData<string>();
        foreach (var member in new[] { SignRequest, AgreeRequest, GetInfoByInstance, GetMutationOutcome })
            data.Add(member);
        foreach (var member in LegacyMembers)
            data.Add(member);
        return data;
    }

    [Theory]
    [MemberData(nameof(BackendDisposalCases))]
    public async Task DisposedSharedBackend_PreCancelled_ReportsDisposal(string member)
    {
        using var fixture = new LegacyFixture(LegacyStore.CapableInMemoryKeyStore);
        using var seeded = await SeedLegacyKeysAsync(fixture.Store);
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

    [Fact]
    public async Task DisposedSharedBackend_PreCancelled_RequestGenerateAsync_ReportsDisposalToo()
    {
        // The request-based mutations already put the backend check first; the members above
        // now agree with them.
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns");
        backend.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519), cts.Token);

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

    [Fact]
    public async Task Legacy_GenerateAsync_UndefinedKeyType_PreCancelled_ReportsTheKeyType()
    {
        // Capable store only: InMemoryKeyStore does not validate the key type.
        using var store = CapableStoreTestSupport.NewStore();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.GenerateAsync("k", (KeyType)999, cts.Token);

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("keyType");
    }

    // ------------------------------------------------------------ cancelled while waiting for the lock

    public static TheoryData<string> LockWaitCases()
    {
        var data = new TheoryData<string>();
        foreach (var member in new[] { SignRequest, AgreeRequest, GetInfoByInstance, GetMutationOutcome })
            data.Add(member);
        // The legacy GenerateAsync is absent: it generates before it takes the lock, so it checks
        // the token only before generating.
        foreach (var member in LegacyMembers.Where(member => member != nameof(IKeyStore.GenerateAsync)))
            data.Add(member);
        // The token re-check comes before the duplicate-alias check too.
        data.Add(ImportExistingAlias);
        return data;
    }

    [Theory]
    [MemberData(nameof(LockWaitCases))]
    public async Task CancelledWhileWaitingForTheLock_ReportsCancellation_AndHasNoEffect(string member)
    {
        using var fixture = new LegacyFixture(LegacyStore.CapableInMemoryKeyStore);
        using var seeded = await SeedLegacyKeysAsync(fixture.Store);
        var holder = await fixture.Capable.SeedAsync("holder", KeyType.P256);
        using var cts = new CancellationTokenSource();

        var waiterFault = CallWhileAnotherCallHoldsTheLock(
            fixture.Capable, fixture.Crypto, holder, ct => Call(fixture.Store, member, seeded, ct), cts);

        waiterFault.Should().BeOfType<OperationCanceledException>()
            .Which.CancellationToken.Should().Be(cts.Token, "the waiter's own token was cancelled while it waited");
        fixture.Crypto.SignCalls.Should().Be(1, "only the call holding the lock reached the signing provider");
        fixture.Crypto.AgreeCalls.Should().Be(0, "the cancelled call did not reach the agreement provider");
        (await fixture.Store.ListAsync()).Should().BeEquivalentTo(
            new[] { "ed", "k1", "x", "holder" }, "the cancelled call neither imported nor deleted a key");
        var signature = seeded.ImportPair.WithPrivateKey(
            privateKey => CapableStoreTestSupport.CryptoProvider.Sign(KeyType.Ed25519, privateKey, Payload));
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.Ed25519, seeded.ImportPair.PublicKey, Payload, signature)
            .Should().BeTrue("the key pair offered to a cancelled import is still the caller's and still usable");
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

    /// <summary>Every member that takes the backend lock, the request-based mutations included.</summary>
    private static readonly string[] InLockMembers =
    [
        SignRequest, AgreeRequest, GetInfoByInstance, GetMutationOutcome,
        GenerateRequest, ImportRequest, DeleteRequest,
        nameof(IKeyStore.GenerateAsync), nameof(IKeyStore.ImportAsync), nameof(IKeyStore.GetInfoAsync),
        nameof(IKeyStore.SignAsync), nameof(IKeyStore.SignDigestAsync), nameof(IKeyStore.CreateSignerAsync),
        nameof(IKeyStore.DeriveSharedSecretAsync), nameof(IKeyStore.ListAsync), nameof(IKeyStore.DeleteAsync),
        // An alias that already exists is state the waiter may only reach after the disposal
        // checks: the duplicate-alias fault must not win over them.
        GenerateExistingAlias, ImportExistingAlias,
    ];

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
        using var fixture = new LegacyFixture(LegacyStore.CapableInMemoryKeyStore);
        using var seeded = await SeedLegacyKeysAsync(fixture.Store);
        var holder = await fixture.Capable.SeedAsync("holder", KeyType.P256);
        using var cts = new CancellationTokenSource();

        // The waiter passes its checks before the lock with a live token, store and backend.
        // While it is blocked on the lock, the test cancels its token and the holder, still
        // holding the lock, disposes the store (over a shared backend, so the backend lives on)
        // or the backend. Only the checks made under the lock see either event, and disposal must
        // win over the cancellation. Without the backend check, a legacy import would hand the
        // caller's key pair to a backend whose Dispose has already run, and it would never be
        // wiped.
        var waiterFault = RunAgainstAHeldLock(
            fixture.Capable, fixture.Crypto, holder,
            () => Call(fixture.Store, member, seeded, cts.Token),
            onWaiterBlocked: cts.Cancel,
            holderBeforeReturning: disposed == "store" ? fixture.DisposeStore : fixture.Backend.Dispose);

        waiterFault.Should().BeOfType<ObjectDisposedException>(
            $"a {disposed} disposed while the call waited is reported ahead of the cancellation");
        fixture.Crypto.SignCalls.Should().Be(1, "only the call holding the lock reached the signing provider");
        fixture.Crypto.AgreeCalls.Should().Be(0, "the waiter did not reach the agreement provider");
        seeded.ImportMaterial.IsConsumed.Should().BeFalse("transferred material that never reached acceptance stays the caller's");
        seeded.ImportMaterial.ReadCount.Should().Be(0, "a refused import never reads the material");
        var signature = seeded.ImportPair.WithPrivateKey(
            privateKey => CapableStoreTestSupport.CryptoProvider.Sign(KeyType.Ed25519, privateKey, Payload));
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.Ed25519, seeded.ImportPair.PublicKey, Payload, signature)
            .Should().BeTrue("the key pair offered to a refused legacy import is still the caller's and still usable");

        if (disposed == "backend")
        {
            // Dispose emptied the backend's maps under the lock; nothing the waiter did may have
            // written to them since.
            fixture.Backend.Keys.Should().BeEmpty("nothing is stored in a backend after its Dispose has run");
            fixture.Backend.Ledger.Should().BeEmpty("nothing is recorded in a backend after its Dispose has run");
        }
        else
        {
            // The backend is alive: read it through a second store in the same namespace.
            using var observer = new CapableInMemoryKeyStore(
                fixture.Backend, new KeyStoreNamespaceId("ns"),
                CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
            (await observer.ListAsync()).Should().BeEquivalentTo(
                new[] { "ed", "k1", "x", "holder" }, "the refused call neither stored nor deleted a key");
            (await observer.GetMutationOutcomeAsync(KeyMutationKind.Generate, seeded.GenerateOperationId))
                .Should().BeNull("a refused generate leaves no receipt");
            (await observer.GetMutationOutcomeAsync(KeyMutationKind.Import, seeded.ImportOperationId))
                .Should().BeNull("a refused import leaves no receipt");
            (await observer.GetMutationOutcomeAsync(KeyMutationKind.Delete, seeded.DeleteOperationId))
                .Should().BeNull("a refused delete leaves no receipt");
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
            onWaiterBlocked: cts.Cancel,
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
        using var fixture = new LegacyFixture(LegacyStore.CapableInMemoryKeyStore);
        using var seeded = await SeedLegacyKeysAsync(fixture.Store);
        var holder = await fixture.Capable.SeedAsync("holder", KeyType.P256);

        // Commit the mutation once, so the waiter's request reuses an operation id the store has a
        // receipt for. The identical request is a replay; a different one under the same id is an
        // idempotency conflict. Disposal is checked before that lookup, so a store disposed while
        // the request waited answers neither. A replayed import would otherwise destroy the
        // caller's material.
        await CommitOriginalAsync(fixture.Capable, member, seeded);
        var aliasesBefore = await fixture.Store.ListAsync();
        using var cts = new CancellationTokenSource();

        var waiterFault = RunAgainstAHeldLock(
            fixture.Capable, fixture.Crypto, holder,
            conflicting
                ? () => CallConflicting(fixture.Capable, member, seeded, cts.Token)
                : () => Call(fixture.Store, member, seeded, cts.Token),
            onWaiterBlocked: cts.Cancel,
            holderBeforeReturning: fixture.DisposeStore);

        waiterFault.Should().BeOfType<ObjectDisposedException>(
            "a store disposed while the request waited answers no replay and reports no conflict");
        if (member == ImportRequest)
        {
            // An answered import replay discards (destroys) the offered material without reading
            // it, so IsConsumed is the observable that distinguishes refused from answered.
            seeded.ImportMaterial.IsConsumed.Should().BeFalse("a refused replay does not destroy the caller's material");
        }
        using var observer = new CapableInMemoryKeyStore(
            fixture.Backend, new KeyStoreNamespaceId("ns"),
            CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
        (await observer.ListAsync()).Should().BeEquivalentTo(aliasesBefore, "the refused request changed nothing");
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
            onWaiterBlocked: () =>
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

    // ------------------------------------------------------------ legacy generate: a key generated before the wait is wiped

    public static TheoryData<string, bool> LegacyGenerateDisposalCases()
    {
        var data = new TheoryData<string, bool>();
        foreach (var disposed in Disposals)
        {
            data.Add(disposed, false);
            data.Add(disposed, true);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(LegacyGenerateDisposalCases))]
    public async Task LegacyGenerate_DisposedWhileWaitingForTheLock_WipesTheKeyItGenerated(string disposed, bool aliasExists)
    {
        using var fixture = new LegacyFixture(LegacyStore.CapableInMemoryKeyStore);
        using var seeded = await SeedLegacyKeysAsync(fixture.Store);
        var holder = await fixture.Capable.SeedAsync("holder", KeyType.P256);
        var alias = aliasExists ? seeded.Ed25519.Alias : "generated";
        var copiesBefore = fixture.Copies.Copies.Count;

        // Issue #39 (F7). The legacy overload generates the key, and makes its own copy of it,
        // before it takes the lock, so a store or backend disposed while it waits fails the call
        // with that copy in hand. The copy never reaches the backend, and the store must wipe it
        // (FR-18). With an alias that already exists, the disposal check runs before the
        // duplicate-alias check.
        var waiterFault = RunAgainstAHeldLock(
            fixture.Capable, fixture.Crypto, holder,
            () => fixture.Store.GenerateAsync(alias, KeyType.Ed25519, CancellationToken.None),
            onWaiterBlocked: () => { },
            holderBeforeReturning: disposed == "store" ? fixture.DisposeStore : fixture.Backend.Dispose);

        waiterFault.Should().BeOfType<ObjectDisposedException>($"the {disposed} was disposed while the call waited");
        var copies = fixture.Copies.Copies.Skip(copiesBefore).ToList();
        copies.Should().ContainSingle("the waiter copied exactly one key before it queued for the lock");
        // Nothing else can have disposed this copy: the backend's Dispose wipes only the keys it
        // holds, and this one never reached it.
        CapableStoreTestSupport.ShouldBeWiped(copies[0], "a copy the store did not keep is wiped");

        if (disposed == "backend")
        {
            fixture.Backend.Keys.Should().BeEmpty("nothing is stored in a backend after its Dispose has run");
        }
        else
        {
            using var observer = new CapableInMemoryKeyStore(
                fixture.Backend, new KeyStoreNamespaceId("ns"),
                CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
            (await observer.ListAsync()).Should().BeEquivalentTo(
                new[] { "ed", "k1", "x", "holder" }, "the refused call stored nothing");
            (await observer.GetInfoAsync("generated")).Should().BeNull("the refused call stored nothing");
            var existing = await observer.GetInfoAsync(seeded.Ed25519.Alias);
            existing!.PublicKey.Should().Equal(seeded.Ed25519.PublicKey, "the existing alias still holds its original key");
            existing.InstanceId.Should().Be(seeded.Ed25519.InstanceId);
        }
    }

    [Fact]
    public async Task LegacyGenerate_InterruptedWhileWaitingForTheLock_WipesTheKeyItGenerated()
    {
        using var fixture = new LegacyFixture(LegacyStore.CapableInMemoryKeyStore);
        using var seeded = await SeedLegacyKeysAsync(fixture.Store);
        var holder = await fixture.Capable.SeedAsync("holder", KeyType.P256);
        var copiesBefore = fixture.Copies.Copies.Count;
        Thread? waiter = null;

        // Issue #39 (F7). Thread.Interrupt on a thread blocked entering a contended lock makes
        // Monitor.Enter throw ThreadInterruptedException without taking the lock. The legacy
        // overload already holds its copy of the generated key there, and no code inside the lock
        // runs, so only a finally around the lock statement itself can wipe it.
        var waiterFault = RunAgainstAHeldLock(
            fixture.Capable, fixture.Crypto, holder,
            () =>
            {
                Volatile.Write(ref waiter, Thread.CurrentThread);
                return fixture.Store.GenerateAsync("generated", KeyType.Ed25519, CancellationToken.None);
            },
            onWaiterBlocked: () =>
            {
                var blocked = Volatile.Read(ref waiter)!;
                blocked.Interrupt();
                // Joined while the holder still has the lock, so the waiter cannot have taken the
                // lock and stored the key instead of being interrupted.
                blocked.Join(TimeSpan.FromSeconds(10))
                    .Should().BeTrue("an interrupted waiter leaves the lock queue while the lock is still held");
            });

        waiterFault.Should().BeOfType<ThreadInterruptedException>("the waiter was interrupted while blocked on the lock");
        var copies = fixture.Copies.Copies.Skip(copiesBefore).ToList();
        copies.Should().ContainSingle("the waiter copied exactly one key before it queued for the lock");
        CapableStoreTestSupport.ShouldBeWiped(copies[0], "a copy the store did not keep is wiped");
        (await fixture.Store.GetInfoAsync("generated")).Should().BeNull("the interrupted call stored nothing");
        (await fixture.Store.ListAsync()).Should().BeEquivalentTo(
            new[] { "ed", "k1", "x", "holder" }, "the interrupted call stored nothing");
    }

    [Fact]
    public async Task LegacyGenerate_TheGeneratorsInstanceIsWipedBeforeTheCallWaits_AndTheCopyIsStored()
    {
        using var fixture = new LegacyFixture(LegacyStore.CapableInMemoryKeyStore);
        using var seeded = await SeedLegacyKeysAsync(fixture.Store);
        var holder = await fixture.Capable.SeedAsync("holder", KeyType.P256);
        var generatedBefore = fixture.Generator.Returned.Count;
        var copiesBefore = fixture.Copies.Copies.Count;
        Exception? generatorSide = null;
        StoredKeyInfo? stored = null;

        // Issue #39, adversarial rounds 1 (F3) and 2 (F1, F2). A generator may keep the instance it
        // returned. If the store still used that instance while it waited for the lock, or under
        // it, the generator could dispose it, write to it, or hold its lock while calling the
        // store, which deadlocked the backend. The store copies the pair, wipes the generator's
        // instance, and validates the copy before it queues, so by the time the call waits there
        // is nothing of the generator's left to touch.
        var waiterFault = RunAgainstAHeldLock(
            fixture.Capable, fixture.Crypto, holder,
            async () => stored = await fixture.Store.GenerateAsync("generated", KeyType.Ed25519, CancellationToken.None),
            onWaiterBlocked: () =>
            {
                var kept = fixture.Generator.Returned.Skip(generatedBefore).Single();
                generatorSide = Record.Exception(() => kept.WithPrivateKey(_ => 0));
            });

        generatorSide.Should().BeOfType<ObjectDisposedException>(
            "the generator's instance was wiped before the call queued for the lock");
        waiterFault.Should().BeNull("the store's own copy is unaffected by anything the generator does");
        var copies = fixture.Copies.Copies.Skip(copiesBefore).ToList();
        copies.Should().ContainSingle();
        fixture.Backend.Keys[("ns", "generated")].KeyPair.Should().BeSameAs(copies[0], "the store keeps its copy");
        var signature = await fixture.Store.SignAsync("generated", Payload);
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, stored!.PublicKey, Payload, signature)
            .Should().BeTrue("the stored copy is the validated key");
    }

    [Fact]
    public async Task LegacyGenerate_TokenCancelledWhileWaitingForTheLock_StillStoresTheKey()
    {
        using var fixture = new LegacyFixture(LegacyStore.CapableInMemoryKeyStore);
        using var seeded = await SeedLegacyKeysAsync(fixture.Store);
        var holder = await fixture.Capable.SeedAsync("holder", KeyType.P256);
        using var cts = new CancellationTokenSource();
        StoredKeyInfo? stored = null;

        // Issue #39, adversarial round 1 T2. The legacy overload checks the token once, before it
        // generates the key, and not again under the lock (FR-7b, cancellation in the reference
        // store). A token cancelled while it waits does not stop it.
        var waiterFault = RunAgainstAHeldLock(
            fixture.Capable, fixture.Crypto, holder,
            async () => stored = await fixture.Store.GenerateAsync("generated", KeyType.Ed25519, cts.Token),
            onWaiterBlocked: cts.Cancel);

        waiterFault.Should().BeNull("the token is not checked again once the key is generated");
        (await fixture.Store.GetInfoAsync("generated")).Should().Be(stored, "the generated key was stored");
    }

    /// <summary>The committed request's operation id, with a different alias: an idempotency conflict.</summary>
    private static Task CallConflicting(CapableInMemoryKeyStore store, string member, Seeded seeded, CancellationToken ct) => member switch
    {
        GenerateRequest => store.GenerateAsync(
            new KeyGenerateRequest(seeded.GenerateOperationId, "conflicting", KeyType.Ed25519), ct),
        ImportRequest => store.ImportAsync(
            new KeyImportRequest(seeded.ImportOperationId, "conflicting", seeded.ImportMaterial), ct),
        DeleteRequest => store.DeleteAsync(
            new KeyDeleteRequest(seeded.DeleteOperationId, seeded.Secp256k1.Alias, seeded.Secp256k1.InstanceId!.Value), ct),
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
            new KeyDeleteRequest(seeded.DeleteOperationId, seeded.Ed25519.Alias, seeded.Ed25519.InstanceId!.Value)),
        _ => throw new ArgumentOutOfRangeException(nameof(member), member, "Not a request-based mutation."),
    };

    // ------------------------------------------------------------ cancelled while waiting, for an alias that does not exist

    public static TheoryData<string> KeyLookupCases() => new(
        SignRequest, AgreeRequest, GetInfoByInstance,
        nameof(IKeyStore.GetInfoAsync), nameof(IKeyStore.SignAsync), nameof(IKeyStore.SignDigestAsync),
        nameof(IKeyStore.CreateSignerAsync), nameof(IKeyStore.DeriveSharedSecretAsync), nameof(IKeyStore.DeleteAsync));

    [Theory]
    [MemberData(nameof(KeyLookupCases))]
    public async Task CancelledWhileWaitingForTheLock_UnknownAlias_ReportsCancellation_NotAMissingKey(string member)
    {
        using var fixture = new LegacyFixture(LegacyStore.CapableInMemoryKeyStore);
        var holder = await fixture.Capable.SeedAsync("holder", KeyType.P256);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        using var missing = Seeded.Missing(peer.PublicKey);
        using var cts = new CancellationTokenSource();

        var waiterFault = CallWhileAnotherCallHoldsTheLock(
            fixture.Capable, fixture.Crypto, holder, ct => Call(fixture.Store, member, missing, ct), cts);

        // The token is re-checked under the lock before the alias is looked up, so the caller
        // learns about its own cancellation, not about a missing key (or a null or false result).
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

    public static TheoryData<string> PreLockCases()
    {
        var data = LockWaitCases();
        data.Add(nameof(IKeyStore.GenerateAsync));
        return data;
    }

    [Theory]
    [MemberData(nameof(PreLockCases))]
    public async Task PreCancelled_ReturnsWhileAnotherCallHoldsTheLock(string member)
    {
        using var fixture = new LegacyFixture(LegacyStore.CapableInMemoryKeyStore);
        using var seeded = await SeedLegacyKeysAsync(fixture.Store);
        var holder = await fixture.Capable.SeedAsync("holder", KeyType.P256);
        var generated = fixture.Generator.GenerateCalls;
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var (finishedWhileHeld, waiterFault) = CallWhileTheLockIsHeld(
            fixture.Capable, fixture.Crypto, holder, () => Call(fixture.Store, member, seeded, cts.Token));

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

    // KeyStoreSigner adds no token check of its own: it hands the token to its store, so the
    // store's order applies and the store's disposal is reported before the cancellation.

    [Fact]
    public async Task KeyStoreSigner_SignAsync_OverADisposedStore_PreCancelled_ReportsTheStoresDisposal()
    {
        var store = new InMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
        await store.GenerateAsync("k", KeyType.Secp256k1);
        var signer = await store.CreateSignerAsync("k");
        store.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => signer.SignAsync(Payload, cts.Token);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>("the store reports its disposal before the cancellation");
    }

    [Fact]
    public async Task KeyStoreSigner_SignDigestAsync_OverADisposedStore_PreCancelled_ReportsTheStoresDisposal()
    {
        var store = new InMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
        await store.GenerateAsync("k", KeyType.Secp256k1);
        var signer = (IRecoverableDigestSigner)await store.CreateSignerAsync("k");
        store.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => signer.SignDigestAsync(SHA256.HashData(Payload), cts.Token);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>("the store reports its disposal before the cancellation");
    }

    // ------------------------------------------------------------ KeyStoreSigner inherits it

    [Fact]
    public async Task KeyStoreSigner_SignAsync_PreCancelled_ThrowsBeforeTheProvider()
    {
        var crypto = new HostileCryptoProvider();
        using var store = new InMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto);
        await store.GenerateAsync("k", KeyType.Secp256k1);
        var signer = await store.CreateSignerAsync("k");
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var sign = () => signer.SignAsync(Payload, cts.Token);

        await ShouldBeCancelledBy(sign, cts.Token);
        crypto.SignCalls.Should().Be(0, "the signer passes its token to the store, which stops before the provider");
    }

    [Fact]
    public async Task KeyStoreSigner_SignDigestAsync_PreCancelled_Throws()
    {
        using var store = new InMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
        await store.GenerateAsync("k", KeyType.Secp256k1);
        var signer = (await store.CreateSignerAsync("k")).Should().BeAssignableTo<IRecoverableDigestSigner>().Subject;
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var signDigest = () => signer.SignDigestAsync(SHA256.HashData(Payload), cts.Token);

        // This path awaits the store inside an async method, so the cancellation arrives on the
        // returned task rather than as a synchronous throw, still carrying the caller's token.
        await ShouldBeCancelledBy(signDigest, cts.Token);
    }

    // ------------------------------------------------------------ helpers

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

    private static async Task<Seeded> SeedLegacyKeysAsync(IKeyStore store)
    {
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        return new Seeded
        {
            Ed25519 = await store.GenerateAsync("ed", KeyType.Ed25519),
            Secp256k1 = await store.GenerateAsync("k1", KeyType.Secp256k1),
            X25519 = await store.GenerateAsync("x", KeyType.X25519),
            PeerPublicKey = peer.PublicKey,
        };
    }

    private const string SignRequest = "SignAsync(KeySignRequest)";
    private const string SignBbsRequest = "SignBbsAsync(KeyBbsSignRequest)";
    private const string AgreeRequest = "DeriveSharedSecretAsync(KeyAgreementRequest)";
    private const string GetInfoByInstance = "GetInfoAsync(alias, instanceId)";
    private const string GetMutationOutcome = "GetMutationOutcomeAsync";
    private const string GenerateRequest = "GenerateAsync(KeyGenerateRequest)";
    private const string ImportRequest = "ImportAsync(KeyImportRequest)";
    private const string DeleteRequest = "DeleteAsync(KeyDeleteRequest)";
    private const string GenerateExistingAlias = "GenerateAsync(alias that exists)";
    private const string ImportExistingAlias = "ImportAsync(alias that exists)";

    private static readonly string[] LegacyMembers =
    [
        nameof(IKeyStore.GenerateAsync), nameof(IKeyStore.ImportAsync), nameof(IKeyStore.GetInfoAsync),
        nameof(IKeyStore.SignAsync), nameof(IKeyStore.SignDigestAsync), nameof(IKeyStore.CreateSignerAsync),
        nameof(IKeyStore.DeriveSharedSecretAsync), nameof(IKeyStore.ListAsync), nameof(IKeyStore.DeleteAsync),
    ];

    /// <summary>
    /// Calls <paramref name="member"/> with arguments that are otherwise valid, against the keys in
    /// <paramref name="seeded"/>. The request-based members exist only on the capable store. The
    /// BBS request names an alias nothing seeded, because generating a BLS key needs the native
    /// library and every caller of this case fails before the key lookup.
    /// </summary>
    private static Task Call(IKeyStore store, string member, Seeded seeded, CancellationToken ct) => member switch
    {
        SignRequest => ((CapableInMemoryKeyStore)store).SignAsync(
            new KeySignRequest(seeded.Ed25519.Alias, seeded.Ed25519.InstanceId!.Value, KeyStoreAlgorithms.Ed25519, Payload), ct),
        SignBbsRequest => ((CapableInMemoryKeyStore)store).SignBbsAsync(
            new KeyBbsSignRequest("bbs", NewInstanceId(), KeyStoreAlgorithms.BbsBls12381Sha256,
                [Payload], "header"u8.ToArray()), ct),
        AgreeRequest => ((CapableInMemoryKeyStore)store).DeriveSharedSecretAsync(
            new KeyAgreementRequest(seeded.X25519.Alias, seeded.X25519.InstanceId!.Value, KeyStoreAlgorithms.EcdhX25519,
                seeded.PeerPublicKey), ct),
        GetInfoByInstance => ((CapableInMemoryKeyStore)store).GetInfoAsync(
            seeded.Ed25519.Alias, seeded.Ed25519.InstanceId!.Value, ct),
        GetMutationOutcome => ((CapableInMemoryKeyStore)store).GetMutationOutcomeAsync(
            KeyMutationKind.Generate, CapableStoreTestSupport.NewOperationId(), ct),
        GenerateRequest => ((CapableInMemoryKeyStore)store).GenerateAsync(
            new KeyGenerateRequest(seeded.GenerateOperationId, "generated-request", KeyType.Ed25519), ct),
        ImportRequest => ((CapableInMemoryKeyStore)store).ImportAsync(
            new KeyImportRequest(seeded.ImportOperationId, "imported-request", seeded.ImportMaterial), ct),
        DeleteRequest => ((CapableInMemoryKeyStore)store).DeleteAsync(
            new KeyDeleteRequest(seeded.DeleteOperationId, seeded.Ed25519.Alias, seeded.Ed25519.InstanceId!.Value), ct),
        GenerateExistingAlias => store.GenerateAsync(seeded.Ed25519.Alias, KeyType.Ed25519, ct),
        ImportExistingAlias => store.ImportAsync(seeded.Ed25519.Alias, seeded.ImportPair, ct),
        nameof(IKeyStore.GenerateAsync) => store.GenerateAsync("generated", KeyType.Ed25519, ct),
        nameof(IKeyStore.ImportAsync) => store.ImportAsync("imported", seeded.ImportPair, ct),
        nameof(IKeyStore.GetInfoAsync) => store.GetInfoAsync(seeded.Ed25519.Alias, ct),
        nameof(IKeyStore.SignAsync) => store.SignAsync(seeded.Ed25519.Alias, Payload, ct),
        nameof(IKeyStore.SignDigestAsync) => store.SignDigestAsync(seeded.Secp256k1.Alias, SHA256.HashData(Payload), ct),
        nameof(IKeyStore.CreateSignerAsync) => store.CreateSignerAsync(seeded.Ed25519.Alias, ct),
        nameof(IKeyStore.DeriveSharedSecretAsync) => store.DeriveSharedSecretAsync(seeded.X25519.Alias, seeded.PeerPublicKey, ct),
        nameof(IKeyStore.ListAsync) => store.ListAsync(ct),
        nameof(IKeyStore.DeleteAsync) => store.DeleteAsync(seeded.Ed25519.Alias, ct),
        _ => throw new ArgumentOutOfRangeException(nameof(member), member, "Not a key-store member this suite calls."),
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
        => RunAgainstAHeldLock(store, crypto, holder, () => waiterCall(cts.Token), onWaiterBlocked: cts.Cancel);

    /// <summary>
    /// The general form of <see cref="CallWhileAnotherCallHoldsTheLock"/>: once the waiter is
    /// blocked on the lock, runs <paramref name="onWaiterBlocked"/> on the test thread, then
    /// releases the holder, which runs <paramref name="holderBeforeReturning"/> on its own thread
    /// while it still holds the lock.
    /// </summary>
    private static Exception? RunAgainstAHeldLock(
        CapableInMemoryKeyStore store,
        HostileCryptoProvider crypto,
        (string Alias, KeyInstanceId InstanceId) holder,
        Func<Task> waiterCall,
        Action onWaiterBlocked,
        Action? holderBeforeReturning = null)
    {
        var entered = new ManualResetEventSlim();
        var release = new ManualResetEventSlim();
        var armed = 1;
        crypto.ObserveKey = _ =>
        {
            // Only the first provider call parks: a waiter that wrongly gets through must run on
            // and fail its assertions, not block behind a holder that is already gone.
            if (Interlocked.Exchange(ref armed, 0) == 1)
            {
                entered.Set();
                release.Wait(TimeSpan.FromSeconds(30));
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

            onWaiterBlocked();
        }
        finally
        {
            release.Set();
        }

        holderThread.Join(TimeSpan.FromSeconds(10)).Should().BeTrue("the holder must finish once released");
        waiterThread.Join(TimeSpan.FromSeconds(10)).Should().BeTrue("the waiter must finish once the lock is free");
        holderFault.Should().BeNull("the call holding the lock had an uncancelled token and must succeed");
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
        crypto.ObserveKey = _ =>
        {
            if (Interlocked.Exchange(ref armed, 0) == 1)
            {
                entered.Set();
                release.Wait(TimeSpan.FromSeconds(30));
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

    private static Task InvokeWithAlias(
        IKeyStore store, string member, string alias, KeyPair keyPair, CancellationToken ct) => member switch
    {
        nameof(IKeyStore.GenerateAsync) => store.GenerateAsync(alias, KeyType.Ed25519, ct),
        nameof(IKeyStore.ImportAsync) => store.ImportAsync(alias, keyPair, ct),
        nameof(IKeyStore.GetInfoAsync) => store.GetInfoAsync(alias, ct),
        nameof(IKeyStore.SignAsync) => store.SignAsync(alias, Payload, ct),
        nameof(IKeyStore.SignDigestAsync) => store.SignDigestAsync(alias, SHA256.HashData(Payload), ct),
        nameof(IKeyStore.CreateSignerAsync) => store.CreateSignerAsync(alias, ct),
        nameof(IKeyStore.DeriveSharedSecretAsync) => store.DeriveSharedSecretAsync(alias, new byte[32], ct),
        nameof(IKeyStore.DeleteAsync) => store.DeleteAsync(alias, ct),
        _ => throw new ArgumentOutOfRangeException(nameof(member), member, "Not an alias-taking IKeyStore member."),
    };

    /// <summary>One legacy store under test, with the doubles its assertions read.</summary>
    /// <remarks>
    /// The capable store sits over a shared backend, so disposing the store leaves the backend
    /// alive: a disposal fault the store then reports comes from its own check, not from the
    /// backend's. Disposing the backend instead isolates the backend's check.
    /// </remarks>
    private sealed class LegacyFixture : IDisposable
    {
        internal LegacyFixture(LegacyStore kind)
        {
            Store = kind switch
            {
                LegacyStore.CapableInMemoryKeyStore => new CapableInMemoryKeyStore(
                    Backend, new KeyStoreNamespaceId("ns"), Generator, Crypto)
                {
                    OwnedCopyCreated = Copies.Record,
                },
                LegacyStore.InMemoryKeyStore => new InMemoryKeyStore(Generator, Crypto),
                _ => throw new ArgumentOutOfRangeException(nameof(kind)),
            };
        }

        internal InMemoryKeyStoreBackend Backend { get; } = new();

        internal IKeyStore Store { get; }

        internal CapableInMemoryKeyStore Capable => (CapableInMemoryKeyStore)Store;

        internal HostileCryptoProvider Crypto { get; } = new();

        internal CountingKeyGenerator Generator { get; } = new();

        /// <summary>The capable store's own copies of generated keys (its internal seam).</summary>
        internal CopyRecorder Copies { get; } = new();

        internal void DisposeStore() => ((IDisposable)Store).Dispose();

        public void Dispose()
        {
            DisposeStore();
            Backend.Dispose();
        }
    }

    /// <summary>Keys seeded through the legacy surface, plus the inputs <see cref="Call"/> needs.</summary>
    private sealed class Seeded : IDisposable
    {
        internal required StoredKeyInfo Ed25519 { get; init; }

        internal required StoredKeyInfo Secp256k1 { get; init; }

        internal required StoredKeyInfo X25519 { get; init; }

        internal required byte[] PeerPublicKey { get; init; }

        /// <summary>The caller's key pair for an import; never seeded.</summary>
        internal KeyPair ImportPair { get; } = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);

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
            ImportPair.Dispose();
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
