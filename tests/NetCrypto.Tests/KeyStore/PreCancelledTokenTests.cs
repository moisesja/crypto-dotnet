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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await act.Should().ThrowAsync<OperationCanceledException>();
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

        await sign.Should().ThrowAsync<OperationCanceledException>();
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
        // returned task rather than as a synchronous throw.
        await signDigest.Should().ThrowAsync<OperationCanceledException>();
    }

    // ------------------------------------------------------------ helpers

    private static KeyInstanceId NewInstanceId() => new(Guid.NewGuid().ToString("N"));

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
    private sealed class LegacyFixture : IDisposable
    {
        internal LegacyFixture(LegacyStore kind)
        {
            Store = kind switch
            {
                LegacyStore.CapableInMemoryKeyStore => new CapableInMemoryKeyStore(Generator, Crypto),
                LegacyStore.InMemoryKeyStore => new InMemoryKeyStore(Generator, Crypto),
                _ => throw new ArgumentOutOfRangeException(nameof(kind)),
            };
        }

        internal IKeyStore Store { get; }

        internal HostileCryptoProvider Crypto { get; } = new();

        internal CountingKeyGenerator Generator { get; } = new();

        public void Dispose() => ((IDisposable)Store).Dispose();
    }

    /// <summary>Delegates to the real generator and counts <see cref="Generate"/> calls.</summary>
    private sealed class CountingKeyGenerator : IKeyGenerator
    {
        private readonly IKeyGenerator _inner = CapableStoreTestSupport.KeyGenerator;

        internal int GenerateCalls { get; private set; }

        public KeyPair Generate(KeyType keyType)
        {
            GenerateCalls++;
            return _inner.Generate(keyType);
        }

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
            => _inner.FromPrivateKey(keyType, privateKey);

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => _inner.FromPublicKey(keyType, publicKey);

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair)
            => _inner.DeriveX25519FromEd25519(ed25519KeyPair);

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => _inner.DeriveX25519PublicKeyFromEd25519(ed25519PublicKey);
    }
}
