using System.Runtime.InteropServices;
using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #117 — <see cref="ICapableKeyStore.CreateSignerAsync(string, KeyInstanceId, KeyStoreAlgorithmId, CancellationToken)"/>
/// and <see cref="KeyInstanceSigner"/>: a signer bound to one key instance and one
/// <see cref="KeyStoreOperation.Sign"/> algorithm, which treats its store as untrusted (NFR-6)
/// and fails with <see cref="KeyNotFoundException"/> once its alias is rebound (L9).
/// </summary>
public class KeyInstanceSignerTests
{
    private static readonly byte[] Payload = "the statement being signed"u8.ToArray();
    private static readonly byte[] Digest = SHA256.HashData("the digest the caller computed"u8);

    /// <summary>Written out by hand, as in <see cref="CapabilityHonestyTests"/>, so it pins the table.</summary>
    public static TheoryData<string, KeyType> SignAlgorithms() => new()
    {
        { "ed25519", KeyType.Ed25519 },
        { "es256-der", KeyType.P256 },
        { "es256-p1363", KeyType.P256 },
        { "es384-der", KeyType.P384 },
        { "es384-p1363", KeyType.P384 },
        { "es512-der", KeyType.P521 },
        { "es512-p1363", KeyType.P521 },
        { "es256k", KeyType.Secp256k1 },
        { "bls12381g1-basic", KeyType.Bls12381G1 },
        { "bls12381g2-basic", KeyType.Bls12381G2 },
    };

    // ------------------------------------------------------------ round trips

    [Theory]
    [MemberData(nameof(SignAlgorithms))]
    public async Task CreateSignerAsync_EverySignAlgorithm_SignsInThatEncoding_UnderTheInstanceKey(string id, KeyType keyType)
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync($"k-{id}", keyType);
        var info = (await store.GetInfoAsync(alias, instanceId))!;

        var signer = await store.CreateSignerAsync(alias, instanceId, new KeyStoreAlgorithmId(id));

        signer.Should().BeOfType<KeyInstanceSigner>();
        signer.KeyType.Should().Be(keyType);
        signer.PublicKey.ToArray().Should().Equal(info.PublicKey);
        signer.MultibasePublicKey.Should().Be(info.MultibasePublicKey);

        var signature = await signer.SignAsync(Payload);

        var format = id.EndsWith("-der", StringComparison.Ordinal) ? EcdsaSignatureFormat.Der : EcdsaSignatureFormat.IeeeP1363;
        CapableStoreTestSupport.CryptoProvider.Verify(keyType, info.PublicKey, Payload, signature, format)
            .Should().BeTrue("the signer's output must verify under its public key with the algorithm's encoding");
        if (id.EndsWith("-der", StringComparison.Ordinal) || id.EndsWith("-p1363", StringComparison.Ordinal))
        {
            var other = format == EcdsaSignatureFormat.Der ? EcdsaSignatureFormat.IeeeP1363 : EcdsaSignatureFormat.Der;
            CapableStoreTestSupport.CryptoProvider.Verify(keyType, info.PublicKey, Payload, signature, other)
                .Should().BeFalse("the identifier binds the encoding");
        }
    }

    [Fact]
    public async Task ASecp256k1Signer_IsARecoverableDigestSigner_MatchingTheRequestPath()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var created = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));

        var signer = await store.CreateSignerAsync("evm", created.InstanceId, KeyStoreAlgorithms.Es256K);
        var recoverable = signer.Should().BeAssignableTo<IRecoverableDigestSigner>().Subject;

        var viaSigner = await recoverable.SignDigestAsync(Digest);
        var viaRequest = await store.SignDigestAsync(new KeySignDigestRequest("evm", created.InstanceId, Digest));

        viaSigner.Signature64.Should().Equal(viaRequest.Signature64);
        viaSigner.RecoveryId.Should().Be(viaRequest.RecoveryId);
        Secp256k1Recoverable.RecoverPublicKey(Digest, viaSigner.Signature64, viaSigner.RecoveryId, compressed: true)
            .Should().Equal(recoverable.PublicKey.ToArray());
    }

    [Fact]
    public async Task ANonSecp256k1Signer_SignDigestAsync_IsNotSupported_WithoutTouchingTheStore()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await inner.SeedAsync("ed", KeyType.Ed25519);
        var info = (await inner.GetInfoAsync(alias, instanceId))!;
        var store = new HostileCapableStore(inner);
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Ed25519);

        var act = () => signer.SignDigestAsync(Digest);

        await act.Should().ThrowExactlyAsync<NotSupportedException>().WithMessage($"*{KeyType.Ed25519}*");
        store.Calls.Should().Be(0, "the signer already knows its key type cannot recover");
    }

    [Theory]
    [InlineData(KeyType.Secp256k1, 0)]
    [InlineData(KeyType.Secp256k1, 31)]
    [InlineData(KeyType.Secp256k1, 33)]
    [InlineData(KeyType.Ed25519, 31)]
    public async Task SignDigestAsync_WrongDigestLength_IsAnArgumentFault_BeforeTheStore(KeyType keyType, int length)
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await inner.SeedAsync("k", keyType);
        var info = (await inner.GetInfoAsync(alias, instanceId))!;
        var store = new HostileCapableStore(inner);
        var algorithm = keyType == KeyType.Secp256k1 ? KeyStoreAlgorithms.Es256K : KeyStoreAlgorithms.Ed25519;
        var signer = new KeyInstanceSigner(store, info, algorithm);

        var act = () => signer.SignDigestAsync(new byte[length]);

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("digest32");
        store.Calls.Should().Be(0);
    }

    [Fact]
    public async Task SignAsync_DataOverTheStoresBound_IsReportedAgainstData_WithTheStoresFaultInside()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        var signer = await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Ed25519);

        var act = () => signer.SignAsync(new byte[CapableInMemoryKeyStore.MaxSignInputBytes + 1]);

        var thrown = await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("data");
        thrown.Which.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("request");
        (await signer.SignAsync(new byte[CapableInMemoryKeyStore.MaxSignInputBytes]))
            .Should().HaveCount(64, "exactly the bound is accepted");
    }

    // ------------------------------------------------------------ rebinding (L9)

    [Fact]
    public async Task AStaleSigner_AfterRequestDeleteAndRecreate_FailsWithKeyNotFound_OnBothPaths()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var first = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));
        var stale = (KeyInstanceSigner)await store.CreateSignerAsync("evm", first.InstanceId, KeyStoreAlgorithms.Es256K);

        await store.DeleteAsync(new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), "evm", first.InstanceId));
        var second = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));

        await FluentActions.Awaiting(() => stale.SignAsync(Payload))
            .Should().ThrowExactlyAsync<KeyNotFoundException>("the store refuses the stale instance before signing with the new key");
        await FluentActions.Awaiting(() => stale.SignDigestAsync(Digest))
            .Should().ThrowExactlyAsync<KeyNotFoundException>();

        await AssertSignsUnderAsync(
            (KeyInstanceSigner)await store.CreateSignerAsync("evm", second.InstanceId, KeyStoreAlgorithms.Es256K),
            second.Info.PublicKey);
    }

    [Fact]
    public async Task AStaleSigner_AfterLegacyDeleteAndRecreate_FailsWithKeyNotFound_OnBothPaths()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var first = await store.GenerateAsync("evm", KeyType.Secp256k1);
        var stale = (KeyInstanceSigner)await store.CreateSignerAsync("evm", first.InstanceId!.Value, KeyStoreAlgorithms.Es256K);

        (await store.DeleteAsync("evm")).Should().BeTrue();
        var second = await store.GenerateAsync("evm", KeyType.Secp256k1);

        await FluentActions.Awaiting(() => stale.SignAsync(Payload)).Should().ThrowExactlyAsync<KeyNotFoundException>();
        await FluentActions.Awaiting(() => stale.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<KeyNotFoundException>();

        await AssertSignsUnderAsync(
            (KeyInstanceSigner)await store.CreateSignerAsync("evm", second.InstanceId!.Value, KeyStoreAlgorithms.Es256K),
            second.PublicKey);
    }

    // ------------------------------------------------------------ disposal and cancellation through the signer

    [Fact]
    public async Task ASignerOverADisposedStore_ReportsDisposal_EvenWithACancelledToken()
    {
        var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var signer = (KeyInstanceSigner)await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256K);
        store.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => signer.SignAsync(Payload, cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>("the signer adds no token check ahead of the store's disposal check");
        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task ASignerOverALiveStore_ReportsTheCallersCancellation()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var signer = (KeyInstanceSigner)await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256K);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        (await FluentActions.Awaiting(() => signer.SignAsync(Payload, cts.Token))
            .Should().ThrowExactlyAsync<OperationCanceledException>()).Which.CancellationToken.Should().Be(cts.Token);
        (await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, cts.Token))
            .Should().ThrowExactlyAsync<OperationCanceledException>()).Which.CancellationToken.Should().Be(cts.Token);
    }

    [Fact]
    public async Task ASigner_PassesTheStoresExceptionsThroughUnchanged()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await inner.SeedAsync("evm", KeyType.Secp256k1);
        var info = (await inner.GetInfoAsync(alias, instanceId))!;
        var throttled = new KeyStoreException(KeyStoreError.Throttled, "slow down", TimeSpan.FromSeconds(3), null);
        var foreignArgument = new ArgumentException("not the request", "somethingElse");
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) => throw foreignArgument,
            SignDigest = (_, _) => throw throttled,
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Es256K);

        (await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<KeyStoreException>())
            .Which.Should().BeSameAs(throttled);
        (await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<ArgumentException>())
            .Which.Should().BeSameAs(foreignArgument, "only a fault the store reports against its request names data");
    }

    // ------------------------------------------------------------ CreateSignerAsync: NFR-3

    [Fact]
    public async Task CreateSignerAsync_NullAlias_IsArgumentNull()
    {
        using var store = CapableStoreTestSupport.NewStore();

        await FluentActions.Awaiting(() => store.CreateSignerAsync(null!, NewInstanceId(), KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<ArgumentNullException>().WithParameterName("alias");
    }

    [Fact]
    public async Task CreateSignerAsync_MalformedAlias_IsAnArgumentFault()
    {
        using var store = CapableStoreTestSupport.NewStore();

        for (var i = 0; i < RecoverableDigestRequestTests.MalformedAliases.Length; i++)
        {
            var alias = RecoverableDigestRequestTests.MalformedAliases[i];
            await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, NewInstanceId(), KeyStoreAlgorithms.Ed25519))
                .Should().ThrowExactlyAsync<ArgumentException>($"malformed alias #{i} must be refused").WithParameterName("alias");
        }
    }

    [Fact]
    public async Task CreateSignerAsync_DefaultIdentifiers_AreArgumentFaults_NamingTheirParameter()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);

        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, default(KeyInstanceId), KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("instanceId");
        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, instanceId, default(KeyStoreAlgorithmId)))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("algorithm");
    }

    public static TheoryData<string> UnadvertisedSignerAlgorithms() => new()
    {
        "ecdh-x25519",          // an agreement id
        "bbs-bls12381-sha256",  // the BBS id is not a plain signing algorithm
        "rs256",                // well formed, but nothing this store knows
        "ED25519",              // identifiers are case-sensitive
    };

    [Theory]
    [MemberData(nameof(UnadvertisedSignerAlgorithms))]
    public async Task CreateSignerAsync_AlgorithmThatIsNotAnAdvertisedSignAlgorithm_IsUnsupported(string id)
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);

        var act = () => store.CreateSignerAsync(alias, instanceId, new KeyStoreAlgorithmId(id));

        (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    public async Task CreateSignerAsync_AlgorithmForAnotherKeyType_IsUnsupported()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("p256", KeyType.P256);

        var act = () => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es384P1363);

        (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    public async Task CreateSignerAsync_UnknownAliasOrStaleInstance_IsKeyNotFound()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var first = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "ed", KeyType.Ed25519));
        await store.DeleteAsync(new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), "ed", first.InstanceId));
        await store.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "ed", KeyType.Ed25519));

        await FluentActions.Awaiting(() => store.CreateSignerAsync("missing", NewInstanceId(), KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<KeyNotFoundException>();
        await FluentActions.Awaiting(() => store.CreateSignerAsync("ed", first.InstanceId, KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<KeyNotFoundException>();
    }

    [Fact]
    public async Task CreateSignerAsync_FromANeighbourNamespace_IsKeyNotFound()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var tenantA = CapableStoreTestSupport.NewStore(backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(backend, "tenant-b");
        var (alias, instanceId) = await tenantA.SeedAsync("ed", KeyType.Ed25519);

        await FluentActions.Awaiting(() => tenantB.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<KeyNotFoundException>();
    }

    [Fact]
    public async Task CreateSignerAsync_LegacyImportedKeyWithAPublicKeyItsTypeDoesNotAllow_IsUnavailable_NotAFaultOfTheCaller()
    {
        // The legacy import stores a pair as given; a 65-byte uncompressed secp256k1 key is not a
        // length the signer can verify against. That is the store's state, not an argument.
        using var store = CapableStoreTestSupport.NewStore();
        using var key = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var uncompressed = new byte[65];
        uncompressed[0] = 0x04;
        var info = await store.ImportAsync("odd", new KeyPair
        {
            KeyType = KeyType.Secp256k1,
            PublicKey = uncompressed,
            PrivateKey = key.PrivateKey,
        });

        var act = () => store.CreateSignerAsync("odd", info.InstanceId!.Value, KeyStoreAlgorithms.Es256K);

        var thrown = await act.Should().ThrowExactlyAsync<KeyStoreException>();
        thrown.Which.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.Which.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("info");
    }

    // ------------------------------------------------------------ CreateSignerAsync: precedence

    [Fact]
    public async Task CreateSignerAsync_ArgumentFaults_AreReportedAheadOfDisposal()
    {
        var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        store.Dispose();

        await FluentActions.Awaiting(() => store.CreateSignerAsync("", instanceId, KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("alias");
        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, default(KeyInstanceId), KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("instanceId");
        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, instanceId, default(KeyStoreAlgorithmId)))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("algorithm");
    }

    [Fact]
    public async Task CreateSignerAsync_Disposal_IsReportedAheadOfAnUnadvertisedAlgorithmAndOfCancellation()
    {
        var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        store.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Ed25519, cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.EcdhX25519))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task CreateSignerAsync_DisposedSharedBackend_IsReportedAheadOfCancellation()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns");
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        backend.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Ed25519, cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task CreateSignerAsync_UnadvertisedAlgorithm_IsReportedAheadOfCancellation()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, cts.Token);

        (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    public async Task CreateSignerAsync_Cancellation_IsReportedAheadOfWhatOnlyTheStoredKeyReveals()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("p256", KeyType.P256);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        foreach (var call in new Func<Task<ISigner>>[]
                 {
                     () => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256P1363, cts.Token),
                     () => store.CreateSignerAsync("missing", NewInstanceId(), KeyStoreAlgorithms.Es256P1363, cts.Token),
                     () => store.CreateSignerAsync(alias, NewInstanceId(), KeyStoreAlgorithms.Es256P1363, cts.Token),
                     // ES384 is advertised, but only the stored key shows it does not match.
                     () => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es384P1363, cts.Token),
                 })
        {
            (await FluentActions.Awaiting(call).Should().ThrowExactlyAsync<OperationCanceledException>())
                .Which.CancellationToken.Should().Be(cts.Token);
        }
    }

    // ------------------------------------------------------------ the constructor: NFR-3

    [Fact]
    public async Task Constructor_NullStoreOrInfo_IsArgumentNull()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(store, KeyType.Secp256k1);

        FluentActions.Invoking(() => new KeyInstanceSigner(null!, info, KeyStoreAlgorithms.Es256K))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("store");
        FluentActions.Invoking(() => new KeyInstanceSigner(store, null!, KeyStoreAlgorithms.Es256K))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("info");
    }

    [Fact]
    public async Task Constructor_MalformedInfo_IsAnArgumentFault_NamingInfo()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(store, KeyType.Secp256k1);

        var malformed = new (string Case, StoredKeyInfo Info)[]
        {
            ("no instance id", info with { InstanceId = null }),
            ("default instance id", info with { InstanceId = default(KeyInstanceId) }),
            ("empty alias", info with { Alias = "" }),
            ("control character in the alias", info with { Alias = "a\u0000" }),
            ("lone high surrogate alias", info with { Alias = "\uD800" }),
            ("lone low surrogate alias", info with { Alias = "x\uDC00" }),
            ("32-byte secp256k1 public key", info with { PublicKey = new byte[32] }),
            ("65-byte secp256k1 public key", info with { PublicKey = new byte[65] }),
            ("empty public key", info with { PublicKey = [] }),
            ("33-byte key relabelled Ed25519", info with { KeyType = KeyType.Ed25519 }),
        };

        foreach (var (name, bad) in malformed)
        {
            FluentActions.Invoking(() => new KeyInstanceSigner(store, bad, KeyStoreAlgorithms.Es256K))
                .Should().ThrowExactly<ArgumentException>(name).WithParameterName("info");
        }

        FluentActions.Invoking(() => new KeyInstanceSigner(store, info with { Alias = null! }, KeyStoreAlgorithms.Es256K))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("info");

        // An undefined key type has no valid public-key length either; the message shows the
        // key-type check, not the length check, is the one that refused it.
        FluentActions.Invoking(() => new KeyInstanceSigner(store, info with { KeyType = (KeyType)999 }, KeyStoreAlgorithms.Es256K))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("info").WithMessage("*999 is not a defined KeyType*");
    }

    [Fact]
    public async Task Constructor_AlgorithmTheSignerCannotVerify_IsAnArgumentFault_NamingAlgorithm()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(store, KeyType.Secp256k1);

        foreach (var algorithm in new[]
                 {
                     KeyStoreAlgorithms.Ed25519,              // a Sign id for another key type
                     KeyStoreAlgorithms.Es256P1363,
                     KeyStoreAlgorithms.EcdhP256,             // an agreement id
                     KeyStoreAlgorithms.BbsBls12381Sha256,    // the BBS id
                     new KeyStoreAlgorithmId("es256k-der"),   // well formed, unknown
                     new KeyStoreAlgorithmId("vendor-es256k"),
                 })
        {
            FluentActions.Invoking(() => new KeyInstanceSigner(store, info, algorithm))
                .Should().ThrowExactly<ArgumentException>(algorithm.Value).WithParameterName("algorithm");
        }

        FluentActions.Invoking(() => new KeyInstanceSigner(store, info, default))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("algorithm");
    }

    [Fact]
    public async Task Constructor_IdThatMatchesTheKeyTypeButIsNotASignAlgorithm_IsAnArgumentFault_NamingAlgorithm()
    {
        // Each id's key type matches the info, so only the operation check can refuse it.
        using var store = CapableStoreTestSupport.NewStore();

        foreach (var (keyType, algorithm) in new[]
                 {
                     (KeyType.P256, KeyStoreAlgorithms.EcdhP256),
                     (KeyType.X25519, KeyStoreAlgorithms.EcdhX25519),
                     (KeyType.Bls12381G2, KeyStoreAlgorithms.BbsBls12381Sha256),
                 })
        {
            var info = await SeedInfoAsync(store, keyType);
            FluentActions.Invoking(() => new KeyInstanceSigner(store, info, algorithm))
                .Should().ThrowExactly<ArgumentException>(algorithm.Value).WithParameterName("algorithm");
        }
    }

    [Fact]
    public async Task Constructor_DoesNotCallTheStore()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        var store = new HostileCapableStore(inner);

        _ = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Ed25519);

        store.Calls.Should().Be(0);
    }

    // ------------------------------------------------------------ a hostile store: the recoverable path

    [Fact]
    public async Task HostileStore_Recoverable_SignatureUnderAnotherKey_IsRejected()
    {
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        await AssertRecoverableRejectedAsync(
            (request, _) => Task.FromResult(Sign(other, request.Digest32.Span)));
    }

    public static TheoryData<int?> MalformedLengths() => new() { null, 0, 63, 65 };

    [Theory]
    [MemberData(nameof(MalformedLengths))]
    public async Task HostileStore_Recoverable_SignatureNot64Bytes_IsRejected(int? length)
    {
        await AssertRecoverableRejectedAsync(async (request, ct) =>
        {
            var honest = await request.Inner.SignDigestAsync(request.Request, ct);
            if (length is not { } n)
                return new RecoverableSignature(null!, honest.RecoveryId);

            var resized = new byte[n];
            honest.Signature64.AsSpan(0, Math.Min(n, 64)).CopyTo(resized);
            return new RecoverableSignature(resized, honest.RecoveryId);
        });
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(4)]
    public async Task HostileStore_Recoverable_RecoveryIdOutside0To3_IsRejected(int recoveryId)
    {
        // Recovery would refuse these too; the message shows the shape check refused them first.
        await AssertRecoverableRejectedAsync(async (request, ct) =>
            (await request.Inner.SignDigestAsync(request.Request, ct)) with { RecoveryId = recoveryId },
            expectedMessageFragment: "malformed");
    }

    [Fact]
    public async Task HostileStore_Recoverable_HighSTwin_IsRejected()
    {
        await AssertRecoverableRejectedAsync(async (request, ct) =>
        {
            var honest = await request.Inner.SignDigestAsync(request.Request, ct);
            var (twin, twinId) = RecoverableDigestRequestTests.HighSTwin(honest.Signature64, honest.RecoveryId);
            return new RecoverableSignature(twin, twinId);
        }, expectedMessageFragment: "low-S");
    }

    [Fact]
    public async Task HostileStore_Recoverable_ThatKeepsAndRewritesItsResult_CannotChangeWhatWasReturned()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        byte[]? retained = null;
        var store = new HostileCapableStore(inner)
        {
            SignDigest = async (request, ct) =>
            {
                var honest = await inner.SignDigestAsync(request, ct);
                retained = honest.Signature64;
                return honest;
            },
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Es256K);

        var result = await signer.SignDigestAsync(Digest);
        var returned = (byte[])result.Signature64.Clone();
        Array.Fill(retained!, (byte)0x5A);

        result.Signature64.Should().Equal(returned);
        result.Signature64.Should().NotBeSameAs(retained);
        Secp256k1Recoverable.RecoverPublicKey(Digest, result.Signature64, result.RecoveryId, compressed: true)
            .Should().Equal(info.PublicKey);
    }

    [Fact]
    public async Task HostileStore_Recoverable_ThatRewritesTheDigestItWasHanded_IsRejected_AndTheCallersBufferIsUntouched()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var rewrite = SHA256.HashData("another statement"u8);
        var store = new HostileCapableStore(inner)
        {
            SignDigest = (request, ct) =>
            {
                // The request's ReadOnlyMemory still exposes the array behind it. Rewrite it and
                // have the honest store sign the rewrite with the right key.
                MemoryMarshal.TryGetArray(request.Digest32, out var segment).Should().BeTrue();
                rewrite.CopyTo(segment.Array!, segment.Offset);
                return inner.SignDigestAsync(request, ct);
            },
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Es256K);
        var callerDigest = (byte[])Digest.Clone();

        var act = () => signer.SignDigestAsync(callerDigest);

        await act.Should().ThrowExactlyAsync<CryptographicException>(
            "the signer checks against its own digest copy, not the one it handed the store");
        callerDigest.Should().Equal(Digest, "the store never receives the caller's array");
    }

    [Fact]
    public async Task HostileStore_Recoverable_ThatLiesInBothSignAndInfo_IsStillRejected()
    {
        // The store signs with key B and reports key B as the instance's public key everywhere it
        // can. The signer never re-reads the key: its identity is the construction-time snapshot.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        using var keyB = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            SignDigest = (request, _) => Task.FromResult(Sign(keyB, request.Digest32.Span)),
            InfoLie = lied => lied with { PublicKey = keyB.PublicKey },
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Es256K);

        (await store.GetInfoAsync(info.Alias, info.InstanceId!.Value))!.PublicKey.Should().Equal(keyB.PublicKey,
            "precondition: the store's info really does lie");
        (await store.ListKeysAsync()).Single().PublicKey.Should().Equal(keyB.PublicKey);

        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<CryptographicException>();
        signer.PublicKey.ToArray().Should().Equal(info.PublicKey);
    }

    [Fact]
    public async Task HostileStore_RewritingTheSignersExposedPublicKey_CannotChangeItsIdentity()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        using var keyB = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            SignDigest = (request, _) => Task.FromResult(Sign(keyB, request.Digest32.Span)),
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Es256K);
        MemoryMarshal.TryGetArray(signer.PublicKey, out var exposed).Should().BeTrue();

        keyB.PublicKey.CopyTo(exposed.Array!, exposed.Offset);

        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<CryptographicException>();
        signer.PublicKey.ToArray().Should().Equal(info.PublicKey);
    }

    [Fact]
    public async Task HostileStore_ThatReturnsANullTask_IsRejected_OnBothPaths()
    {
        // The interface promises a task; a store that hands back null must not surface as a
        // NullReferenceException from the signer.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) => null!,
            SignDigest = (_, _) => null!,
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Es256K);

        await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<CryptographicException>();
        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<CryptographicException>();
    }

    [Fact]
    public async Task WellBehavedDouble_StillRoundTrips_OnBothPaths()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner);
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Es256K);

        await AssertSignsUnderAsync(signer, info.PublicKey);
        store.Calls.Should().Be(2);
    }

    // ------------------------------------------------------------ a hostile store: the ordinary path

    [Fact]
    public async Task HostileStore_Ordinary_SignatureUnderAnotherKey_IsRejected()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        var (otherAlias, otherInstance) = await inner.SeedAsync("other", KeyType.Ed25519);
        var store = new HostileCapableStore(inner)
        {
            Sign = (request, ct) => inner.SignAsync(request with { Alias = otherAlias, InstanceId = otherInstance }, ct),
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Ed25519);

        await FluentActions.Awaiting(() => signer.SignAsync(Payload))
            .Should().ThrowExactlyAsync<CryptographicException>().WithMessage("*does not verify*");
    }

    [Fact]
    public async Task HostileStore_Ordinary_ThatLiesInBothSignAndInfo_IsStillRejected()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        var other = await inner.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "other", KeyType.Ed25519));
        var store = new HostileCapableStore(inner)
        {
            Sign = (request, ct) => inner.SignAsync(request with { Alias = "other", InstanceId = other.InstanceId }, ct),
            InfoLie = lied => lied with { PublicKey = other.Info.PublicKey },
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Ed25519);

        (await store.GetInfoAsync(info.Alias, info.InstanceId!.Value))!.PublicKey.Should().Equal(other.Info.PublicKey,
            "precondition: the store's info really does lie");

        await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<CryptographicException>();
    }

    public static TheoryData<string, string> MeaninglessSignatures() => new()
    {
        { "es256-der", "null" },
        { "es256-der", "empty" },
        { "es256-der", "300602010102010" + "1" },       // DER for (R = 1, S = 1)
        { "es256-der", "DE" },                          // a single byte
        { "es256-p1363", "00" + new string('A', 124) }, // 63 bytes
        { "ed25519", new string('0', 128) },            // 64 zero bytes
        { "es256k", new string('F', 128) },             // R, S ≥ n
    };

    [Theory]
    [MemberData(nameof(MeaninglessSignatures))]
    public async Task HostileStore_Ordinary_MalformedOrMeaninglessSignature_IsRejected(string id, string hex)
    {
        var algorithm = new KeyStoreAlgorithmId(id);
        var keyType = id switch { "ed25519" => KeyType.Ed25519, "es256k" => KeyType.Secp256k1, _ => KeyType.P256 };
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, keyType);
        byte[]? returned = hex switch { "null" => null, "empty" => [], _ => Convert.FromHexString(hex) };
        var store = new HostileCapableStore(inner) { Sign = (_, _) => Task.FromResult(returned!) };
        var signer = new KeyInstanceSigner(store, info, algorithm);

        await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<CryptographicException>();
    }

    [Fact]
    public async Task HostileStore_Ordinary_ThatKeepsAndRewritesItsResult_CannotChangeWhatWasReturned()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        byte[]? retained = null;
        var store = new HostileCapableStore(inner)
        {
            Sign = async (request, ct) => retained = await inner.SignAsync(request, ct),
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Ed25519);

        var signature = await signer.SignAsync(Payload);
        var returned = (byte[])signature.Clone();
        Array.Fill(retained!, (byte)0x5A);

        signature.Should().Equal(returned);
        signature.Should().NotBeSameAs(retained);
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, info.PublicKey, Payload, signature).Should().BeTrue();
    }

    [Fact]
    public async Task HostileStore_Ordinary_ThatRewritesTheDataItWasHanded_IsRejected_AndTheCallersBufferIsUntouched()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        var store = new HostileCapableStore(inner)
        {
            Sign = (request, ct) =>
            {
                MemoryMarshal.TryGetArray(request.Data, out var segment).Should().BeTrue();
                Array.Fill(segment.Array!, (byte)'X', segment.Offset, segment.Count);
                return inner.SignAsync(request, ct);
            },
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Ed25519);
        var callerData = (byte[])Payload.Clone();

        var act = () => signer.SignAsync(callerData);

        await act.Should().ThrowExactlyAsync<CryptographicException>(
            "the signer verifies against its own copy of the data, not the one it handed the store");
        callerData.Should().Equal(Payload, "the store never receives the caller's array");
    }

    // ------------------------------------------------------------ helpers

    private static KeyInstanceId NewInstanceId() => RecoverableDigestRequestTests.NewInstanceId();

    private static async Task<StoredKeyInfo> SeedInfoAsync(CapableInMemoryKeyStore store, KeyType keyType)
    {
        var result = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), $"k-{keyType}", keyType));
        return result.Info;
    }

    private static RecoverableSignature Sign(KeyPair keyPair, ReadOnlySpan<byte> digest)
    {
        var digestCopy = digest.ToArray();
        var (signature, recoveryId) = keyPair.WithPrivateKey(privateKey => Secp256k1Recoverable.Sign(privateKey, digestCopy));
        return new RecoverableSignature(signature, recoveryId);
    }

    private static async Task AssertSignsUnderAsync(KeyInstanceSigner signer, byte[] publicKey)
    {
        var signature = await signer.SignAsync(Payload);
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.Secp256k1, publicKey, Payload, signature, EcdsaSignatureFormat.IeeeP1363)
            .Should().BeTrue();
        var recoverable = await signer.SignDigestAsync(Digest);
        Secp256k1Recoverable.RecoverPublicKey(Digest, recoverable.Signature64, recoverable.RecoveryId, compressed: true)
            .Should().Equal(publicKey);
    }

    /// <summary>A store call and the honest store behind it, for overrides that start from an honest result.</summary>
    private sealed record DigestCall(KeySignDigestRequest Request, CapableInMemoryKeyStore Inner);

    private static async Task AssertRecoverableRejectedAsync(
        Func<DigestCall, CancellationToken, Task<RecoverableSignature>> produce, string? expectedMessageFragment = null)
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            SignDigest = (request, ct) => produce(new DigestCall(request, inner), ct),
        };
        var signer = new KeyInstanceSigner(store, info, KeyStoreAlgorithms.Es256K);

        var thrown = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest))
            .Should().ThrowExactlyAsync<CryptographicException>();
        if (expectedMessageFragment is not null)
            thrown.Which.Message.Should().Contain(expectedMessageFragment);
    }

    private static Task AssertRecoverableRejectedAsync(
        Func<KeySignDigestRequest, CancellationToken, Task<RecoverableSignature>> produce)
        => AssertRecoverableRejectedAsync((call, ct) => produce(call.Request, ct));
}

/// <summary>
/// An <see cref="ICapableKeyStore"/> that delegates every member to a real
/// <see cref="CapableInMemoryKeyStore"/>, except where a test overrides the two signing members or
/// rewrites the infos it reports. It counts every call, so a test can assert the signer did not
/// reach the store at all.
/// </summary>
internal sealed class HostileCapableStore(CapableInMemoryKeyStore inner) : ICapableKeyStore
{
    private int _calls;

    /// <summary>Replaces <see cref="SignAsync(KeySignRequest, CancellationToken)"/>, when set.</summary>
    internal Func<KeySignRequest, CancellationToken, Task<byte[]>>? Sign { get; init; }

    /// <summary>Replaces <see cref="SignDigestAsync(KeySignDigestRequest, CancellationToken)"/>, when set.</summary>
    internal Func<KeySignDigestRequest, CancellationToken, Task<RecoverableSignature>>? SignDigest { get; init; }

    /// <summary>Rewrites every info the query members report, when set.</summary>
    internal Func<StoredKeyInfo, StoredKeyInfo>? InfoLie { get; init; }

    internal int Calls => Volatile.Read(ref _calls);

    public KeyStoreNamespaceId NamespaceId => Count(inner.NamespaceId);

    public Task<KeyStoreCapabilitySet> GetCapabilitiesAsync(CancellationToken ct = default) => Count(inner.GetCapabilitiesAsync(ct));

    public Task<KeyMutationResult> GenerateAsync(KeyGenerateRequest request, CancellationToken ct = default) => Count(inner.GenerateAsync(request, ct));

    public Task<KeyMutationResult> ImportAsync(KeyImportRequest request, CancellationToken ct = default) => Count(inner.ImportAsync(request, ct));

    public Task<KeyDeleteResult> DeleteAsync(KeyDeleteRequest request, CancellationToken ct = default) => Count(inner.DeleteAsync(request, ct));

    public Task<KeyMutationOutcome?> GetMutationOutcomeAsync(KeyMutationKind kind, KeyOperationId operationId, CancellationToken ct = default)
        => Count(inner.GetMutationOutcomeAsync(kind, operationId, ct));

    public async Task<StoredKeyInfo?> GetInfoAsync(string alias, KeyInstanceId instanceId, CancellationToken ct = default)
    {
        Count(0);
        var info = await inner.GetInfoAsync(alias, instanceId, ct);
        return info is null || InfoLie is null ? info : InfoLie(info);
    }

    public async Task<IReadOnlyList<StoredKeyInfo>> ListKeysAsync(CancellationToken ct = default)
    {
        Count(0);
        var infos = await inner.ListKeysAsync(ct);
        return InfoLie is null ? infos : infos.Select(InfoLie).ToArray();
    }

    public Task<byte[]> SignAsync(KeySignRequest request, CancellationToken ct = default)
    {
        Count(0);
        return Sign is { } sign ? sign(request, ct) : inner.SignAsync(request, ct);
    }

    public Task<RecoverableSignature> SignDigestAsync(KeySignDigestRequest request, CancellationToken ct = default)
    {
        Count(0);
        return SignDigest is { } signDigest ? signDigest(request, ct) : inner.SignDigestAsync(request, ct);
    }

    public Task<ISigner> CreateSignerAsync(string alias, KeyInstanceId instanceId, KeyStoreAlgorithmId algorithm, CancellationToken ct = default)
        => Count(inner.CreateSignerAsync(alias, instanceId, algorithm, ct));

    public Task<byte[]> SignBbsAsync(KeyBbsSignRequest request, CancellationToken ct = default) => Count(inner.SignBbsAsync(request, ct));

    public Task<byte[]> DeriveSharedSecretAsync(KeyAgreementRequest request, CancellationToken ct = default)
        => Count(inner.DeriveSharedSecretAsync(request, ct));

    public Task<StoredKeyInfo> GenerateAsync(string alias, KeyType keyType, CancellationToken ct = default) => Count(inner.GenerateAsync(alias, keyType, ct));

    public Task<StoredKeyInfo> ImportAsync(string alias, KeyPair keyPair, CancellationToken ct = default) => Count(inner.ImportAsync(alias, keyPair, ct));

    public Task<StoredKeyInfo?> GetInfoAsync(string alias, CancellationToken ct = default) => Count(inner.GetInfoAsync(alias, ct));

    public Task<byte[]> SignAsync(string alias, ReadOnlyMemory<byte> data, CancellationToken ct = default) => Count(inner.SignAsync(alias, data, ct));

    public Task<RecoverableSignature> SignDigestAsync(string alias, ReadOnlyMemory<byte> digest32, CancellationToken ct = default)
        => Count(inner.SignDigestAsync(alias, digest32, ct));

    public Task<ISigner> CreateSignerAsync(string alias, CancellationToken ct = default) => Count(inner.CreateSignerAsync(alias, ct));

    public Task<byte[]> DeriveSharedSecretAsync(string alias, ReadOnlyMemory<byte> peerPublicKey, CancellationToken ct = default)
        => Count(inner.DeriveSharedSecretAsync(alias, peerPublicKey, ct));

    public Task<IReadOnlyList<string>> ListAsync(CancellationToken ct = default) => Count(inner.ListAsync(ct));

    public Task<bool> DeleteAsync(string alias, CancellationToken ct = default) => Count(inner.DeleteAsync(alias, ct));

    private T Count<T>(T value)
    {
        Interlocked.Increment(ref _calls);
        return value;
    }
}
