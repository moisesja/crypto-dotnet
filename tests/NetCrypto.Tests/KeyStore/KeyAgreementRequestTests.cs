using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// FR-7 key agreement (issue #11) through
/// <see cref="ICapableKeyStore.DeriveSharedSecretAsync(KeyAgreementRequest, CancellationToken)"/>,
/// the request-based member that replaced the alias-only <c>DeriveSharedSecretAsync(alias, peer)</c>
/// (issue #118): the raw Z matches <see cref="ICryptoProvider.DeriveSharedSecret"/> for the
/// extractable equivalent on every ECDH curve, a key that cannot do ECDH and an unknown alias are
/// refused before the provider runs, and a wrong-length peer key is the request's fault.
/// </summary>
public class KeyAgreementRequestTests
{
    public static TheoryData<KeyType, string> AgreementAlgorithms() => new()
    {
        { KeyType.X25519, "ecdh-x25519" },
        { KeyType.P256, "ecdh-p256" },
        { KeyType.P384, "ecdh-p384" },
        { KeyType.P521, "ecdh-p521" },
    };

    [Theory]
    [MemberData(nameof(AgreementAlgorithms))]
    public async Task AnImportedKey_DerivesTheProvidersZ_FromEitherSide(KeyType keyType, string id)
    {
        // Acceptance criterion: a non-extractable key-agreement key in the store must produce the
        // same raw Z as ICryptoProvider.DeriveSharedSecret would for the extractable equivalent.
        using var alice = CapableStoreTestSupport.KeyGenerator.Generate(keyType); // remote peer (extractable, for reference)
        using var bob = CapableStoreTestSupport.KeyGenerator.Generate(keyType);   // recipient — imported into the store
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.ImportPairAsync("bob", bob);

        var zFromStore = await store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, new KeyStoreAlgorithmId(id), alice.PublicKey));

        // 1. Equals what the raw provider computes from Bob's extracted scalar.
        zFromStore.Should().Equal(CapableStoreTestSupport.CryptoProvider.DeriveSharedSecret(keyType, bob.PrivateKey, alice.PublicKey));

        // 2. Equals Alice's independent derivation — i.e. the two parties agree.
        zFromStore.Should().Equal(CapableStoreTestSupport.CryptoProvider.DeriveSharedSecret(keyType, alice.PrivateKey, bob.PublicKey));

        // The only key material the store surfaces is the public key.
        (await store.GetInfoAsync(alias, instanceId))!.PublicKey.Should().Equal(bob.PublicKey);
    }

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.Secp256k1)]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public async Task AKeyThatCannotDoEcdh_IsUnsupported_UnderEveryAgreementAlgorithm_BeforeTheProvider(KeyType keyType)
    {
        // An Ed25519 seed is 32 bytes, exactly an X25519 scalar's length: only the store's own
        // key-type check stops a signing key being used for agreement.
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("signing-key", keyType);

        foreach (var row in AgreementAlgorithms())
        {
            var (peerType, id) = ((KeyType)row[0], (string)row[1]);
            using var peer = CapableStoreTestSupport.KeyGenerator.Generate(peerType);

            var act = () => store.DeriveSharedSecretAsync(
                new KeyAgreementRequest(alias, instanceId, new KeyStoreAlgorithmId(id), peer.PublicKey));

            (await act.Should().ThrowExactlyAsync<KeyStoreException>($"a {keyType} key under {id}"))
                .Which.Error.Should().Be(KeyStoreError.Unsupported);
        }

        crypto.AgreeCalls.Should().Be(0, "the key type is checked before the provider sees the stored key");
    }

    [Fact]
    public async Task AnUnknownAlias_IsKeyNotFound_BeforeTheProvider()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P256);

        var act = () => store.DeriveSharedSecretAsync(new KeyAgreementRequest(
            "nonexistent", new KeyInstanceId("instance-1"), KeyStoreAlgorithms.EcdhP256, peer.PublicKey));

        await act.Should().ThrowExactlyAsync<KeyNotFoundException>();
        crypto.AgreeCalls.Should().Be(0);
    }

    public static TheoryData<KeyType, string, byte[]> WrongLengthPeerKeys() => new()
    {
        { KeyType.X25519, "ecdh-x25519", new byte[31] },
        // A compressed point is 0x02/0x03 ‖ X: 33, 49 and 67 bytes on P-256, P-384 and P-521.
        { KeyType.P256, "ecdh-p256", [0x02, .. new byte[31]] },
        { KeyType.P384, "ecdh-p384", [0x02, .. new byte[47]] },
        { KeyType.P521, "ecdh-p521", [0x02, .. new byte[65]] },
    };

    [Theory]
    [MemberData(nameof(WrongLengthPeerKeys))]
    public async Task AWrongLengthPeerKey_IsAnArgumentFault_NamingTheRequest(KeyType keyType, string id, byte[] peer)
    {
        // The agreement contract: a malformed peer public key is an ArgumentException, not the
        // opaque platform CryptographicException and not a retryable backend outage. The store
        // reports it against the parameter the caller passed (L5: assert WithParameterName, not
        // merely that something threw).
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("bob", keyType);

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, new KeyStoreAlgorithmId(id), peer));

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
    }
}
