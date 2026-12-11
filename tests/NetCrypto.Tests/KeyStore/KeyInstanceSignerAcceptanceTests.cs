using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// FR-7 and FR-12b acceptance checks for <see cref="KeyInstanceSigner"/> that
/// <c>KeyInstanceSignerTests</c> does not make, carried over from the alias-only
/// <c>KeyStoreSigner</c> it replaces (issue #118): a test-double store proves the signer never
/// reads private key material; a signer whose info advertises another key never returns the
/// honest store's signature; and the buffers the signer was built from cannot change its identity.
/// </summary>
public class KeyInstanceSignerAcceptanceTests
{
    private static readonly byte[] Payload = "key instance signer acceptance"u8.ToArray();
    private static readonly byte[] Digest = SHA256.HashData("a digest the caller computed"u8);

    private static KeyStoreCapability SignCapability(KeyType keyType, KeyStoreAlgorithmId algorithm) =>
        new(keyType, KeyStoreOperation.Sign, algorithm, CapableInMemoryKeyStore.MaxSignInputBytes);

    private static StoredKeyInfo InfoFor(KeyPair keyPair, string alias) => new()
    {
        Alias = alias,
        KeyType = keyPair.KeyType,
        PublicKey = keyPair.PublicKey,
        InstanceId = new KeyInstanceId("instance-1"),
    };

    public static TheoryData<KeyType, string> SignAlgorithms() => new()
    {
        { KeyType.Ed25519, "ed25519" },
        { KeyType.P256, "es256-der" },
        { KeyType.Secp256k1, "es256k" },
    };

    // FR-7: a test-double store proves the signer never reads private key material. Its
    // identity comes from construction, and the only store call a signature costs is one
    // request naming the instance. ICapableKeyStore has no member that returns private key
    // material, and the double records and refuses every member but the two signing ones.
    [Theory]
    [MemberData(nameof(SignAlgorithms))]
    public async Task SignAsync_DelegatesOneRequestNamingTheInstance_WithoutReadingPrivateKeyMaterial(KeyType keyType, string id)
    {
        using var keyPair = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        var algorithm = new KeyStoreAlgorithmId(id);
        var info = InfoFor(keyPair, "vault-alias");
        var store = new RecordingCapableStore(keyPair);
        var signer = new KeyInstanceSigner(store, info, SignCapability(keyType, algorithm));

        signer.KeyType.Should().Be(keyType);
        signer.PublicKey.ToArray().Should().Equal(keyPair.PublicKey);
        signer.MultibasePublicKey.Should().Be(keyPair.MultibasePublicKey);
        store.Calls.Should().BeEmpty("reading signer metadata must not touch the key store");

        var signature = await signer.SignAsync(Payload);

        store.Calls.Should().Equal([nameof(ICapableKeyStore.SignAsync)], "a signature costs one signing request and nothing else");
        var request = store.SignRequests.Should().ContainSingle().Subject;
        request.Alias.Should().Be("vault-alias");
        request.InstanceId.Should().Be(info.InstanceId);
        request.Algorithm.Should().Be(algorithm);
        request.Data.Should().Equal(Payload);

        var format = id.EndsWith("-der", StringComparison.Ordinal) ? EcdsaSignatureFormat.Der : EcdsaSignatureFormat.IeeeP1363;
        CapableStoreTestSupport.CryptoProvider.Verify(keyType, keyPair.PublicKey, Payload, signature, format)
            .Should().BeTrue("the delegated signature round-trips against the public key");
    }

    [Fact]
    public async Task SignDigestAsync_DelegatesOneRequestNamingTheInstance_WithoutReadingPrivateKeyMaterial()
    {
        using var keyPair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var info = InfoFor(keyPair, "vault-alias");
        var store = new RecordingCapableStore(keyPair);
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        var result = await signer.SignDigestAsync(Digest);

        store.Calls.Should().Equal([nameof(ICapableKeyStore.SignDigestAsync)], "a signature costs one signing request and nothing else");
        var request = store.DigestRequests.Should().ContainSingle().Subject;
        request.Alias.Should().Be("vault-alias");
        request.InstanceId.Should().Be(info.InstanceId);
        request.Digest.Should().Equal(Digest);
        Secp256k1Recoverable.RecoverPublicKey(Digest, result.Signature64, result.RecoveryId, compressed: true)
            .Should().Equal(keyPair.PublicKey);
    }

    // FR-12b boundary verification, advertised-key mismatch: an honest store signs with the
    // instance's real key, but the signer was built from an info naming another key. The signer
    // checks against its own snapshot, so it refuses rather than return a signature that does not
    // speak for the key it advertises.
    [Fact]
    public async Task ASignerWhoseInfoAdvertisesAnotherKey_RefusesTheHonestStoresSignature_OnBothPaths()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var real = (await store.GetInfoAsync(alias, instanceId))!;
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var signer = new KeyInstanceSigner(
            store, real with { PublicKey = other.PublicKey }, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        var honest = await store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, Digest));
        Secp256k1Recoverable.RecoverPublicKey(Digest, honest.Signature64, honest.RecoveryId, compressed: true)
            .Should().Equal(real.PublicKey, "precondition: the store signs with the instance's real key");

        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest))
            .Should().ThrowExactlyAsync<CryptographicException>("the signature recovers to the real key, not the advertised one");
        await FluentActions.Awaiting(() => signer.SignAsync(Payload))
            .Should().ThrowExactlyAsync<CryptographicException>("the signature does not verify under the advertised key");
        signer.PublicKey.ToArray().Should().Equal(other.PublicKey);
    }

    // FR-12b / L13: a caller cannot change the signer's identity by writing to the array the
    // info was built from, or to one read back from the info, after the signer exists. The store
    // signs with the key those writes install, so a signer that followed them would accept it.
    [Fact]
    public async Task WritingToTheBuffersTheSignerWasBuiltFrom_CannotChangeItsIdentity()
    {
        using var original = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        using var replacement = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var advertised = original.PublicKey;
        var info = new StoredKeyInfo
        {
            Alias = "evm",
            KeyType = KeyType.Secp256k1,
            PublicKey = advertised,
            InstanceId = new KeyInstanceId("instance-1"),
        };
        var store = new RecordingCapableStore(replacement);
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));
        var multibase = signer.MultibasePublicKey;
        var readBack = info.PublicKey;

        replacement.PublicKey.CopyTo(advertised, 0);
        replacement.PublicKey.CopyTo(readBack, 0);

        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest))
            .Should().ThrowExactlyAsync<CryptographicException>("the signer checks against the key it was built with");
        await FluentActions.Awaiting(() => signer.SignAsync(Payload))
            .Should().ThrowExactlyAsync<CryptographicException>("the signer verifies against the key it was built with");
        store.Calls.Should().Equal(
            [nameof(ICapableKeyStore.SignDigestAsync), nameof(ICapableKeyStore.SignAsync)],
            "the store was asked both times; the refusal is the signer's own check");
        signer.PublicKey.ToArray().Should().Equal(original.PublicKey);
        signer.MultibasePublicKey.Should().Be(multibase);
    }

    // Issue #118: StoredKeyInfo refuses a default instance id on init, but an info built without
    // running its initializer still carries one: a serializer that ignores `required` (Newtonsoft
    // does), Activator.CreateInstance, or reflection. The signer is bound to an instance, so it
    // re-checks the id it was given and refuses the info before it exists.
    [Fact]
    public void AnInfoThatBypassedItsInitCheck_WithADefaultInstanceId_IsRefusedByTheSigner()
    {
        using var keyPair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var info = InfoFor(keyPair, "evm") with { };
        typeof(StoredKeyInfo)
            .GetField("_instanceId", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .SetValue(info, default(KeyInstanceId));
        info.InstanceId.Value.Should().BeNull("precondition: the info carries a default id");
        var store = new RecordingCapableStore(keyPair);

        var act = () => new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        act.Should().ThrowExactly<ArgumentException>()
            .WithParameterName("info")
            .WithMessage("*InstanceId*");
        store.Calls.Should().BeEmpty("the constructor refuses the info without calling the store");
    }

    // Keyed by case name: xUnit serializes theory data, and a lone surrogate does not survive it.
    private static readonly Dictionary<string, string> MalformedIdByCase = new()
    {
        ["empty"] = "",
        ["control character"] = "id\u0000",
        ["lone high surrogate"] = "id\uD800",
        ["513 characters"] = new string('a', 513),
    };

    public static TheoryData<string> MalformedIdCases => new(MalformedIdByCase.Keys);

    // The same bypass with a malformed rather than default id: KeyInstanceId validates its value on
    // construction and init, so only code that skips both can produce one, and the signer's own
    // check is what stands in its way (its constructor documents "a default or malformed instance id").
    [Theory]
    [MemberData(nameof(MalformedIdCases))]
    public void AnInfoThatBypassedItsInitCheck_WithAMalformedInstanceId_IsRefusedByTheSigner(string @case)
    {
        using var keyPair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var info = InfoFor(keyPair, "evm") with { };
        object malformedId = new KeyInstanceId("placeholder");
        typeof(KeyInstanceId)
            .GetField("_value", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .SetValue(malformedId, MalformedIdByCase[@case]);
        typeof(StoredKeyInfo)
            .GetField("_instanceId", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .SetValue(info, (KeyInstanceId)malformedId);
        info.InstanceId.Value.Should().Be(MalformedIdByCase[@case], "precondition: the info carries the {0} id", @case);
        var store = new RecordingCapableStore(keyPair);

        var act = () => new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        act.Should().ThrowExactly<ArgumentException>("a {0} instance id is malformed", @case)
            .WithParameterName("info")
            .WithMessage("*InstanceId*");
        store.Calls.Should().BeEmpty();
    }

    /// <summary>
    /// A hand-written <see cref="ICapableKeyStore"/> standing in for an HSM- or KMS-backed store:
    /// it holds a real <see cref="KeyPair"/> and reads the private key only inside its two signing
    /// members, with the key it holds whatever the request names. Every other member records the
    /// call and throws, so a forbidden access surfaces both in <see cref="Calls"/> and as a failure.
    /// </summary>
    private sealed class RecordingCapableStore(KeyPair keyPair) : ICapableKeyStore
    {
        internal List<string> Calls { get; } = [];

        internal List<(string Alias, KeyInstanceId InstanceId, KeyStoreAlgorithmId Algorithm, byte[] Data)> SignRequests { get; } = [];

        internal List<(string Alias, KeyInstanceId InstanceId, byte[] Digest)> DigestRequests { get; } = [];

        public Task<byte[]> SignAsync(KeySignRequest request, CancellationToken ct = default)
        {
            Calls.Add(nameof(SignAsync));
            var data = request.Data.ToArray();
            SignRequests.Add((request.Alias, request.InstanceId, request.Algorithm, data));
            var format = request.Algorithm.Value.EndsWith("-der", StringComparison.Ordinal)
                ? EcdsaSignatureFormat.Der
                : EcdsaSignatureFormat.IeeeP1363;

            // The private key is read here, inside the store boundary, and nowhere else.
            return Task.FromResult(keyPair.WithPrivateKey(
                privateKey => CapableStoreTestSupport.CryptoProvider.Sign(keyPair.KeyType, privateKey, data, format)));
        }

        public Task<RecoverableSignature> SignDigestAsync(KeySignDigestRequest request, CancellationToken ct = default)
        {
            Calls.Add(nameof(SignDigestAsync));
            var digest = request.Digest32.ToArray();
            DigestRequests.Add((request.Alias, request.InstanceId, digest));
            var (signature, recoveryId) = keyPair.WithPrivateKey(privateKey => Secp256k1Recoverable.Sign(privateKey, digest));
            return Task.FromResult(new RecoverableSignature(signature, recoveryId));
        }

        public KeyStoreNamespaceId NamespaceId => throw Forbidden(nameof(NamespaceId));

        public Task<KeyStoreCapabilitySet> GetCapabilitiesAsync(CancellationToken ct = default)
            => throw Forbidden(nameof(GetCapabilitiesAsync));

        public Task<KeyMutationResult> GenerateAsync(KeyGenerateRequest request, CancellationToken ct = default)
            => throw Forbidden(nameof(GenerateAsync));

        public Task<KeyMutationResult> ImportAsync(KeyImportRequest request, CancellationToken ct = default)
            => throw Forbidden(nameof(ImportAsync));

        public Task<KeyDeleteResult> DeleteAsync(KeyDeleteRequest request, CancellationToken ct = default)
            => throw Forbidden(nameof(DeleteAsync));

        public Task<KeyMutationOutcome?> GetMutationOutcomeAsync(
            KeyMutationKind kind, KeyOperationId operationId, CancellationToken ct = default)
            => throw Forbidden(nameof(GetMutationOutcomeAsync));

        public Task<StoredKeyInfo?> GetInfoAsync(string alias, CancellationToken ct = default)
            => throw Forbidden(nameof(GetInfoAsync));

        public Task<StoredKeyInfo?> GetInfoAsync(string alias, KeyInstanceId instanceId, CancellationToken ct = default)
            => throw Forbidden(nameof(GetInfoAsync));

        public Task<IReadOnlyList<StoredKeyInfo>> ListKeysAsync(CancellationToken ct = default)
            => throw Forbidden(nameof(ListKeysAsync));

        public Task<ISigner> CreateSignerAsync(
            string alias, KeyInstanceId instanceId, KeyStoreAlgorithmId algorithm, CancellationToken ct = default)
            => throw Forbidden(nameof(CreateSignerAsync));

        public Task<byte[]> SignBbsAsync(KeyBbsSignRequest request, CancellationToken ct = default)
            => throw Forbidden(nameof(SignBbsAsync));

        public Task<byte[]> DeriveSharedSecretAsync(KeyAgreementRequest request, CancellationToken ct = default)
            => throw Forbidden(nameof(DeriveSharedSecretAsync));

        private InvalidOperationException Forbidden(string member)
        {
            Calls.Add(member);
            return new InvalidOperationException($"KeyInstanceSigner must not call ICapableKeyStore.{member}.");
        }
    }
}
