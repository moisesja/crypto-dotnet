using FluentAssertions;
using NetCrypto.Tests.KeyStore;

namespace NetCrypto.Tests.Crypto;

[Trait("Category", "NativeFFI")]
public sealed class BbsPseudonymTests
{
    private readonly DefaultBbsCryptoProvider _provider = new();
    private static readonly byte[][] Messages = ["Ada"u8.ToArray(), "Member since 2024"u8.ToArray()];
    private static readonly byte[] Header = "issuer context"u8.ToArray();

    [Theory]
    [InlineData(BbsPseudonymProfile.Pseudonym, 144, 376)]
    [InlineData(BbsPseudonymProfile.HolderBindingPseudonym, 176, 408)]
    public async Task PseudonymsAreVerifiedAndScopedToHolderAndVerifier(
        BbsPseudonymProfile profile, int commitmentLength, int proofLength)
    {
        _provider.IsPseudonymAvailable.Should().BeTrue();
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instance) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var issuer = (await store.GetInfoAsync(alias, instance))!.PublicKey;
        var capabilities = await store.GetCapabilitiesAsync();
        capabilities.Find(KeyType.Bls12381G2, KeyStoreOperation.BbsPseudonymSign,
            KeyStoreAlgorithms.BbsPseudonymBls12381Sha256).Should().NotBeNull();

        using var prover = _provider.CreatePseudonymSecret();
        using var differentProver = _provider.CreatePseudonymSecret();
        using var holder = profile == BbsPseudonymProfile.HolderBindingPseudonym
            ? _provider.CreateHolderBindingSecret()
            : null;
        using var otherHolder = profile == BbsPseudonymProfile.HolderBindingPseudonym
            ? _provider.CreateHolderBindingSecret()
            : null;
        using var commitment = _provider.CreatePseudonymCommitment(prover, holder);
        using var otherCommitment = _provider.CreatePseudonymCommitment(differentProver, otherHolder);
        commitment.Profile.Should().Be(profile);
        commitment.CommitmentWithProof.Should().HaveCount(commitmentLength);

        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var nextEntropy = _provider.CreatePseudonymIssuerEntropy();
        var request = new KeyBbsPseudonymSignRequest(alias, instance, KeyStoreAlgorithms.BbsPseudonymBls12381Sha256,
            Array.ConvertAll(Messages, bytes => (ReadOnlyMemory<byte>)bytes), Header, profile,
            commitment.CommitmentWithProof, entropy);
        var signature = await store.SignBbsPseudonymAsync(request);
        using var credential = _provider.VerifyAndFinalizePseudonym(issuer, signature, commitment, entropy, Messages, Header);
        credential.Should().NotBeNull();
        credential!.Profile.Should().Be(profile);
        _provider.VerifyAndFinalizePseudonym(issuer, signature, commitment, nextEntropy, Messages, Header)
            .Should().BeNull();
        _provider.VerifyAndFinalizePseudonym(issuer, signature, otherCommitment, entropy, Messages, Header)
            .Should().BeNull();

        var first = _provider.DerivePseudonymProof(credential, "verifier A"u8, [1], "challenge one"u8);
        var second = _provider.DerivePseudonymProof(credential, "verifier A"u8, [1], "another challenge"u8);
        var otherContext = _provider.DerivePseudonymProof(credential, "verifier B"u8, [1]);
        first.Proof.Should().HaveCount(proofLength);
        second.Pseudonym.Should().Equal(first.Pseudonym);
        otherContext.Pseudonym.Should().NotEqual(first.Pseudonym);
        var verified = _provider.VerifyPseudonymProof(issuer, profile, first.Proof, first.Pseudonym,
            "verifier A"u8, [Messages[1]], [1], "challenge one"u8, Header);
        verified.Should().Equal(first.Pseudonym).And.NotBeSameAs(first.Pseudonym);
        _provider.VerifyPseudonymProof(issuer, profile, first.Proof, first.Pseudonym, "verifier B"u8,
            [Messages[1]], [1], "challenge one"u8, Header).Should().BeNull();
        _provider.VerifyPseudonymProof(issuer, profile, first.Proof, otherContext.Pseudonym, "verifier A"u8,
            [Messages[1]], [1], "challenge one"u8, Header).Should().BeNull();

        var otherProfile = profile == BbsPseudonymProfile.Pseudonym
            ? BbsPseudonymProfile.HolderBindingPseudonym
            : BbsPseudonymProfile.Pseudonym;
        _provider.VerifyPseudonymProof(issuer, otherProfile, first.Proof, first.Pseudonym, "verifier A"u8,
            [Messages[1]], [1], "challenge one"u8, Header).Should().BeNull();

        var otherSignature = await store.SignBbsPseudonymAsync(request with
        {
            CommitmentWithProof = otherCommitment.CommitmentWithProof,
        });
        using var otherCredential = _provider.VerifyAndFinalizePseudonym(issuer, otherSignature, otherCommitment,
            entropy, Messages, Header);
        otherCredential.Should().NotBeNull();
        _provider.DerivePseudonymProof(otherCredential!, "verifier A"u8, [1]).Pseudonym
            .Should().NotEqual(first.Pseudonym);

        using var reissue = _provider.CreatePseudonymCommitment(prover, holder);
        var reusedEntropy = await store.SignBbsPseudonymAsync(request with { CommitmentWithProof = reissue.CommitmentWithProof });
        using var retainedPseudonym = _provider.VerifyAndFinalizePseudonym(issuer, reusedEntropy, reissue, entropy, Messages, Header);
        _provider.DerivePseudonymProof(retainedPseudonym!, "verifier A"u8, [1]).Pseudonym
            .Should().Equal(first.Pseudonym);
        var freshEntropy = await store.SignBbsPseudonymAsync(request with
        {
            IssuerEntropy = nextEntropy,
            CommitmentWithProof = reissue.CommitmentWithProof,
        });
        using var freshCredential = _provider.VerifyAndFinalizePseudonym(issuer, freshEntropy, reissue, nextEntropy, Messages, Header);
        _provider.DerivePseudonymProof(freshCredential!, "verifier A"u8, [1]).Pseudonym
            .Should().NotEqual(first.Pseudonym);

        if (holder is not null)
        {
            holder.Dispose();
            FluentActions.Invoking(() => _provider.DerivePseudonymProof(credential, "verifier A"u8, [1]))
                .Should().Throw<ObjectDisposedException>();
        }
    }

    [Fact]
    public async Task PseudonymIssuanceChecksTheAdvertisedIssuerKey()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: _provider);
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        var instance = CapableStoreTestSupport.PlantUnchecked(backend, "ns", "issuer", pair, other.PublicKey);
        using var prover = _provider.CreatePseudonymSecret();
        using var commitment = _provider.CreatePseudonymCommitment(prover);
        var request = new KeyBbsPseudonymSignRequest("issuer", instance,
            KeyStoreAlgorithms.BbsPseudonymBls12381Sha256, [], Header, commitment.Profile,
            commitment.CommitmentWithProof, _provider.CreatePseudonymIssuerEntropy());

        var act = () => store.SignBbsPseudonymAsync(request);
        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<System.Security.Cryptography.CryptographicException>()
            .Which.Message.Should().Contain("public key advertised for alias 'issuer'");
    }

    [Fact]
    public void FinalizedCredentialOwnsTheVerifiedSnapshotAndHasAnIndependentLifetime()
    {
        using var issuer = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var commitment = _provider.CreatePseudonymCommitment(prover);
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var publicKey = issuer.PublicKey;
        byte[] header = "header"u8.ToArray();
        byte[][] messages = ["claim"u8.ToArray()];
        var signature = issuer.WithPrivateKey(key => _provider.SignPseudonym(key, commitment.Profile,
            commitment.CommitmentWithProof, entropy, messages, header));
        using var credential = _provider.VerifyAndFinalizePseudonym(publicKey, signature, commitment, entropy, messages, header);
        credential.Should().NotBeNull();
        publicKey[0] = 0;
        signature[0] = 0;
        messages[0][0] = 0;
        header[0] = 0;
        commitment.Dispose();
        prover.Dispose();

        var presentation = _provider.DerivePseudonymProof(credential!, "verifier"u8, [0]);
        _provider.VerifyPseudonymProof(issuer.PublicKey, credential!.Profile, presentation.Proof, presentation.Pseudonym,
            "verifier"u8, ["claim"u8.ToArray()], [0], header: "header"u8).Should().Equal(presentation.Pseudonym);
        credential.Dispose();
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(credential, "verifier"u8, [0]))
            .Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public async Task PseudonymArgumentsIdentifyTheInvalidBoundary()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instance) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var commitment = _provider.CreatePseudonymCommitment(prover);
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        FluentActions.Invoking(() => _provider.SignPseudonym(new byte[32], commitment.Profile,
            commitment.CommitmentWithProof, entropy, []))
            .Should().Throw<ArgumentException>().WithParameterName("privateKey");
        var request = new KeyBbsPseudonymSignRequest(alias, instance, KeyStoreAlgorithms.BbsPseudonymBls12381Sha256,
            [], Header, commitment.Profile, commitment.CommitmentWithProof, new byte[32]);
        await FluentActions.Awaiting(() => store.SignBbsPseudonymAsync(request))
            .Should().ThrowAsync<ArgumentException>().WithParameterName("request");

        var publicKey = (await store.GetInfoAsync(alias, instance))!.PublicKey;
        var signature = await store.SignBbsPseudonymAsync(request with { IssuerEntropy = entropy });
        using var credential = _provider.VerifyAndFinalizePseudonym(publicKey, signature, commitment, entropy, [], Header);
        credential.Should().NotBeNull();
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(credential!, [], []))
            .Should().Throw<ArgumentException>().WithParameterName("verifierContext");
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(credential!, "verifier"u8, null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("revealedIndices");

        var presentation = _provider.DerivePseudonymProof(credential!, "verifier"u8, []);
        _provider.VerifyPseudonymProof(publicKey, commitment.Profile, presentation.Proof[..^1],
            presentation.Pseudonym, "verifier"u8, [], [], header: Header).Should().BeNull();
        FluentActions.Invoking(() => _provider.VerifyPseudonymProof(publicKey, (BbsPseudonymProfile)99,
            presentation.Proof, presentation.Pseudonym, "verifier"u8, [], []))
            .Should().Throw<ArgumentOutOfRangeException>().WithParameterName("profile");
    }
}
