using FluentAssertions;
using NetCrypto.Tests.KeyStore;

namespace NetCrypto.Tests.Crypto;

[Trait("Category", "NativeFFI")]
public sealed class BbsHolderBindingTests
{
    private readonly DefaultBbsCryptoProvider _provider = new();
    private static readonly byte[][] Messages = ["Ada"u8.ToArray(), "Member since 2024"u8.ToArray()];
    private static readonly byte[] Header = "issuer context"u8.ToArray();
    private static readonly byte[] Challenge = "verifier challenge"u8.ToArray();

    [Fact]
    public async Task StoreIssuerAndHolderUseReferencesThroughPresentation()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instance) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var key = (await store.GetInfoAsync(alias, instance))!.PublicKey;
        var capabilities = await store.GetCapabilitiesAsync();
        capabilities.Find(KeyType.Bls12381G2, KeyStoreOperation.BbsBlindSign, KeyStoreAlgorithms.BbsBlindBls12381Sha256)
            .Should().NotBeNull();
        using var holder = _provider.CreateHolderBindingSecret();
        using var commitment = _provider.CreateHolderBindingCommitment(holder);
        var signerMessages = Array.ConvertAll(Messages, bytes => (ReadOnlyMemory<byte>)bytes);
        var request = new KeyBbsBlindSignRequest(alias, instance, KeyStoreAlgorithms.BbsBlindBls12381Sha256,
            signerMessages, Header, commitment.CommitmentWithProof);

        var signature = await store.SignBbsBlindAsync(request);
        _provider.VerifyHolderBindingSignature(key, signature, commitment, Messages, Header).Should().BeTrue();
        _provider.Verify(key, signature, Messages, Header).Should().BeFalse();
        var proof = _provider.DeriveHolderBindingProof(key, signature, commitment, Messages, [1], Challenge, Header);
        proof.Should().HaveCount(376);
        _provider.VerifyHolderBindingProof(key, proof, [Messages[1]], [1], Challenge, Header).Should().BeTrue();
        _provider.VerifyHolderBindingProof(key, proof, [Messages[0]], [1], Challenge, Header).Should().BeFalse();
        _provider.VerifyHolderBindingProof(key, proof, [Messages[1]], [1], [], Header).Should().BeFalse();
        _provider.VerifyHolderBindingProof(key, proof[..^1], [Messages[1]], [1], Challenge, Header).Should().BeFalse();
        _provider.VerifyHolderBindingProof(key, proof, [Messages[1]], [2], Challenge, Header).Should().BeFalse();

        var boundVerifier = new DefaultBbsCryptoProvider { MaxProofMessageCount = 1 };
        boundVerifier.VerifyHolderBindingProof(key, proof, [Messages[1]], [1], Challenge, Header).Should().BeFalse();

        var invalidRequest = request with { CommitmentWithProof = new byte[144] };
        await FluentActions.Awaiting(() => store.SignBbsBlindAsync(invalidRequest))
            .Should().ThrowAsync<ArgumentException>().WithParameterName("request");
    }

    [Fact]
    public void EmptyIssuerMessagesStillBindTheHolderAndIssuance()
    {
        using var issuer = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        using var holder = _provider.CreateHolderBindingSecret();
        using var otherHolder = _provider.CreateHolderBindingSecret();
        using var original = _provider.CreateHolderBindingCommitment(holder);
        using var repeated = _provider.CreateHolderBindingCommitment(holder);
        using var other = _provider.CreateHolderBindingCommitment(otherHolder);

        var signature = issuer.WithPrivateKey(secret =>
            _provider.SignHolderBinding(secret, original.CommitmentWithProof, []));
        _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, original, []).Should().BeTrue();
        _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, repeated, []).Should().BeFalse();
        _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, other, []).Should().BeFalse();

        var proof = _provider.DeriveHolderBindingProof(issuer.PublicKey, signature, original, [], []);
        proof.Should().HaveCount(344);
        _provider.VerifyHolderBindingProof(issuer.PublicKey, proof, [], []).Should().BeTrue();
        foreach (var wrongState in new[] { repeated, other })
        {
            var wrongProof = _provider.DeriveHolderBindingProof(issuer.PublicKey, signature, wrongState, [], []);
            _provider.VerifyHolderBindingProof(issuer.PublicKey, wrongProof, [], []).Should().BeFalse();
        }

        var altered = original.CommitmentWithProof;
        altered[^1] ^= 1;
        altered.Should().NotEqual(original.CommitmentWithProof);
        FluentActions.Invoking(() => issuer.WithPrivateKey(secret => _provider.SignHolderBinding(secret, altered, [])))
            .Should().Throw<ArgumentException>().WithParameterName("commitmentWithProof");

        original.Dispose();
        FluentActions.Invoking(() => _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, original, []))
            .Should().Throw<ObjectDisposedException>();
        holder.Dispose();
        FluentActions.Invoking(() => _provider.CreateHolderBindingCommitment(holder))
            .Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public void HolderBindingMessageCountAccepts4096AndRejects4097()
    {
        using var issuer = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        using var secret = _provider.CreateHolderBindingSecret();
        using var commitment = _provider.CreateHolderBindingCommitment(secret);
        var atLimit = Enumerable.Repeat(Array.Empty<byte>(), 4096).ToArray();
        var overLimit = Enumerable.Repeat(Array.Empty<byte>(), 4097).ToArray();
        var signature = issuer.WithPrivateKey(key =>
            _provider.SignHolderBinding(key, commitment.CommitmentWithProof, atLimit));
        signature.Should().HaveCount(80);

        FluentActions.Invoking(() => issuer.WithPrivateKey(key =>
                _provider.SignHolderBinding(key, commitment.CommitmentWithProof, overLimit)))
            .Should().Throw<ArgumentOutOfRangeException>().WithParameterName("messages");
        FluentActions.Invoking(() =>
                _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, commitment, overLimit))
            .Should().Throw<ArgumentOutOfRangeException>().WithParameterName("messages");
        FluentActions.Invoking(() =>
                _provider.DeriveHolderBindingProof(issuer.PublicKey, signature, commitment, overLimit, []))
            .Should().Throw<ArgumentOutOfRangeException>().WithParameterName("messages");
    }

    [Fact]
    public void HolderBindingRejectsInvalidInputWithParameterNames()
    {
        using var issuer = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        using var holder = _provider.CreateHolderBindingSecret();
        using var commitment = _provider.CreateHolderBindingCommitment(holder);
        var publicKey = issuer.PublicKey;
        var signature = issuer.WithPrivateKey(secret =>
            _provider.SignHolderBinding(secret, commitment.CommitmentWithProof, Messages));

        FluentActions.Invoking(() => _provider.CreateHolderBindingCommitment(null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("secret");
        FluentActions.Invoking(() => issuer.WithPrivateKey(secret =>
                _provider.SignHolderBinding(secret, commitment.CommitmentWithProof, null!)))
            .Should().Throw<ArgumentNullException>().WithParameterName("messages");
        FluentActions.Invoking(() => _provider.SignHolderBinding(new byte[31], commitment.CommitmentWithProof, Messages))
            .Should().Throw<ArgumentException>().WithParameterName("privateKey");
        var outOfRangeScalar = Enumerable.Repeat(byte.MaxValue, 32).ToArray();
        FluentActions.Invoking(() => _provider.SignHolderBinding(outOfRangeScalar, commitment.CommitmentWithProof, Messages))
            .Should().Throw<ArgumentException>().WithParameterName("privateKey");
        FluentActions.Invoking(() => issuer.WithPrivateKey(secret => _provider.SignHolderBinding(secret, new byte[143], Messages)))
            .Should().Throw<ArgumentException>().WithParameterName("commitmentWithProof");
        FluentActions.Invoking(() => _provider.VerifyHolderBindingSignature(publicKey, signature, null!, Messages))
            .Should().Throw<ArgumentNullException>().WithParameterName("commitment");
        _provider.VerifyHolderBindingSignature(publicKey, signature[..^1], commitment, Messages).Should().BeFalse();
        FluentActions.Invoking(() => _provider.VerifyHolderBindingSignature(publicKey, signature, commitment, [null!]))
            .Should().Throw<ArgumentException>().WithParameterName("messages");
        FluentActions.Invoking(() => _provider.DeriveHolderBindingProof(publicKey, signature[..^1], commitment, Messages, []))
            .Should().Throw<ArgumentException>().WithParameterName("signature");
        FluentActions.Invoking(() => _provider.DeriveHolderBindingProof(publicKey, signature, commitment, Messages, [2]))
            .Should().Throw<ArgumentOutOfRangeException>().WithParameterName("revealedIndices");
        FluentActions.Invoking(() => _provider.DeriveHolderBindingProof(publicKey, signature, commitment, Messages, [1, 0]))
            .Should().Throw<ArgumentException>().WithParameterName("revealedIndices");
        FluentActions.Invoking(() => _provider.VerifyHolderBindingProof(publicKey, [], [], null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("revealedIndices");
        FluentActions.Invoking(() => _provider.VerifyHolderBindingProof(new byte[95], [], [], []))
            .Should().Throw<ArgumentException>().WithParameterName("publicKey");
    }
}
