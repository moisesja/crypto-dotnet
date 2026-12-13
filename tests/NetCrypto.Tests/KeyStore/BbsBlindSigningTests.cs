using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

[Trait("Category", "NativeFFI")]
public sealed class BbsBlindSigningTests
{
    private readonly DefaultBbsCryptoProvider _provider = new();
    private static readonly KeyStoreAlgorithmId BlindAlgorithm = KeyStoreAlgorithms.BbsBlindBls12381Sha256;

    [Fact]
    public async Task BlindSigningChecksTheAdvertisedIssuerBeforeIssuing()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: _provider);
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var holder = _provider.CreateHolderBindingSecret();
        using var commitment = _provider.CreateHolderBindingCommitment(holder);
        var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        var instance = CapableStoreTestSupport.PlantUnchecked(backend, "ns", "issuer", pair, other.PublicKey);
        var request = new KeyBbsBlindSignRequest("issuer", instance, BlindAlgorithm,
            [], ReadOnlyMemory<byte>.Empty, commitment.CommitmentWithProof);

        var act = () => store.SignBbsBlindAsync(request);
        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<System.Security.Cryptography.CryptographicException>()
            .Which.Message.Should().Contain("public key advertised for alias 'issuer'");
    }

    [Fact]
    public async Task BlindSigningEnforcesItsAlgorithmAndKeyReference()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        using var holder = _provider.CreateHolderBindingSecret();
        using var commitment = _provider.CreateHolderBindingCommitment(holder);
        var commitmentBytes = commitment.CommitmentWithProof;
        var (alias, instance) = await store.SeedAsync("g2", KeyType.Bls12381G2);
        var (wrongAlias, wrongKeyType) = await store.SeedAsync("g1", KeyType.Bls12381G1);
        var request = new KeyBbsBlindSignRequest(alias, instance, BlindAlgorithm,
            [], ReadOnlyMemory<byte>.Empty, commitmentBytes);
        var capability = (await store.GetCapabilitiesAsync()).Find(KeyType.Bls12381G2,
            KeyStoreOperation.BbsBlindSign, new KeyStoreAlgorithmId("bbs-blind-bls12381-sha256-draft05"));
        capability.Should().NotBeNull();

        var blindWithPlainId = () => store.SignBbsBlindAsync(request with { Algorithm = KeyStoreAlgorithms.BbsBls12381Sha256 });
        (await blindWithPlainId.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
        var plainWithBlindId = () => store.SignBbsAsync(new KeyBbsSignRequest(alias, instance, BlindAlgorithm, [], default));
        (await plainWithBlindId.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);

        var g1 = () => store.SignBbsBlindAsync(request with { Alias = wrongAlias, InstanceId = wrongKeyType });
        (await g1.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
        var wrongInstance = () => store.SignBbsBlindAsync(request with { InstanceId = wrongKeyType });
        await wrongInstance.Should().ThrowAsync<KeyNotFoundException>();
        var invalidAlias = () => store.SignBbsBlindAsync(request with { Alias = "" });
        (await invalidAlias.Should().ThrowAsync<ArgumentException>().WithParameterName("request"))
            .Which.Message.Should().Contain("KeyBbsBlindSignRequest.Alias");
        var cancelled = () => store.SignBbsBlindAsync(request, new CancellationToken(canceled: true));
        await cancelled.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task BlindSigningCountsTheCommitmentTowardTheAdvertisedInputLimit()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        using var holder = _provider.CreateHolderBindingSecret();
        using var commitment = _provider.CreateHolderBindingCommitment(holder);
        var commitmentBytes = commitment.CommitmentWithProof;
        var (alias, instance) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var publicKey = (await store.GetInfoAsync(alias, instance))!.PublicKey;
        var capability = (await store.GetCapabilitiesAsync()).Find(KeyType.Bls12381G2,
            KeyStoreOperation.BbsBlindSign, BlindAlgorithm)!;
        var header = new byte[19];
        var message = new byte[capability.MaxInputBytes - commitmentBytes.Length - header.Length];
        var request = new KeyBbsBlindSignRequest(alias, instance, BlindAlgorithm, [message], header, commitmentBytes);

        var signature = await store.SignBbsBlindAsync(request);
        _provider.VerifyHolderBindingSignature(publicKey, signature, commitment, [message], header).Should().BeTrue();

        var tooLarge = () => store.SignBbsBlindAsync(request with { Messages = [message, new byte[1]] });
        (await tooLarge.Should().ThrowAsync<ArgumentException>().WithParameterName("request"))
            .Which.Message.Should().Contain("message, header and commitment");
    }
}
