using System.Text.Json;
using FluentAssertions;
using NetCrypto.Tests.KeyStore;
using NSubstitute;

namespace NetCrypto.Tests.Crypto;

[Trait("Category", "NativeFFI")]
public sealed class BbsPseudonymTests
{
    private readonly DefaultBbsCryptoProvider _provider = new();
    private static readonly byte[][] Messages = ["Ada"u8.ToArray(), "Member since 2024"u8.ToArray()];
    private static readonly byte[] Header = "issuer context"u8.ToArray();

    [Fact]
    public void SignPseudonymReproducesDraft05Section13_1_5_3()
    {
        using var fixture = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory,
            "Crypto", "Vectors", "bbs-nym-draft05-sha256.json")));
        var input = fixture.RootElement.GetProperty("profileIssuance");
        static byte[] Bytes(JsonElement field) => Convert.FromHexString(field.GetString()!);
        var messages = input.GetProperty("messages").EnumerateArray().Select(entry =>
        {
            entry[0].GetString().Should().Be("HASH");
            return Bytes(entry[1]);
        }).ToArray();

        var signature = _provider.SignPseudonym(Bytes(input.GetProperty("signerKeyPair").GetProperty("secretKey")),
            BbsPseudonymProfile.Pseudonym, Bytes(input.GetProperty("commitmentWithProof")),
            Bytes(input.GetProperty("signer_nym_entropy")), messages, Bytes(input.GetProperty("header")));
        signature.Should().Equal(Bytes(input.GetProperty("signature")));
    }

    private IBbsPseudonymCredential Issue(KeyPair issuer, IBbsPseudonymSecret prover,
        IBbsHolderBindingSecret? holder, byte[] entropy)
    {
        using var commitment = _provider.CreatePseudonymCommitment(prover, holder);
        var signature = issuer.WithPrivateKey(key => _provider.SignPseudonym(key, commitment.Profile,
            commitment.CommitmentWithProof, entropy, Messages, Header));
        return _provider.VerifyAndFinalizePseudonym(issuer.PublicKey, signature, commitment, entropy, Messages, Header)
            ?? throw new InvalidOperationException("Valid issuance failed.");
    }

    [Theory]
    [InlineData(BbsPseudonymProfile.Pseudonym, 144, 376)]
    [InlineData(BbsPseudonymProfile.HolderBindingPseudonym, 176, 408)]
    public async Task StoreIssuanceVerifiesOnlyForTheCommittedInputs(
        BbsPseudonymProfile profile, int commitmentLength, int proofLength)
    {
        _provider.IsPseudonymAvailable.Should().BeTrue();
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instance) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var issuer = (await store.GetInfoAsync(alias, instance))!.PublicKey;
        using var prover = _provider.CreatePseudonymSecret();
        using var holder = profile == BbsPseudonymProfile.HolderBindingPseudonym
            ? _provider.CreateHolderBindingSecret() : null;
        using var commitment = _provider.CreatePseudonymCommitment(prover, holder);
        commitment.Profile.Should().Be(profile);
        commitment.CommitmentWithProof.Should().HaveCount(commitmentLength);
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var request = new KeyBbsPseudonymSignRequest(alias, instance, KeyStoreAlgorithms.BbsPseudonymBls12381Sha256,
            Array.ConvertAll(Messages, bytes => (ReadOnlyMemory<byte>)bytes), Header, profile,
            commitment.CommitmentWithProof, entropy);
        var signature = await store.SignBbsPseudonymAsync(request);
        using var credential = _provider.VerifyAndFinalizePseudonym(issuer, signature, commitment, entropy, Messages, Header);
        credential.Should().NotBeNull();
        credential!.Profile.Should().Be(profile);
        _provider.DerivePseudonymProof(credential, "A"u8, [1]).Proof.Should().HaveCount(proofLength);

        using var other = _provider.CreatePseudonymCommitment(prover, holder);
        _provider.VerifyAndFinalizePseudonym(issuer, signature, commitment,
            _provider.CreatePseudonymIssuerEntropy(), Messages, Header).Should().BeNull();
        _provider.VerifyAndFinalizePseudonym(issuer, signature, other, entropy, Messages, Header).Should().BeNull();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void VerifierChecksContextPseudonymAndProfileAndReturnsAnIndependentCopy(bool bound)
    {
        using var issuer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var holder = bound ? _provider.CreateHolderBindingSecret() : null;
        using var credential = Issue(issuer, prover, holder, _provider.CreatePseudonymIssuerEntropy());
        var first = _provider.DerivePseudonymProof(credential, "A"u8, [1], "challenge"u8);
        var second = _provider.DerivePseudonymProof(credential, "A"u8, [1], "another challenge"u8);
        var other = _provider.DerivePseudonymProof(credential, "B"u8, [1]);
        second.Pseudonym.Should().Equal(first.Pseudonym);
        other.Pseudonym.Should().NotEqual(first.Pseudonym);
        byte[]? Verify(BbsPseudonymProfile profile, byte[] nym, ReadOnlySpan<byte> context) =>
            _provider.VerifyPseudonymProof(issuer.PublicKey, profile, first.Proof, nym, context,
                [Messages[1]], [1], "challenge"u8, Header);
        Verify(credential.Profile, first.Pseudonym, "A"u8).Should().Equal(first.Pseudonym).And.NotBeSameAs(first.Pseudonym);
        Verify(credential.Profile, first.Pseudonym, "B"u8).Should().BeNull();
        Verify(credential.Profile, other.Pseudonym, "A"u8).Should().BeNull();
        Verify(bound ? BbsPseudonymProfile.Pseudonym : BbsPseudonymProfile.HolderBindingPseudonym,
            first.Pseudonym, "A"u8).Should().BeNull();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ReissuancePreservesPseudonymOnlyWithSameProverAndEntropy(bool bound)
    {
        using var issuer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var other = _provider.CreatePseudonymSecret();
        using var holder = bound ? _provider.CreateHolderBindingSecret() : null;
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        byte[] Present(IBbsPseudonymSecret secret, byte[] contribution)
        {
            using var credential = Issue(issuer, secret, holder, contribution);
            return _provider.DerivePseudonymProof(credential, "A"u8, [1]).Pseudonym;
        }
        var first = Present(prover, entropy);
        Present(prover, entropy).Should().Equal(first);
        Present(other, entropy).Should().NotEqual(first);
        Present(prover, _provider.CreatePseudonymIssuerEntropy()).Should().NotEqual(first);
    }

    [Fact]
    public void DisposingHolderPreventsFurtherPresentations()
    {
        using var issuer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var holder = _provider.CreateHolderBindingSecret();
        using var credential = Issue(issuer, prover, holder, _provider.CreatePseudonymIssuerEntropy());
        holder.Dispose();
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(credential, "A"u8, [1]))
            .Should().Throw<ObjectDisposedException>();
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

    [Theory]
    [InlineData(0, 0)]
    [InlineData(31, 95)]
    [InlineData(33, 97)]
    public void IssuerKeyWidthsAreCheckedBeforeReadingMessages(int privateLength, int publicLength)
    {
        using var prover = _provider.CreatePseudonymSecret();
        using var commitment = _provider.CreatePseudonymCommitment(prover);
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var privateKey = Enumerable.Repeat((byte)1, privateLength).ToArray();
        var publicKey = Enumerable.Repeat((byte)2, publicLength).ToArray();
        byte[][] unread = [null!];

        FluentActions.Invoking(() => _provider.SignPseudonym(privateKey, commitment.Profile,
            commitment.CommitmentWithProof, entropy, unread))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("privateKey");
        FluentActions.Invoking(() => _provider.VerifyAndFinalizePseudonym(publicKey, new byte[80],
            commitment, entropy, unread))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        FluentActions.Invoking(() => _provider.VerifyPseudonymProof(publicKey, commitment.Profile,
            new byte[344], new byte[48], "A"u8, unread, [0]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void VerificationRequiresExactlyOneMessagePerDisclosedIndex(bool bound)
    {
        using var issuer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var holder = bound ? _provider.CreateHolderBindingSecret() : null;
        using var credential = Issue(issuer, prover, holder, _provider.CreatePseudonymIssuerEntropy());
        var proof = _provider.DerivePseudonymProof(credential, "A"u8, [1]);
        byte[]? Verify(byte[][] revealed) => _provider.VerifyPseudonymProof(issuer.PublicKey,
            credential.Profile, proof.Proof, proof.Pseudonym, "A"u8, revealed, [1], header: Header);

        Verify([Messages[1]]).Should().Equal(proof.Pseudonym);
        Verify([]).Should().BeNull();
        Verify([Messages[1], Messages[0]]).Should().BeNull();
        Verify([Messages[0]]).Should().BeNull();
    }

    [Fact]
    public void CommitmentRequiresLiveLocalSecrets()
    {
        using var prover = _provider.CreatePseudonymSecret();
        using var holder = _provider.CreateHolderBindingSecret();
        FluentActions.Invoking(() => _provider.CreatePseudonymCommitment(null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("secret");
        FluentActions.Invoking(() => _provider.CreatePseudonymCommitment(Substitute.For<IBbsPseudonymSecret>()))
            .Should().Throw<ArgumentException>().WithParameterName("secret");
        FluentActions.Invoking(() => _provider.CreatePseudonymCommitment(prover, Substitute.For<IBbsHolderBindingSecret>()))
            .Should().Throw<ArgumentException>().WithParameterName("holderBinding");
        holder.Dispose();
        FluentActions.Invoking(() => _provider.CreatePseudonymCommitment(prover, holder))
            .Should().Throw<ObjectDisposedException>();
        prover.Dispose();
        FluentActions.Invoking(() => _provider.CreatePseudonymCommitment(prover))
            .Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public void IssuanceValidatesMessagesAndCommitmentOwnership()
    {
        using var prover = _provider.CreatePseudonymSecret();
        using var commitment = _provider.CreatePseudonymCommitment(prover);
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var signature = new byte[80];
        var publicKey = new byte[96];
        FluentActions.Invoking(() => _provider.SignPseudonym(new byte[32], commitment.Profile,
            commitment.CommitmentWithProof, entropy, null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("messages");
        FluentActions.Invoking(() => _provider.VerifyAndFinalizePseudonym(publicKey, signature, commitment, entropy, null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("messages");
        FluentActions.Invoking(() => _provider.VerifyAndFinalizePseudonym(publicKey, signature, null!, entropy, Messages))
            .Should().Throw<ArgumentNullException>().WithParameterName("commitment");
        FluentActions.Invoking(() => _provider.VerifyAndFinalizePseudonym(publicKey, signature,
            Substitute.For<IBbsPseudonymCommitment>(), entropy, Messages))
            .Should().Throw<ArgumentException>().WithParameterName("commitment");
        commitment.Dispose();
        FluentActions.Invoking(() => _provider.VerifyAndFinalizePseudonym(publicKey, signature, commitment, entropy, Messages))
            .Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public void PresentationRequiresALocalCredentialAndOrderedInRangeIndices()
    {
        using var issuer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var credential = Issue(issuer, prover, null, _provider.CreatePseudonymIssuerEntropy());
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(null!, "A"u8, []))
            .Should().Throw<ArgumentNullException>().WithParameterName("credential");
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(Substitute.For<IBbsPseudonymCredential>(), "A"u8, []))
            .Should().Throw<ArgumentException>().WithParameterName("credential");
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(credential, "A"u8, [Messages.Length]))
            .Should().Throw<ArgumentOutOfRangeException>().WithParameterName("revealedIndices");
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(credential, "A"u8, [1, 1]))
            .Should().Throw<ArgumentException>().WithParameterName("revealedIndices");
        FluentActions.Invoking(() => _provider.VerifyPseudonymProof(issuer.PublicKey, credential.Profile,
            [], [], "A"u8, null!, [])).Should().Throw<ArgumentNullException>().WithParameterName("revealedMessages");
        FluentActions.Invoking(() => _provider.VerifyPseudonymProof(issuer.PublicKey, credential.Profile,
            [], [], "A"u8, [], null!)).Should().Throw<ArgumentNullException>().WithParameterName("revealedIndices");
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public void FixedWidthsAreCheckedBeforeReadingMessagesOrCallingNativeCode(int delta)
    {
        using var issuer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var commitment = _provider.CreatePseudonymCommitment(prover);
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var signature = issuer.WithPrivateKey(key => _provider.SignPseudonym(key, commitment.Profile,
            commitment.CommitmentWithProof, entropy, Messages, Header));
        // A null element would throw if a width check let message encoding proceed.
        byte[][] unread = [null!];
        FluentActions.Invoking(() => issuer.WithPrivateKey(key => _provider.SignPseudonym(key,
            commitment.Profile, commitment.CommitmentWithProof, new byte[32 + delta], unread)))
            .Should().Throw<ArgumentException>().WithParameterName("issuerEntropy");
        FluentActions.Invoking(() => _provider.VerifyAndFinalizePseudonym(issuer.PublicKey, signature,
            commitment, new byte[32 + delta], unread)).Should().Throw<ArgumentException>().WithParameterName("issuerEntropy");
        _provider.VerifyAndFinalizePseudonym(issuer.PublicKey, new byte[80 + delta], commitment, entropy, unread)
            .Should().BeNull();
        _provider.VerifyPseudonymProof(issuer.PublicKey, commitment.Profile, new byte[344],
            new byte[48 + delta], "A"u8, unread, [0]).Should().BeNull();
        FluentActions.Invoking(() => issuer.WithPrivateKey(key => _provider.SignPseudonym(key,
            commitment.Profile, new byte[144 + delta], entropy, unread)))
            .Should().Throw<ArgumentException>().WithParameterName("commitmentWithProof");
    }

    [Fact]
    public void SigningDistinguishesInvalidEntropyAndCommitment()
    {
        using var issuer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var commitment = _provider.CreatePseudonymCommitment(prover);
        var bytes = commitment.CommitmentWithProof;
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        byte[] Sign(byte[] contribution) => issuer.WithPrivateKey(key =>
            _provider.SignPseudonym(key, commitment.Profile, bytes, contribution, Messages));
        FluentActions.Invoking(() => Sign(new byte[32])).Should().Throw<ArgumentException>().WithParameterName("issuerEntropy");
        bytes[^1] ^= 1;
        FluentActions.Invoking(() => Sign(entropy)).Should().Throw<ArgumentException>().WithParameterName("commitmentWithProof");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1048577)]
    public void InvalidVerifierContextIsNamedAtBothBoundaries(int length)
    {
        using var issuer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var credential = Issue(issuer, prover, null, _provider.CreatePseudonymIssuerEntropy());
        var context = new byte[length];
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(credential, context, []))
            .Should().Throw<ArgumentException>().WithParameterName("verifierContext");
        FluentActions.Invoking(() => _provider.VerifyPseudonymProof(issuer.PublicKey, credential.Profile,
            [], [], context, [], [])).Should().Throw<ArgumentException>().WithParameterName("verifierContext");
    }

    [Theory]
    [InlineData(1, 0)]
    [InlineData(1048576, 1)]
    [InlineData(1, 2)]
    public void ProofLimitIncludesHiddenAndDisclosedIssuerMessages(int contextLength, int revealed)
    {
        using var issuer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var credential = Issue(issuer, prover, null, _provider.CreatePseudonymIssuerEntropy());
        var context = new byte[contextLength];
        var indices = Enumerable.Range(0, revealed).ToArray();
        var presentation = _provider.DerivePseudonymProof(credential, context, indices);
        byte[]? Verify(int limit) => new DefaultBbsCryptoProvider { MaxProofMessageCount = limit }
            .VerifyPseudonymProof(issuer.PublicKey, credential.Profile, presentation.Proof, presentation.Pseudonym,
                context, Messages[..revealed], indices, header: Header);
        Verify(2).Should().Equal(presentation.Pseudonym);
        Verify(1).Should().BeNull();
    }

    [Fact]
    public void PseudonymMessageLimitIdentifiesTheProfile()
    {
        using var issuer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var credential = Issue(issuer, prover, null, _provider.CreatePseudonymIssuerEntropy());
        FluentActions.Invoking(() => _provider.SignPseudonym(new byte[32], credential.Profile,
            new byte[144], new byte[32], new byte[4097][])).Should().Throw<ArgumentOutOfRangeException>()
            .WithParameterName("messages").WithMessage("*pseudonym*");
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(credential, "A"u8, new int[4097]))
            .Should().Throw<ArgumentOutOfRangeException>().WithParameterName("revealedIndices").WithMessage("*pseudonym*");
    }

    [Fact]
    public async Task StoreNamesTheRequestForAnUnknownProfile()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        // The record refuses (BbsPseudonymProfile)99 itself (issue #78), so the request is built
        // past its accessor to reach the store's own profile check.
        var request = new KeyBbsPseudonymSignRequest("missing", new KeyInstanceId("missing"),
            KeyStoreAlgorithms.BbsPseudonymBls12381Sha256, [], Header, BbsPseudonymProfile.Pseudonym,
            new byte[144], new byte[32]).WithProfileBypassingValidation((BbsPseudonymProfile)99);
        await FluentActions.Awaiting(() => store.SignBbsPseudonymAsync(null!))
            .Should().ThrowAsync<ArgumentNullException>().WithParameterName("request");
        await FluentActions.Awaiting(() => store.SignBbsPseudonymAsync(request))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
    }

    [Theory]
    [InlineData(143, 32)]
    [InlineData(176, 32)]
    [InlineData(144, 31)]
    [InlineData(144, 33)]
    public async Task StoreRejectsInvalidWidthsBeforeKeyLookup(int commitmentLength, int entropyLength)
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var request = new KeyBbsPseudonymSignRequest("missing", new KeyInstanceId("missing"),
            KeyStoreAlgorithms.BbsPseudonymBls12381Sha256, [], Header, BbsPseudonymProfile.Pseudonym,
            new byte[commitmentLength], new byte[entropyLength]);
        await FluentActions.Awaiting(() => store.SignBbsPseudonymAsync(request))
            .Should().ThrowAsync<ArgumentException>().WithParameterName("request");
    }

    [Fact]
    public async Task StoreChargesEntropyAgainstTheAdvertisedBound()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instance) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var algorithm = KeyStoreAlgorithms.BbsPseudonymBls12381Sha256;
        var capability = (await store.GetCapabilitiesAsync()).Find(KeyType.Bls12381G2, KeyStoreOperation.BbsPseudonymSign, algorithm);
        capability.Should().NotBeNull();
        capability!.MaxInputBytes.Should().Be(1024 * 1024);
        using var prover = _provider.CreatePseudonymSecret();
        using var commitment = _provider.CreatePseudonymCommitment(prover);
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var remaining = capability.MaxInputBytes - Header.Length - commitment.CommitmentWithProof.Length - entropy.Length;
        var request = new KeyBbsPseudonymSignRequest(alias, instance, algorithm, [new byte[remaining]], Header,
            commitment.Profile, commitment.CommitmentWithProof, entropy);
        (await store.SignBbsPseudonymAsync(request)).Should().HaveCount(80);
        var excess = request with { Messages = [new byte[remaining + 1]] };
        await FluentActions.Awaiting(() => store.SignBbsPseudonymAsync(excess))
            .Should().ThrowAsync<ArgumentException>().WithParameterName("request");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StoreClearsOnlyItsOwnEntropySnapshot(bool alterCommitment)
    {
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var original = entropy.ToArray();
        byte[]? owned = null;
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator,
            CapableStoreTestSupport.CryptoProvider, _provider)
        {
            IssuerEntropyCopied = copy =>
            {
                copy.Should().Equal(original).And.NotBeSameAs(entropy);
                owned = copy;
            },
        };
        var (alias, instance) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        using var prover = _provider.CreatePseudonymSecret();
        using var commitment = _provider.CreatePseudonymCommitment(prover);
        var bytes = commitment.CommitmentWithProof;
        if (alterCommitment)
            bytes[^1] ^= 1;
        var request = new KeyBbsPseudonymSignRequest(alias, instance, KeyStoreAlgorithms.BbsPseudonymBls12381Sha256,
            [], Header, commitment.Profile, bytes, entropy);
        if (alterCommitment)
        {
            var error = await FluentActions.Awaiting(() => store.SignBbsPseudonymAsync(request))
                .Should().ThrowAsync<ArgumentException>().WithParameterName("request");
            error.Which.Message.Should().Contain("pseudonym");
        }
        else
            (await store.SignBbsPseudonymAsync(request)).Should().HaveCount(80);
        owned.Should().NotBeNull().And.Equal(new byte[32]);
        entropy.Should().Equal(original);
    }
}
