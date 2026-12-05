using System.Text.Json;
using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Published draft-irtf-cfrg-bbs-signatures-10 §8.4.4, §8.4.5 and Appendix D.2 vectors
/// for BLS12-381-SHA-256, exercised through the public provider.
/// </summary>
[Trait("Category", "NativeFFI")]
public class BbsDraft10VectorTests
{
    // Three compressed G1 points and four scalars, plus one scalar per hidden message.
    private const int ProofFloor = 272;
    private const int ScalarSize = 32;
    private static readonly FixtureSet Draft = LoadVectors();

    private readonly IBbsCryptoProvider _bbs = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);

    [Fact]
    public void TheFixtureFile_CoversThePublishedSignatureAndProofSections()
    {
        Draft.Ciphersuite.Should().Be("BLS12-381-SHA-256");
        Draft.Messages.Should().HaveCount(10);
        Draft.Signatures.ToDictionary(entry => entry.Key, entry => entry.Value.MessageCount)
            .Should().BeEquivalentTo(new Dictionary<string, int>
            {
                ["8.4.4.1"] = 1,
                ["8.4.4.2"] = 10,
                ["D.2.1.1"] = 10
            });
        Draft.Proofs.Keys.Should().BeEquivalentTo(
            new[] { "8.4.5.1", "8.4.5.2", "8.4.5.3", "D.2.2.1", "D.2.2.2" });

        Draft.Signatures["D.2.1.1"].Header.Should().BeEmpty();
        Draft.Proofs["D.2.2.1"].Header.Should().BeEmpty();
        Draft.Proofs["D.2.2.2"].PresentationHeader.Should().BeEmpty();
    }

    [Theory]
    [InlineData("8.4.4.1")]
    [InlineData("8.4.4.2")]
    [InlineData("D.2.1.1")]
    public void Sign_ReproducesPublishedSignature(string section)
    {
        var fixture = Draft.Signatures[section];
        var messages = MessagesFor(fixture);
        var secretKey = Convert.FromHexString(Draft.SecretKey);
        var header = Convert.FromHexString(fixture.Header ?? Draft.Header);

        _bbs.Sign(secretKey, messages, header)
            .Should().Equal(Convert.FromHexString(fixture.Signature),
                "BBS signing is deterministic and must reproduce draft-10 §{0}", section);
    }

    [Theory]
    [InlineData("8.4.4.1")]
    [InlineData("8.4.4.2")]
    [InlineData("D.2.1.1")]
    public void Verify_AcceptsPublishedSignature_AndRejectsAlteredSignature(string section)
    {
        var fixture = Draft.Signatures[section];
        var messages = MessagesFor(fixture);
        var publicKey = Convert.FromHexString(Draft.PublicKey);
        var header = Convert.FromHexString(fixture.Header ?? Draft.Header);
        var signature = Convert.FromHexString(fixture.Signature);

        _bbs.Verify(publicKey, signature, messages, header)
            .Should().BeTrue("the published signature in draft-10 §{0} verifies", section);

        var alteredPoint = WithoutCompressionFlag(signature);
        _bbs.Verify(publicKey, alteredPoint, messages, header)
            .Should().BeFalse("the signature point must have a compressed encoding");

        signature[^1] ^= 0x01;
        _bbs.Verify(publicKey, signature, messages, header)
            .Should().BeFalse("changing the signature scalar must invalidate it");
    }

    [Theory]
    [InlineData("D.2.1.2", "8.4.4.1", new[] { 9 })] // Modified message: the tenth message is empty.
    [InlineData("D.2.1.3", "8.4.4.1", new[] { 0, 1 })] // Extra message.
    [InlineData("D.2.1.4", "8.4.4.2", new[] { 0, 1 })] // Missing messages.
    [InlineData("D.2.1.5", "8.4.4.2", new[] { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 })]
    public void Verify_RejectsPublishedInvalidMessageList(string section, string signatureSection, int[] messageIndexes)
    {
        var signature = Convert.FromHexString(Draft.Signatures[signatureSection].Signature);
        var messages = messageIndexes.Select(index => Convert.FromHexString(Draft.Messages[index])).ToArray();

        _bbs.Verify(Convert.FromHexString(Draft.PublicKey), signature, messages, Convert.FromHexString(Draft.Header))
            .Should().BeFalse("draft-10 §{0} specifies a failed verification", section);
    }

    [Fact]
    public void Verify_RejectsPublishedWrongPublicKey()
    {
        var fixture = Draft.Signatures["8.4.4.2"];
        var wrongKey = Convert.FromHexString(
            "b064bd8d1ba99503cbb7f9d7ea00bce877206a85b1750e5583dd9399828a4d206" +
            "10cb937ea928d90404c239b2835ffb104220a9c66a4c9ed3b54c0cac9ea465d0" +
            "429556b438ceefb59650ddf67e7a8f103677561b7ef7fe3c3357ec6b94d41c6");
        var validKey = new DefaultKeyGenerator().FromPublicKey(KeyType.Bls12381G2, wrongKey);

        _bbs.Verify(validKey.PublicKey, Convert.FromHexString(fixture.Signature), MessagesFor(fixture),
                Convert.FromHexString(Draft.Header))
            .Should().BeFalse("draft-10 §D.2.1.6 uses a different, valid public key");
    }

    [Fact]
    public void Verify_RejectsPublishedWrongHeader()
    {
        var fixture = Draft.Signatures["8.4.4.2"];
        var wrongHeader = Convert.FromHexString("ffeeddccbbaa00998877665544332211");

        _bbs.Verify(Convert.FromHexString(Draft.PublicKey), Convert.FromHexString(fixture.Signature),
                MessagesFor(fixture), wrongHeader)
            .Should().BeFalse("draft-10 §D.2.1.7 uses a different header");
    }

    [Theory]
    [InlineData("8.4.5.1")]
    [InlineData("8.4.5.2")]
    [InlineData("8.4.5.3")]
    [InlineData("D.2.2.1")]
    [InlineData("D.2.2.2")]
    public void VerifyProof_AcceptsPublishedProof_AndRejectsAlteredProof(string section)
    {
        var fixture = Draft.Proofs[section];
        fixture.MessageCount.Should().BeInRange(fixture.DisclosedIndexes.Length, Draft.Messages.Length);
        fixture.DisclosedIndexes.Should().OnlyContain(index => index >= 0 && index < fixture.MessageCount);
        var revealedMessages = fixture.DisclosedIndexes
            .Select(index => Convert.FromHexString(Draft.Messages[index])).ToArray();
        var publicKey = Convert.FromHexString(Draft.PublicKey);
        var header = Convert.FromHexString(fixture.Header ?? Draft.Header);
        var presentationHeader = Convert.FromHexString(fixture.PresentationHeader ?? Draft.PresentationHeader);
        var proof = Convert.FromHexString(fixture.Proof);
        proof.Should().HaveCount(ProofFloor + ScalarSize * (fixture.MessageCount - fixture.DisclosedIndexes.Length));

        _bbs.VerifyProof(publicKey, proof, revealedMessages, fixture.DisclosedIndexes, presentationHeader, header)
            .Should().BeTrue("the published proof in draft-10 §{0} verifies", section);

        var alteredPoint = WithoutCompressionFlag(proof);
        _bbs.VerifyProof(publicKey, alteredPoint, revealedMessages, fixture.DisclosedIndexes, presentationHeader, header)
            .Should().BeFalse("the proof points must have compressed encodings");

        proof[^1] ^= 0x01;
        _bbs.VerifyProof(publicKey, proof, revealedMessages, fixture.DisclosedIndexes, presentationHeader, header)
            .Should().BeFalse("changing the proof challenge must invalidate it");
    }

    [Fact]
    public void OmittedHeader_MatchesPublishedNoHeaderFixtures()
    {
        var signature = Draft.Signatures["D.2.1.1"];
        var proof = Draft.Proofs["D.2.2.1"];
        var publicKey = Convert.FromHexString(Draft.PublicKey);
        var messages = MessagesFor(signature);
        var revealedMessages = proof.DisclosedIndexes
            .Select(index => Convert.FromHexString(Draft.Messages[index])).ToArray();

        _bbs.Sign(Convert.FromHexString(Draft.SecretKey), messages)
            .Should().Equal(Convert.FromHexString(signature.Signature));
        _bbs.Verify(publicKey, Convert.FromHexString(signature.Signature), messages).Should().BeTrue();
        _bbs.VerifyProof(publicKey, Convert.FromHexString(proof.Proof), revealedMessages, proof.DisclosedIndexes,
                Convert.FromHexString(Draft.PresentationHeader))
            .Should().BeTrue();
    }

    internal static void AssertMatchesPublishedSignature(
        string section, byte[] secretKey, byte[] publicKey, byte[][] messages, byte[] header, byte[] signature)
    {
        var fixture = Draft.Signatures[section];
        secretKey.Should().Equal(Convert.FromHexString(Draft.SecretKey));
        publicKey.Should().Equal(Convert.FromHexString(Draft.PublicKey));
        messages.Should().BeEquivalentTo(MessagesFor(fixture), options => options.WithStrictOrdering());
        header.Should().Equal(Convert.FromHexString(fixture.Header ?? Draft.Header));
        signature.Should().Equal(Convert.FromHexString(fixture.Signature));
    }

    private static byte[][] MessagesFor(SignatureFixture fixture) =>
        Draft.Messages.Take(fixture.MessageCount).Select(Convert.FromHexString).ToArray();

    private static byte[] WithoutCompressionFlag(byte[] encoded)
    {
        var altered = (byte[])encoded.Clone();
        altered[0] &= 0x7f;
        return altered;
    }

    private static FixtureSet LoadVectors()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Crypto", "Vectors", "bbs-draft10-sha256.json");
        return JsonSerializer.Deserialize<FixtureSet>(
                File.ReadAllText(path), new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase })
            ?? throw new InvalidDataException("The published draft-10 fixture file is empty.");
    }

    private sealed record SignatureFixture(int MessageCount, string Signature, string? Header);

    private sealed record ProofFixture(
        int MessageCount, int[] DisclosedIndexes, string Proof, string? Header, string? PresentationHeader);

    private sealed record FixtureSet(
        string Ciphersuite, string SecretKey, string PublicKey, string[] Messages, string Header, string PresentationHeader,
        IReadOnlyDictionary<string, SignatureFixture> Signatures, IReadOnlyDictionary<string, ProofFixture> Proofs);
}
