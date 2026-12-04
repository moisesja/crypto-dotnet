using System.Text.Json;
using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Published draft-irtf-cfrg-bbs-signatures-10 §8.4.4 and §8.4.5 vectors
/// for BLS12-381-SHA-256, exercised through the public provider.
/// </summary>
[Trait("Category", "NativeFFI")]
public class BbsDraft10VectorTests
{
    private static readonly FixtureSet Draft = LoadVectors();

    private readonly IBbsCryptoProvider _bbs = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);

    [Theory]
    [InlineData("8.4.4.1")]
    [InlineData("8.4.4.2")]
    public void Sign_ReproducesPublishedSignature(string section)
    {
        var fixture = Draft.Signatures[section];
        var messages = Draft.Messages.Take(fixture.MessageCount).Select(Convert.FromHexString).ToArray();
        var secretKey = Convert.FromHexString(Draft.SecretKey);
        var header = Convert.FromHexString(Draft.Header);

        _bbs.Sign(secretKey, messages, header)
            .Should().Equal(Convert.FromHexString(fixture.Signature),
                "BBS signing is deterministic and must reproduce draft-10 §{0}", section);
    }

    [Theory]
    [InlineData("8.4.4.1")]
    [InlineData("8.4.4.2")]
    public void Verify_AcceptsPublishedSignature_AndRejectsAlteredSignature(string section)
    {
        var fixture = Draft.Signatures[section];
        var messages = Draft.Messages.Take(fixture.MessageCount).Select(Convert.FromHexString).ToArray();
        var publicKey = Convert.FromHexString(Draft.PublicKey);
        var header = Convert.FromHexString(Draft.Header);
        var signature = Convert.FromHexString(fixture.Signature);

        _bbs.Verify(publicKey, signature, messages, header)
            .Should().BeTrue("the published signature in draft-10 §{0} verifies", section);

        signature[^1] ^= 0x01;
        _bbs.Verify(publicKey, signature, messages, header)
            .Should().BeFalse("changing one byte of the signature must invalidate it");
    }

    [Theory]
    [InlineData("8.4.5.1")]
    [InlineData("8.4.5.2")]
    [InlineData("8.4.5.3")]
    public void VerifyProof_AcceptsPublishedProof_AndRejectsAlteredProof(string section)
    {
        var fixture = Draft.Proofs[section];
        var revealedMessages = fixture.DisclosedIndexes
            .Select(index => Convert.FromHexString(Draft.Messages[index])).ToArray();
        var publicKey = Convert.FromHexString(Draft.PublicKey);
        var header = Convert.FromHexString(Draft.Header);
        var presentationHeader = Convert.FromHexString(Draft.PresentationHeader);
        var proof = Convert.FromHexString(fixture.Proof);

        _bbs.VerifyProof(publicKey, proof, revealedMessages, fixture.DisclosedIndexes, presentationHeader, header)
            .Should().BeTrue("the published proof in draft-10 §{0} verifies", section);

        proof[^1] ^= 0x01;
        _bbs.VerifyProof(publicKey, proof, revealedMessages, fixture.DisclosedIndexes, presentationHeader, header)
            .Should().BeFalse("changing one byte of the proof must invalidate it");
    }

    private static FixtureSet LoadVectors()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Crypto", "Vectors", "bbs-draft10-sha256.json");
        return JsonSerializer.Deserialize<FixtureSet>(
                File.ReadAllText(path), new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase })
            ?? throw new InvalidDataException("The published draft-10 fixture file is empty.");
    }

    private sealed record SignatureFixture(int MessageCount, string Signature);

    private sealed record ProofFixture(int[] DisclosedIndexes, string Proof);

    private sealed record FixtureSet(
        string SecretKey, string PublicKey, string[] Messages, string Header, string PresentationHeader,
        IReadOnlyDictionary<string, SignatureFixture> Signatures, IReadOnlyDictionary<string, ProofFixture> Proofs);
}
