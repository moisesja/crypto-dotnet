using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #51 regression: forged BBS proofs and signatures built from public data alone, at
/// <see cref="DefaultBbsCryptoProvider.VerifyProof"/>, <see cref="DefaultBbsCryptoProvider.Verify"/>
/// and <see cref="DefaultBbsCryptoProvider.DeriveProof"/>.
/// </summary>
/// <remarks>
/// <para>
/// zkryptium up to 0.8.2 — NetCrypto 1.0.0-preview.1 through 1.7.1 shipped 0.6.1 — decoded the
/// identity point wherever the drafts require it to be refused. A proof with
/// <c>Abar = Bbar = Identity_G1</c> then passes the pairing check for every public key, and the
/// rest of it can be solved from the public key alone (see <see cref="BbsProofForger"/>). Under
/// that build the tests marked "regression" here fail because the forgery verifies; they were
/// run that way to prove it (plan file, Review section).
/// </para>
/// <para>
/// Each forgery is first checked against the draft-10 verification equations with the identity
/// check left out (<see cref="BbsProofForger.SatisfiesVerificationEquations"/>), so a
/// <c>false</c> here is the identity check rejecting a real forgery, not the forger failing.
/// </para>
/// </remarks>
[Trait("Category", "NativeFFI")]
public class BbsIdentityForgeryTests
{
    private readonly DefaultBbsCryptoProvider _bbs = new();

    private static byte[] FreshPublicKey() =>
        new DefaultKeyGenerator().Generate(KeyType.Bls12381G2).PublicKey.ToArray();

    private static byte[][] Messages(int count) =>
        Enumerable.Range(0, count).Select(i => System.Text.Encoding.UTF8.GetBytes($"message {i}")).ToArray();

    // Regression. The forger receives the public key and nothing else.
    [Theory]
    [MemberData(nameof(BbsForgerDraft10PinTests.ForgeryShapes), MemberType = typeof(BbsForgerDraft10PinTests))]
    public void VerifyProof_RejectsAProofForgedFromThePublicKeyAlone(int messageCount, int[] revealed, bool withHeaders)
    {
        var publicKey = FreshPublicKey();
        var disclosed = BbsForgerDraft10PinTests.AttackerChosen(revealed);
        var header = withHeaders ? "issuer header"u8.ToArray() : [];
        var presentationHeader = withHeaders ? "verifier nonce"u8.ToArray() : [];
        var proof = BbsProofForger.ForgeProof(publicKey, messageCount, disclosed, header, presentationHeader);
        BbsProofForger.SatisfiesVerificationEquations(publicKey, proof, disclosed, header, presentationHeader)
            .Should().BeTrue("the input must be a forgery a verifier without the identity check accepts");

        var verified = _bbs.VerifyProof(publicKey, proof, revealed.Select(i => disclosed[i]).ToList(), revealed,
            presentationHeader, header);

        verified.Should().BeFalse(
            "a proof whose Abar and Bbar are the identity is a forgery anyone can make from the public key " +
            "(draft-10 §4.2.4.5 step 7)");
    }

    // Regression, under a published key: no key generation involved at all.
    [Fact]
    public void VerifyProof_RejectsAProofForgedUnderTheDraft10PublicKey()
    {
        var publicKey = Convert.FromHexString(BbsForgerDraft10PinTests.Section8453PublicKey);
        var disclosed = new Dictionary<int, byte[]> { [1] = "is-over-18: true"u8.ToArray() };
        var proof = BbsProofForger.ForgeProof(publicKey, 4, disclosed, [], "nonce"u8.ToArray());
        BbsProofForger.SatisfiesVerificationEquations(publicKey, proof, disclosed, [], "nonce"u8.ToArray())
            .Should().BeTrue();

        _bbs.VerifyProof(publicKey, proof, [disclosed[1]], [1], "nonce"u8.ToArray()).Should().BeFalse();
    }

    // Regression. The identity public key is the public key of the zero secret key, so anyone can
    // sign under it; here the signature is made without any secret (A = B / e).
    [Fact]
    public void Verify_RejectsASignatureUnderTheIdentityPublicKey()
    {
        var messages = Messages(3);
        var header = "issuer header"u8.ToArray();
        var (signature, b) = BbsProofForger.ForgeIdentityKeySignature(messages, header);
        BbsProofForger.Mul(signature[..48], BbsProofForger.ScalarFrom(signature.AsSpan(48, 32)))
            .Should().Equal(b, "the signature satisfies the verification equation for the identity key");

        _bbs.Verify(BbsProofForger.IdentityG2(), signature, messages, header).Should().BeFalse(
            "the identity public key is not a valid key (draft-10 §4.2.4.6 step 4)");
    }

    // Regression.
    [Fact]
    public void VerifyProof_RejectsAProofForgedUnderTheIdentityPublicKey()
    {
        var publicKey = BbsProofForger.IdentityG2();
        var disclosed = BbsForgerDraft10PinTests.AttackerChosen([0, 2]);
        var proof = BbsProofForger.ForgeProof(publicKey, 3, disclosed, [], "nonce"u8.ToArray());
        BbsProofForger.SatisfiesVerificationEquations(publicKey, proof, disclosed, [], "nonce"u8.ToArray())
            .Should().BeTrue();

        _bbs.VerifyProof(publicKey, proof, [disclosed[0], disclosed[2]], [0, 2], "nonce"u8.ToArray()).Should().BeFalse();
    }

    // Regression: under the identity key DeriveProof returned a proof. It now refuses the key the
    // way it refuses any public key that does not decode. The assertion is relative on purpose —
    // which exception an undecodable key raises is a separate question (issues #41, #47).
    [Fact]
    public void DeriveProof_RefusesTheIdentityPublicKey_AsItRefusesAKeyThatDoesNotDecode()
    {
        var messages = Messages(3);
        var header = "issuer header"u8.ToArray();
        var (signature, _) = BbsProofForger.ForgeIdentityKeySignature(messages, header);
        var undecodable = Enumerable.Repeat((byte)0xFF, 96).ToArray();

        var forUndecodable = Record.Exception(() => _bbs.DeriveProof(undecodable, signature, messages, [0], "ph"u8.ToArray(), header));
        var forIdentity = Record.Exception(() => _bbs.DeriveProof(BbsProofForger.IdentityG2(), signature, messages, [0], "ph"u8.ToArray(), header));

        forUndecodable.Should().NotBeNull("a public key that does not decode yields no proof");
        forIdentity.Should().NotBeNull("the identity public key must yield no proof");
        forIdentity!.GetType().Should().Be(forUndecodable!.GetType());
    }

    // Regression: a signature whose A is the identity gave a proof. It is now refused the way a
    // signature that does not decode is (draft-10 §4.2.4.3 step 6).
    [Fact]
    public void DeriveProof_RefusesASignatureWhoseAIsTheIdentity_AsItRefusesOneThatDoesNotDecode()
    {
        var key = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var messages = Messages(3);
        var signature = _bbs.Sign(key.PrivateKey, messages);
        var identityA = (byte[])signature.Clone();
        BbsProofForger.IdentityG1().CopyTo(identityA, 0);
        var undecodable = (byte[])signature.Clone();
        Enumerable.Repeat((byte)0xFF, 48).ToArray().CopyTo(undecodable, 0);
        var publicKey = key.PublicKey.ToArray();

        var forUndecodable = Record.Exception(() => _bbs.DeriveProof(publicKey, undecodable, messages, [0], "ph"u8.ToArray()));
        var forIdentity = Record.Exception(() => _bbs.DeriveProof(publicKey, identityA, messages, [0], "ph"u8.ToArray()));

        forUndecodable.Should().NotBeNull();
        forIdentity.Should().NotBeNull("a signature whose A is the identity must yield no proof");
        forIdentity!.GetType().Should().Be(forUndecodable!.GetType());
    }

    // Coverage (false before and after the upgrade): the rest of the forgery class.
    [Fact]
    public void Verify_RejectsASignatureWhoseAIsTheIdentity()
    {
        var key = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var messages = Messages(3);
        var signature = _bbs.Sign(key.PrivateKey, messages);
        BbsProofForger.IdentityG1().CopyTo(signature, 0);

        _bbs.Verify(key.PublicKey, signature, messages).Should().BeFalse();
    }

    [Theory]
    [InlineData(0, "Abar")]
    [InlineData(48, "Bbar")]
    [InlineData(96, "D")]
    public void VerifyProof_RejectsAnHonestProofWithOnePointReplacedByTheIdentity(int offset, string point)
    {
        var key = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var messages = Messages(3);
        var signature = _bbs.Sign(key.PrivateKey, messages);
        var proof = _bbs.DeriveProof(key.PublicKey, signature, messages, [0, 2], "ph"u8.ToArray());
        _bbs.VerifyProof(key.PublicKey, proof, [messages[0], messages[2]], [0, 2], "ph"u8.ToArray()).Should().BeTrue();
        BbsProofForger.IdentityG1().CopyTo(proof, offset);

        _bbs.VerifyProof(key.PublicKey, proof, [messages[0], messages[2]], [0, 2], "ph"u8.ToArray())
            .Should().BeFalse($"{point} is the identity");
    }
}
