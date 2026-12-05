using System.Text;
using System.Text.Json;
using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #33 — the two BBS shapes NetCrypto used to refuse in managed code: a signature over
/// <b>zero messages</b> (the header alone), and a proof that <b>reveals no message</b>, over zero
/// or more signed messages.
/// <para>
/// draft-irtf-cfrg-bbs-signatures-10 defines both (§3.5.1–§3.5.4 mark <c>messages</c> and
/// <c>disclosed_indexes</c> OPTIONAL, defaulting to empty) but publishes no fixture for either:
/// every signature fixture has at least one message and every proof fixture discloses at least
/// one. The results are therefore checked against a <b>second implementation</b>,
/// <c>@digitalbazaar/bbs-signatures</c>, through the vector file
/// <c>Crypto/Vectors/bbs-empty-shapes.json</c>. Those vectors are that implementation's output,
/// not published IETF bytes; the file's <c>provenance</c> block records the versions and the
/// command, and <c>tools/bbs-cross-check</c> regenerates it and runs the reverse direction.
/// </para>
/// <para>
/// <b>What these tests can and cannot show about the vectors.</b> Signing is deterministic, so
/// a pinned signature is checkable: the tool re-signs with the second implementation and
/// compares bytes. NetCrypto's signatures are checked here for zero messages and by
/// <see cref="BbsDraft10VectorTests"/> for one and ten messages. A proof is randomized,
/// so nothing can show from its bytes who made it: the tests
/// show that NetCrypto verifies the pinned proofs, the tool shows that the second implementation
/// verifies them too, and that it <em>produced</em> them rests on the file's provenance record.
/// To see it again rather than trust it, run the tool's <c>generate</c> (which rewrites every
/// proof with a fresh one from the second implementation) and then these tests.
/// </para>
/// </summary>
[Trait("Category", "NativeFFI")]
public class BbsEmptyShapesTests
{
    private static readonly DefaultBbsCryptoProvider Bbs = new();
    private static readonly DefaultKeyGenerator KeyGen = new();

    private static readonly IReadOnlyList<byte[]> NoMessages = [];
    private static readonly IReadOnlyList<int> NothingRevealed = [];

    private static readonly byte[] Header = "issuer-bound header"u8.ToArray();
    private static readonly byte[] PresentationHeader = "verifier challenge 7f3a"u8.ToArray();

    // BLS12-381-SHA-256: three G1 points (48 bytes each) and four scalars (32 bytes each), plus
    // one 32-byte scalar per message that is NOT revealed. Measured, not transcribed (lesson L2).
    private const int ProofFloor = 272;
    private const int ScalarSize = 32;

    private static List<byte[]> MessagesOf(int count) =>
        Enumerable.Range(0, count).Select(i => Encoding.UTF8.GetBytes($"statement-{i}")).ToList();

    // ══════════════════ The second implementation's vectors ══════════════════

    private sealed record VectorCase(
        string Name, byte[][] Messages, byte[] Header, byte[] PresentationHeader,
        byte[] Signature, byte[] ProofRevealingNothing);

    private sealed record VectorFile(
        string Implementation, string ImplementationVersion, byte[] SecretKey, byte[] PublicKey,
        IReadOnlyDictionary<string, VectorCase> Cases);

    private static readonly Lazy<VectorFile> Vectors = new(LoadVectors);

    private static VectorFile LoadVectors()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Crypto", "Vectors", "bbs-empty-shapes.json");
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        var root = document.RootElement;
        var provenance = root.GetProperty("provenance");
        var implementation = provenance.GetProperty("implementation").GetString()!;

        static byte[] Hex(JsonElement element) => Convert.FromHexString(element.GetString()!);

        var cases = root.GetProperty("cases").EnumerateArray().Select(c => new VectorCase(
            c.GetProperty("name").GetString()!,
            c.GetProperty("messages").EnumerateArray().Select(Hex).ToArray(),
            Hex(c.GetProperty("header")),
            Hex(c.GetProperty("presentationHeader")),
            Hex(c.GetProperty("signature")),
            Hex(c.GetProperty("proofRevealingNothing")))).ToDictionary(c => c.Name);

        return new VectorFile(
            implementation,
            provenance.GetProperty("versions").GetProperty(implementation).GetString()!,
            Hex(root.GetProperty("keyPair").GetProperty("secretKey")),
            Hex(root.GetProperty("keyPair").GetProperty("publicKey")),
            cases);
    }

    private const string ZeroMessagesWithHeaders = "zero messages, header, presentation header";
    private const string ZeroMessagesNothingElse = "zero messages, no header, no presentation header";
    private const string OneMessage = "one message, nothing revealed";
    private const string TenMessages = "ten messages, nothing revealed";

    [Fact]
    public void TheVectorFile_RecordsItsProvenance_UsesTheDraftKeyPair_AndCoversBothShapes()
    {
        var vectors = Vectors.Value;

        vectors.Implementation.Should().Be("@digitalbazaar/bbs-signatures");
        vectors.ImplementationVersion.Should().Be("3.1.0");
        // The key pair is the one draft-10 §8.4.1 publishes (pinned in BbsAcceptanceTests too).
        Convert.ToHexStringLower(vectors.SecretKey).Should().Be(
            "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc");
        using var derived = KeyGen.FromPrivateKey(KeyType.Bls12381G2, vectors.SecretKey);
        derived.PublicKey.Should().Equal(vectors.PublicKey);

        vectors.Cases.Keys.Should().BeEquivalentTo(
            new[] { ZeroMessagesWithHeaders, ZeroMessagesNothingElse, OneMessage, TenMessages });
        vectors.Cases[ZeroMessagesWithHeaders].Messages.Should().BeEmpty();
        vectors.Cases[ZeroMessagesWithHeaders].Header.Should().NotBeEmpty();
        vectors.Cases[ZeroMessagesNothingElse].Messages.Should().BeEmpty();
        vectors.Cases[ZeroMessagesNothingElse].Header.Should().BeEmpty();
        vectors.Cases[ZeroMessagesNothingElse].PresentationHeader.Should().BeEmpty();
        vectors.Cases[OneMessage].Messages.Should().HaveCount(1);
        vectors.Cases[TenMessages].Messages.Should().HaveCount(10);
    }

    [Theory]
    [InlineData(OneMessage, "8.4.4.1")]
    [InlineData(TenMessages, "8.4.4.2")]
    public void TheSharedSignatures_MatchTheDraftBytesAndInputs(string caseName, string section)
    {
        var vectors = Vectors.Value;
        var vector = vectors.Cases[caseName];

        BbsDraft10VectorTests.AssertMatchesPublishedSignature(
            section, vectors.SecretKey, vectors.PublicKey, vector.Messages, vector.Header, vector.Signature);
    }

    [Theory]
    [InlineData(ZeroMessagesWithHeaders)]
    [InlineData(ZeroMessagesNothingElse)]
    public void Sign_ProducesThePinnedSignature(string caseName)
    {
        var vectors = Vectors.Value;
        var vector = vectors.Cases[caseName];

        var signature = Bbs.Sign(vectors.SecretKey, vector.Messages, vector.Header);

        signature.Should().Equal(vector.Signature,
            "BBS signing is deterministic, so two implementations of the same draft agree byte for byte");
    }

    [Theory]
    [InlineData(ZeroMessagesWithHeaders)]
    [InlineData(ZeroMessagesNothingElse)]
    public void Verify_AcceptsThePinnedZeroMessageSignature_AndRejectsAlteredSignature(string caseName)
    {
        var vectors = Vectors.Value;
        var vector = vectors.Cases[caseName];

        Bbs.Verify(vectors.PublicKey, vector.Signature, vector.Messages, vector.Header)
            .Should().BeTrue();

        var altered = (byte[])vector.Signature.Clone();
        altered[^1] ^= 0x01;
        Bbs.Verify(vectors.PublicKey, altered, vector.Messages, vector.Header)
            .Should().BeFalse("an altered signature does not verify");
    }

    [Theory]
    [InlineData(ZeroMessagesWithHeaders)]
    [InlineData(ZeroMessagesNothingElse)]
    [InlineData(OneMessage)]
    [InlineData(TenMessages)]
    public void Verify_RejectsAnExtraEmptyMessageOrADifferentHeader(string caseName)
    {
        var vectors = Vectors.Value;
        var vector = vectors.Cases[caseName];

        Bbs.Verify(vectors.PublicKey, vector.Signature, [.. vector.Messages, Array.Empty<byte>()], vector.Header)
            .Should().BeFalse("one more message, even an empty one, is a different signed list");
        Bbs.Verify(vectors.PublicKey, vector.Signature, vector.Messages, [.. vector.Header, (byte)0x01])
            .Should().BeFalse("the header is bound into the signature");
    }

    [Theory]
    [InlineData(ZeroMessagesWithHeaders)]
    [InlineData(ZeroMessagesNothingElse)]
    [InlineData(OneMessage)]
    [InlineData(TenMessages)]
    public void VerifyProof_AcceptsThePinnedProofRevealingNothing(string caseName)
    {
        var vectors = Vectors.Value;
        var vector = vectors.Cases[caseName];

        vector.ProofRevealingNothing.Should().HaveCount(ProofFloor + ScalarSize * vector.Messages.Length);
        Bbs.VerifyProof(
                vectors.PublicKey, vector.ProofRevealingNothing, NoMessages, NothingRevealed,
                vector.PresentationHeader, vector.Header)
            .Should().BeTrue("the pinned proof, recorded as made by the second implementation and disclosing nothing, verifies here");
    }

    [Theory]
    [InlineData(ZeroMessagesWithHeaders)]
    [InlineData(ZeroMessagesNothingElse)]
    [InlineData(OneMessage)]
    [InlineData(TenMessages)]
    public void VerifyProof_RejectsThePinnedProof_OnceAnythingItCommitsToChanges(string caseName)
    {
        var vectors = Vectors.Value;
        var vector = vectors.Cases[caseName];
        var proof = vector.ProofRevealingNothing;

        var altered = (byte[])proof.Clone();
        altered[^1] ^= 0x01;
        Bbs.VerifyProof(vectors.PublicKey, altered, NoMessages, NothingRevealed, vector.PresentationHeader, vector.Header)
            .Should().BeFalse("an altered proof does not verify");

        Bbs.VerifyProof(vectors.PublicKey, proof, NoMessages, NothingRevealed, [.. vector.PresentationHeader, (byte)0x01], vector.Header)
            .Should().BeFalse("the proof was made for another presentation header");

        Bbs.VerifyProof(vectors.PublicKey, proof, NoMessages, NothingRevealed, vector.PresentationHeader, [.. vector.Header, (byte)0x01])
            .Should().BeFalse("the proof commits to the signer's header");

        using var anotherKey = KeyGen.Generate(KeyType.Bls12381G2);
        Bbs.VerifyProof(anotherKey.PublicKey, proof, NoMessages, NothingRevealed, vector.PresentationHeader, vector.Header)
            .Should().BeFalse("the proof is of a signature under another key");

        Bbs.VerifyProof(vectors.PublicKey, proof, [vector.Messages.FirstOrDefault() ?? "claimed"u8.ToArray()], [0], vector.PresentationHeader, vector.Header)
            .Should().BeFalse("the proof discloses nothing, so no message can be claimed at any index");
    }

    [Theory]
    [InlineData(ZeroMessagesWithHeaders)]
    [InlineData(ZeroMessagesNothingElse)]
    [InlineData(OneMessage)]
    [InlineData(TenMessages)]
    public void DeriveProof_OverThePinnedSignature_RevealingNothing_Verifies(string caseName)
    {
        var vectors = Vectors.Value;
        var vector = vectors.Cases[caseName];

        var proof = Bbs.DeriveProof(
            vectors.PublicKey, vector.Signature, vector.Messages, NothingRevealed,
            vector.PresentationHeader, vector.Header);

        proof.Should().HaveCount(ProofFloor + ScalarSize * vector.Messages.Length);
        Bbs.VerifyProof(vectors.PublicKey, proof, NoMessages, NothingRevealed, vector.PresentationHeader, vector.Header)
            .Should().BeTrue();
    }

    // ══════════════════ Zero messages ══════════════════

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SignAndVerify_ZeroMessages_RoundTrip_WithAndWithoutAHeader(bool withHeader)
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var header = withHeader ? Header : Array.Empty<byte>();

        var signature = Bbs.Sign(key.PrivateKey, NoMessages, header);

        signature.Should().HaveCount(80, "the signature size does not depend on the message count");
        Bbs.Verify(key.PublicKey, signature, NoMessages, header).Should().BeTrue();
        Bbs.Sign(key.PrivateKey, NoMessages, header).Should().Equal(signature, "signing is deterministic");
    }

    [Fact]
    public void ZeroMessages_IsNotOneEmptyMessage()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        IReadOnlyList<byte[]> oneEmptyMessage = [[]];

        var overNothing = Bbs.Sign(key.PrivateKey, NoMessages, Header);
        var overOneEmptyMessage = Bbs.Sign(key.PrivateKey, oneEmptyMessage, Header);

        overNothing.Should().NotEqual(overOneEmptyMessage);
        Bbs.Verify(key.PublicKey, overNothing, oneEmptyMessage, Header).Should().BeFalse();
        Bbs.Verify(key.PublicKey, overOneEmptyMessage, NoMessages, Header).Should().BeFalse();
    }

    [Fact]
    public void Verify_ZeroMessageSignature_FailsForAnyOtherHeaderOrKey()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        using var anotherKey = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, NoMessages, Header);

        Bbs.Verify(key.PublicKey, signature, NoMessages, "another header"u8.ToArray()).Should().BeFalse();
        Bbs.Verify(key.PublicKey, signature, NoMessages).Should().BeFalse("the default empty header is another header");
        Bbs.Verify(anotherKey.PublicKey, signature, NoMessages, Header).Should().BeFalse();
        Bbs.Verify(key.PublicKey, signature, MessagesOf(1), Header).Should().BeFalse();
    }

    // ══════════════════ A proof that reveals nothing ══════════════════

    // Lesson L2 / FR-5 "large-end regression": with nothing revealed EVERY message is undisclosed,
    // so this is the largest proof DeriveProof can produce for a message count — the case the
    // existing reveal-one regression (undisclosed = count - 1) never reaches. A buffer one scalar
    // short passes that test and fails this one.
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(10)]
    [InlineData(64)]
    [InlineData(256)]
    public void DeriveProof_RevealingNothing_IsTheLargestProofForItsMessageCount_AndVerifies(int messageCount)
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var messages = MessagesOf(messageCount);
        var signature = Bbs.Sign(key.PrivateKey, messages, Header);

        var proof = Bbs.DeriveProof(key.PublicKey, signature, messages, NothingRevealed, PresentationHeader, Header);

        proof.Should().HaveCount(ProofFloor + ScalarSize * messageCount,
            "the proof is 272 bytes plus 32 for each message that is not revealed, and none is");
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader, Header)
            .Should().BeTrue();

        if (messageCount > 0)
        {
            Bbs.DeriveProof(key.PublicKey, signature, messages, [0], PresentationHeader, Header)
                .Should().HaveCount(proof.Length - ScalarSize, "revealing one message makes the proof one scalar smaller");
            Bbs.DeriveProof(key.PublicKey, signature, messages, Enumerable.Range(0, messageCount).ToList(), PresentationHeader, Header)
                .Should().HaveCount(ProofFloor, "revealing every message leaves the 272-byte minimum");
        }
    }

    [Fact]
    public void SignVerifyAndProve_ZeroMessages_OverALargeHeader()
    {
        // Every other header-only case uses a header of a few dozen bytes.
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var largeHeader = new byte[64 * 1024];
        largeHeader[0] = 0x01;
        largeHeader[^1] = 0x02;

        var signature = Bbs.Sign(key.PrivateKey, NoMessages, largeHeader);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, NoMessages, NothingRevealed, PresentationHeader, largeHeader);

        Bbs.Verify(key.PublicKey, signature, NoMessages, largeHeader).Should().BeTrue();
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader, largeHeader).Should().BeTrue();
        largeHeader[^1] ^= 0x01;
        Bbs.Verify(key.PublicKey, signature, NoMessages, largeHeader).Should().BeFalse("the last byte of the header changed");
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader, largeHeader).Should().BeFalse();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public void DeriveProof_RevealingNothing_WithNoHeaderAndNoPresentationHeader_Verifies(int messageCount)
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var messages = MessagesOf(messageCount);
        var signature = Bbs.Sign(key.PrivateKey, messages);

        var proof = Bbs.DeriveProof(key.PublicKey, signature, messages, NothingRevealed, []);

        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, []).Should().BeTrue();
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader).Should().BeFalse();
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, [], Header).Should().BeFalse();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public void VerifyProof_RevealingNothing_FailsOnceAnythingTheProofCommitsToChanges(int messageCount)
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        using var anotherKey = KeyGen.Generate(KeyType.Bls12381G2);
        var messages = MessagesOf(messageCount);
        var signature = Bbs.Sign(key.PrivateKey, messages, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, messages, NothingRevealed, PresentationHeader, Header);

        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, "another challenge"u8.ToArray(), Header)
            .Should().BeFalse("the presentation header is bound into the proof");
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader, "another header"u8.ToArray())
            .Should().BeFalse("the signer's header is committed by the proof");
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader)
            .Should().BeFalse("the default empty header is another header");
        Bbs.VerifyProof(anotherKey.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader, Header)
            .Should().BeFalse();

        for (var position = 0; position < proof.Length; position += 16)
        {
            var altered = (byte[])proof.Clone();
            altered[position] ^= 0x01;
            Bbs.VerifyProof(key.PublicKey, altered, NoMessages, NothingRevealed, PresentationHeader, Header)
                .Should().BeFalse($"byte {position} of the proof was altered");
        }
    }

    [Fact]
    public void VerifyProof_RevealingNothing_DoesNotAcceptAClaimedMessage_OrMismatchedLists()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var messages = MessagesOf(3);
        var signature = Bbs.Sign(key.PrivateKey, messages, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, messages, NothingRevealed, PresentationHeader, Header);

        // The genuine first message at its genuine index: still not what this proof discloses.
        Bbs.VerifyProof(key.PublicKey, proof, [messages[0]], [0], PresentationHeader, Header).Should().BeFalse();
        Bbs.VerifyProof(key.PublicKey, proof, [messages[0]], NothingRevealed, PresentationHeader, Header)
            .Should().BeFalse("a message with no index");
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, [0], PresentationHeader, Header)
            .Should().BeFalse("an index with no message");
    }

    [Fact]
    public void AProofRevealingNothing_DoesNotVerifyAsAProofOverAnotherMessageCount()
    {
        // The verifier learns the message count from the proof's length. Cutting whole scalars
        // off, or adding them, must not turn a proof over N messages into one over another count.
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var messages = MessagesOf(3);
        var signature = Bbs.Sign(key.PrivateKey, messages, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, messages, NothingRevealed, PresentationHeader, Header);

        for (var removed = 1; removed <= 3; removed++)
        {
            Bbs.VerifyProof(key.PublicKey, proof[..^(removed * ScalarSize)], NoMessages, NothingRevealed, PresentationHeader, Header)
                .Should().BeFalse($"{removed} scalar(s) were cut off");
        }

        byte[] extended = [.. proof, .. proof[^ScalarSize..]];
        Bbs.VerifyProof(key.PublicKey, extended, NoMessages, NothingRevealed, PresentationHeader, Header)
            .Should().BeFalse("a scalar was appended");

        // The cuts above remove the challenge, the proof's last scalar. These keep it and remove
        // or add hidden-message scalars in front of it: 3 points (144 bytes) and 3 scalars come
        // first, so the per-message scalars start at byte 240.
        const int firstMessageScalar = 240;
        for (var dropped = 1; dropped <= 3; dropped++)
        {
            byte[] fewer = [.. proof[..firstMessageScalar], .. proof[(firstMessageScalar + dropped * ScalarSize)..]];
            fewer.Should().HaveCount(proof.Length - dropped * ScalarSize);
            Bbs.VerifyProof(key.PublicKey, fewer, NoMessages, NothingRevealed, PresentationHeader, Header)
                .Should().BeFalse($"{dropped} hidden-message scalar(s) were removed, challenge kept");
        }

        byte[] more = [.. proof[..firstMessageScalar], .. proof[firstMessageScalar..(firstMessageScalar + ScalarSize)], .. proof[firstMessageScalar..]];
        more.Should().HaveCount(proof.Length + ScalarSize);
        Bbs.VerifyProof(key.PublicKey, more, NoMessages, NothingRevealed, PresentationHeader, Header)
            .Should().BeFalse("a hidden-message scalar was inserted, challenge kept");
    }

    [Fact]
    public void TwoProofsRevealingNothing_FromOneSignature_Differ_AndBothVerify()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, NoMessages, Header);

        var first = Bbs.DeriveProof(key.PublicKey, signature, NoMessages, NothingRevealed, PresentationHeader, Header);
        var second = Bbs.DeriveProof(key.PublicKey, signature, NoMessages, NothingRevealed, PresentationHeader, Header);

        first.Should().NotEqual(second, "proof generation is randomized even when there is nothing to hide");
        Bbs.VerifyProof(key.PublicKey, first, NoMessages, NothingRevealed, PresentationHeader, Header).Should().BeTrue();
        Bbs.VerifyProof(key.PublicKey, second, NoMessages, NothingRevealed, PresentationHeader, Header).Should().BeTrue();
    }

    // ══════════════════ Success ≠ validity (lesson L4) ══════════════════

    // DeriveProof does not check the signature. With nothing revealed there is no disclosed
    // message to expose a mismatch either, so the ONLY gate is VerifyProof. These pin the
    // documented semantic for the new shapes; they are not a defect being tolerated.
    [Fact]
    public void DeriveProof_RevealingNothing_ReturnsAProofForMessagesThatWereNotSigned_AndItDoesNotVerify()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var signed = MessagesOf(3);
        var signature = Bbs.Sign(key.PrivateKey, signed, Header);
        List<byte[]> notSigned = ["not"u8.ToArray(), "what was"u8.ToArray(), "signed"u8.ToArray()];

        var proof = Bbs.DeriveProof(key.PublicKey, signature, notSigned, NothingRevealed, PresentationHeader, Header);

        proof.Should().HaveCount(ProofFloor + ScalarSize * 3, "DeriveProof returned as if nothing were wrong");
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader, Header)
            .Should().BeFalse("VerifyProof is the gate");
    }

    [Theory]
    [InlineData(3, 0)] // a three-message signature presented as if it covered nothing
    [InlineData(0, 2)] // a zero-message signature presented as if it covered two messages
    [InlineData(3, 2)]
    public void DeriveProof_RevealingNothing_ReturnsAProofForTheWrongMessageCount_AndItDoesNotVerify(
        int signedCount, int presentedCount)
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, MessagesOf(signedCount), Header);

        var proof = Bbs.DeriveProof(
            key.PublicKey, signature, MessagesOf(presentedCount), NothingRevealed, PresentationHeader, Header);

        proof.Should().HaveCount(ProofFloor + ScalarSize * presentedCount);
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader, Header)
            .Should().BeFalse();
    }

    [Fact]
    public void DeriveProof_RevealingNothing_ReturnsAProofUnderTheWrongHeaderOrKey_AndItDoesNotVerify()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        using var anotherKey = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, NoMessages, Header);
        var anotherHeader = "another header"u8.ToArray();

        var underAnotherHeader = Bbs.DeriveProof(
            key.PublicKey, signature, NoMessages, NothingRevealed, PresentationHeader, anotherHeader);
        var underAnotherKey = Bbs.DeriveProof(
            anotherKey.PublicKey, signature, NoMessages, NothingRevealed, PresentationHeader, Header);

        Bbs.VerifyProof(key.PublicKey, underAnotherHeader, NoMessages, NothingRevealed, PresentationHeader, Header)
            .Should().BeFalse();
        Bbs.VerifyProof(key.PublicKey, underAnotherHeader, NoMessages, NothingRevealed, PresentationHeader, anotherHeader)
            .Should().BeFalse("the signature never covered that header");
        Bbs.VerifyProof(key.PublicKey, underAnotherKey, NoMessages, NothingRevealed, PresentationHeader, Header)
            .Should().BeFalse();
        Bbs.VerifyProof(anotherKey.PublicKey, underAnotherKey, NoMessages, NothingRevealed, PresentationHeader, Header)
            .Should().BeFalse("that key never signed");
    }

    // ══════════════════ The guards that stay (NFR-3) ══════════════════

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(1)]
    [InlineData(int.MaxValue)]
    [InlineData(int.MinValue)]
    public void DeriveProof_OverZeroMessages_RejectsEveryIndex(int index)
    {
        // With the "at least one index" guard gone, the range check is what keeps an index from
        // reaching the native library when there is no message for it to name.
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, NoMessages, Header);

        var act = () => Bbs.DeriveProof(key.PublicKey, signature, NoMessages, [index], PresentationHeader, Header);

        act.Should().Throw<ArgumentOutOfRangeException>().WithParameterName("revealedIndices");
    }

    [Fact]
    public void Sign_ZeroMessages_StillValidatesTheKeyLength()
    {
        var act = () => Bbs.Sign(new byte[31], NoMessages, Header);

        act.Should().Throw<ArgumentException>().WithParameterName("privateKey");
    }

    [Fact]
    public void DeriveProof_RevealingNothing_StillValidatesKeyAndSignatureLengths()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, NoMessages, Header);

        var shortKey = () => Bbs.DeriveProof(key.PublicKey[..95], signature, NoMessages, NothingRevealed, PresentationHeader, Header);
        var shortSignature = () => Bbs.DeriveProof(key.PublicKey, signature[..79], NoMessages, NothingRevealed, PresentationHeader, Header);

        shortKey.Should().Throw<ArgumentException>().WithParameterName("publicKey");
        shortSignature.Should().Throw<ArgumentException>().WithParameterName("signature");
    }

    [Fact]
    public void Verify_ZeroMessages_WithAWrongLengthSignature_IsFalse()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, NoMessages, Header);

        Bbs.Verify(key.PublicKey, signature[..79], NoMessages, Header).Should().BeFalse();
        Bbs.Verify(key.PublicKey, [.. signature, (byte)0x00], NoMessages, Header).Should().BeFalse();
    }

    // ══════════════════ Lists are read once (adversarial pass, F2) ══════════════════

    // The two removed guards were, incidentally, the only thing between the encoder and a list
    // that reports Count == 0 while its enumerator says otherwise. The encoder read Count several
    // times and mixed the indexer with foreach, so such a list leaked InvalidOperationException,
    // NullReferenceException or an ArgumentException naming an internal parameter. The provider
    // now reads every caller list exactly once — Count once, then each element once, by index —
    // which is also how CapableInMemoryKeyStore reads Messages.

    [Fact]
    public void ADefaultArraySegment_IsAnEmptyList_ForAllFourOperations()
    {
        // Not a hostile double: default(ArraySegment<T>) is a BCL value with Count == 0 whose
        // enumerator throws InvalidOperationException.
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        IReadOnlyList<byte[]> noMessages = default(ArraySegment<byte[]>);
        IReadOnlyList<int> nothingRevealed = default(ArraySegment<int>);

        var signature = Bbs.Sign(key.PrivateKey, noMessages, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, noMessages, nothingRevealed, PresentationHeader, Header);

        signature.Should().Equal(Bbs.Sign(key.PrivateKey, NoMessages, Header));
        Bbs.Verify(key.PublicKey, signature, noMessages, Header).Should().BeTrue();
        proof.Should().HaveCount(ProofFloor);
        Bbs.VerifyProof(key.PublicKey, proof, noMessages, nothingRevealed, PresentationHeader, Header).Should().BeTrue();
    }

    [Fact]
    public void AListReportingCountZero_IsEmpty_WhateverItsEnumeratorWouldYield()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var threeMessages = MessagesOf(3);
        var signatureOverThree = Bbs.Sign(key.PrivateKey, threeMessages, Header);
        var messages = new ScriptedList<byte[]>([0], _ => "never read"u8.ToArray(), [null!, "smuggled"u8.ToArray()]);
        var indices = new ScriptedList<int>([0], _ => 0, [0, 1]);

        var signature = Bbs.Sign(key.PrivateKey, messages, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signatureOverThree, threeMessages, indices, PresentationHeader, Header);

        signature.Should().Equal(Bbs.Sign(key.PrivateKey, NoMessages, Header), "the list said it was empty");
        proof.Should().HaveCount(ProofFloor + ScalarSize * 3, "the index list said it was empty, so nothing is revealed");
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader, Header).Should().BeTrue();
        messages.Enumerations.Should().Be(0);
        messages.ElementReads.Should().Be(0);
        messages.CountReads.Should().Be(1);
        indices.Enumerations.Should().Be(0);
        indices.CountReads.Should().Be(1);
    }

    [Fact]
    public void AListWhoseCountChangesBetweenReads_IsReadOnce()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var oneMessage = new List<byte[]> { "x"u8.ToArray() };
        // One element on the first read of Count, none afterwards.
        var shrinking = new ScriptedList<byte[]>([1, 0], _ => "x"u8.ToArray(), []);

        var signature = Bbs.Sign(key.PrivateKey, shrinking, Header);

        signature.Should().Equal(Bbs.Sign(key.PrivateKey, oneMessage, Header), "the first read of Count is the only one");
        shrinking.CountReads.Should().Be(1);
        shrinking.ElementReads.Should().Be(1);
    }

    [Fact]
    public void DeriveProof_EncodesTheIndicesItValidated()
    {
        // An index list that answers 0 the first time an element is read and 99 afterwards, by
        // indexer and by enumerator alike. Validating one read and encoding another would send
        // an index to the native library that was never range-checked.
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var messages = MessagesOf(3);
        var signature = Bbs.Sign(key.PrivateKey, messages, Header);
        var reads = 0;
        var shifting = new ScriptedList<int>([1], _ => reads++ == 0 ? 0 : 99, [99]);

        var proof = Bbs.DeriveProof(key.PublicKey, signature, messages, shifting, PresentationHeader, Header);

        Bbs.VerifyProof(key.PublicKey, proof, [messages[0]], [0], PresentationHeader, Header)
            .Should().BeTrue("index 0 is what was validated, so index 0 is what was disclosed");
        shifting.ElementReads.Should().Be(1);
        shifting.Enumerations.Should().Be(0);
    }

    // Adversarial pass, round 2 (R2-2): "read once" was pinned for Sign's messages and
    // DeriveProof's indices only. This pins it for all six list parameters, by counting.
    [Fact]
    public void EveryListParameter_IsReadExactlyOnce_ByIndex()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var eight = MessagesOf(8);
        var signature = Bbs.Sign(key.PrivateKey, eight, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, eight, [1, 6], PresentationHeader, Header);

        ScriptedList<byte[]> Messages(IReadOnlyList<byte[]> source) => new([source.Count], i => source[i], [.. source]);
        ScriptedList<int> Indices(params int[] source) => new([source.Length], i => source[i], source);

        var signed = Messages(eight);
        Bbs.Sign(key.PrivateKey, signed, Header).Should().Equal(signature);
        var verified = Messages(eight);
        Bbs.Verify(key.PublicKey, signature, verified, Header).Should().BeTrue();
        var proved = Messages(eight);
        var disclosed = Indices(1, 6);
        var derived = Bbs.DeriveProof(key.PublicKey, signature, proved, disclosed, PresentationHeader, Header);
        Bbs.VerifyProof(key.PublicKey, derived, [eight[1], eight[6]], [1, 6], PresentationHeader, Header).Should().BeTrue();
        var revealedMessages = Messages([eight[1], eight[6]]);
        var revealedIndices = Indices(1, 6);
        Bbs.VerifyProof(key.PublicKey, proof, revealedMessages, revealedIndices, PresentationHeader, Header).Should().BeTrue();

        foreach (var (list, elements, name) in new (ScriptedList<byte[]>, int, string)[]
                 {
                     (signed, 8, "Sign messages"), (verified, 8, "Verify messages"),
                     (proved, 8, "DeriveProof messages"), (revealedMessages, 2, "VerifyProof revealedMessages"),
                 })
        {
            list.CountReads.Should().Be(1, name);
            list.ElementReads.Should().Be(elements, name);
            list.Enumerations.Should().Be(0, name);
        }

        foreach (var (list, name) in new[] { (disclosed, "DeriveProof revealedIndices"), (revealedIndices, "VerifyProof revealedIndices") })
        {
            list.CountReads.Should().Be(1, name);
            list.ElementReads.Should().Be(2, name);
            list.Enumerations.Should().Be(0, name);
        }
    }

    [Fact]
    public void AListThatShrinksAfterItsFirstRead_IsUsedAsFirstRead_InVerifyDeriveProofAndVerifyProof()
    {
        // The Sign case is AListWhoseCountChangesBetweenReads_IsReadOnce. Eight messages, so a
        // proof buffer sized from a second read of Count (zero) would be too small.
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var eight = MessagesOf(8);
        var signature = Bbs.Sign(key.PrivateKey, eight, Header);
        ScriptedList<byte[]> Shrinking(IReadOnlyList<byte[]> source) => new([source.Count, 0], i => source[i], []);

        Bbs.Verify(key.PublicKey, signature, Shrinking(eight), Header)
            .Should().BeTrue("the eight messages of the first read are what is verified");

        var proof = Bbs.DeriveProof(key.PublicKey, signature, Shrinking(eight), NothingRevealed, PresentationHeader, Header);
        proof.Should().HaveCount(ProofFloor + ScalarSize * 8);
        Bbs.VerifyProof(key.PublicKey, proof, NoMessages, NothingRevealed, PresentationHeader, Header).Should().BeTrue();

        var revealing = Bbs.DeriveProof(key.PublicKey, signature, eight, [2, 5], PresentationHeader, Header);
        Bbs.VerifyProof(
                key.PublicKey, revealing, Shrinking([eight[2], eight[5]]),
                new ScriptedList<int>([2, 0], i => i == 0 ? 2 : 5, []), PresentationHeader, Header)
            .Should().BeTrue("the two messages and two indices of the first read are what is verified");
    }

    // Adversarial pass, round 2 (R2-1): the first version of the single read allocated its
    // snapshot from Count before reading any element, so a list claiming two billion elements
    // cost gigabytes, or OutOfMemoryException, in calls that used to allocate nothing. Memory now
    // follows the elements actually delivered.
    [Fact]
    public void AListClaimingAnAbsurdCount_CostsNoMoreThanTheElementsItDelivers()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, NoMessages, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, NoMessages, NothingRevealed, PresentationHeader, Header);
        var refusal = new InvalidOperationException("this list has no elements to give");
        IReadOnlyList<byte[]> Messages() => new ScriptedList<byte[]>([int.MaxValue], _ => throw refusal, []);
        IReadOnlyList<int> Indices() => new ScriptedList<int>([int.MaxValue], _ => throw refusal, []);

        var calls = new (string Name, Action Call)[]
        {
            ("Sign", () => Bbs.Sign(key.PrivateKey, Messages(), Header)),
            ("Verify", () => Bbs.Verify(key.PublicKey, signature, Messages(), Header)),
            ("DeriveProof messages", () => Bbs.DeriveProof(key.PublicKey, signature, Messages(), NothingRevealed, PresentationHeader, Header)),
            // Derivation checks these ascending indices against the claimed count before reading a message.
            ("DeriveProof messages, with indices", () => Bbs.DeriveProof(key.PublicKey, signature, Messages(), [5, 7, 2_000_000_000], PresentationHeader, Header)),
            ("DeriveProof revealedIndices", () => Bbs.DeriveProof(key.PublicKey, signature, NoMessages, Indices(), PresentationHeader, Header)),
            ("VerifyProof revealedMessages", () => Bbs.VerifyProof(key.PublicKey, proof, Messages(), NothingRevealed, PresentationHeader, Header)),
            ("VerifyProof revealedIndices", () => Bbs.VerifyProof(key.PublicKey, proof, NoMessages, Indices(), PresentationHeader, Header)),
        };

        foreach (var (name, call) in calls)
        {
            Rejection(call);

            var (thrown, allocated) = Rejection(call);

            thrown.Should().BeSameAs(refusal, name);
            allocated.Should().BeLessThan(1024 * 1024,
                $"{name}: the list delivered nothing, whatever its Count claimed");
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(31)]
    [InlineData(32)]
    [InlineData(33)]
    [InlineData(100)]
    [InlineData(1000)]
    public void AListReadThroughItsIndexer_IsTheSameListAtEverySize(int messageCount)
    {
        // The snapshot grows as elements arrive; these sizes sit on and around its growth steps.
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var messages = MessagesOf(messageCount);
        var viaIndexer = new ScriptedList<byte[]>([messageCount], i => messages[i], []);

        var signature = Bbs.Sign(key.PrivateKey, viaIndexer, Header);

        signature.Should().Equal(Bbs.Sign(key.PrivateKey, messages, Header), "same messages, same order, same count");
        viaIndexer.ElementReads.Should().Be(messageCount);
        Bbs.Verify(key.PublicKey, signature, new ScriptedList<byte[]>([messageCount], i => messages[i], []), Header)
            .Should().BeTrue();
    }

    [Fact]
    public void AListReportingANegativeCount_IsAParameterNamedFault()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, NoMessages, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, NoMessages, NothingRevealed, PresentationHeader, Header);
        IReadOnlyList<byte[]> negativeMessages = new ScriptedList<byte[]>([-1], _ => [], []);
        IReadOnlyList<int> negativeIndices = new ScriptedList<int>([-1], _ => 0, []);

        ((Action)(() => Bbs.Sign(key.PrivateKey, negativeMessages, Header)))
            .Should().Throw<ArgumentException>().WithParameterName("messages");
        ((Action)(() => Bbs.Verify(key.PublicKey, signature, negativeMessages, Header)))
            .Should().Throw<ArgumentException>().WithParameterName("messages");
        ((Action)(() => Bbs.DeriveProof(key.PublicKey, signature, negativeMessages, NothingRevealed, PresentationHeader, Header)))
            .Should().Throw<ArgumentException>().WithParameterName("messages");
        ((Action)(() => Bbs.DeriveProof(key.PublicKey, signature, NoMessages, negativeIndices, PresentationHeader, Header)))
            .Should().Throw<ArgumentException>().WithParameterName("revealedIndices");
        ((Action)(() => Bbs.VerifyProof(key.PublicKey, proof, negativeMessages, NothingRevealed, PresentationHeader, Header)))
            .Should().Throw<ArgumentException>().WithParameterName("revealedMessages");
        ((Action)(() => Bbs.VerifyProof(key.PublicKey, proof, NoMessages, negativeIndices, PresentationHeader, Header)))
            .Should().Throw<ArgumentException>().WithParameterName("revealedIndices");
    }

    // ══════════════════ Each element is checked as it is read (review of b87ab83) ══════════════════

    // The first version of the single read copied the whole list and validated afterwards. Results
    // and exceptions were unchanged, but an input that was invalid at its first element — which
    // the code before it rejected after one read — now cost a read and a slot for every element:
    // 100,000 reads and 1.8 MB where there had been 1 read and 1 KB. Each element is now checked
    // as it arrives, before the snapshot grows for the next one. The lists here are consistent
    // (Count, indexer and enumerator agree), so the counts hold however the list is read.

    private const int Many = 100_000;

    // What a rejection may allocate beyond anything the test names explicitly: the exception, its
    // message and stack trace, and a first snapshot of a few slots — one or two KB measured. A
    // snapshot of Many elements is at least 400 KB (ints) or 800 KB (references).
    private const long RejectionAllocationCeiling = 32 * 1024;

    private static byte[][] ManyMessagesWithANullAt(int position)
    {
        var messages = new byte[Many][];
        Array.Fill(messages, [0x01]);
        messages[position] = null!;
        return messages;
    }

    /// <summary>
    /// Runs <paramref name="call"/>, returning what it threw and what this thread allocated while
    /// it ran. The thread's counter is exact, but a first call also pays one-time costs (type
    /// initialization, exception resources), so callers run the same rejection once, unmeasured,
    /// before the one they assert on.
    /// </summary>
    private static (Exception? Thrown, long AllocatedBytes) Rejection(Action call)
    {
        Exception? thrown = null;
        var before = GC.GetAllocatedBytesForCurrentThread();
        try
        {
            call();
        }
        catch (Exception ex)
        {
            thrown = ex;
        }

        return (thrown, GC.GetAllocatedBytesForCurrentThread() - before);
    }

    [Theory]
    [InlineData("Sign", 0)]
    [InlineData("Sign", 5)]
    [InlineData("Sign", 40)]
    [InlineData("Verify", 0)]
    [InlineData("Verify", 5)]
    [InlineData("DeriveProof", 0)]
    [InlineData("DeriveProof", 5)]
    [InlineData("VerifyProof", 0)]
    [InlineData("VerifyProof", 5)]
    public void ANullMessage_StopsTheReadAtThatElement(string operation, int nullAt)
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, NoMessages, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, NoMessages, NothingRevealed, PresentationHeader, Header);
        var source = ManyMessagesWithANullAt(nullAt);
        Action<IReadOnlyList<byte[]>> call = operation switch
        {
            "Sign" => list => Bbs.Sign(key.PrivateKey, list, Header),
            "Verify" => list => Bbs.Verify(key.PublicKey, signature, list, Header),
            "DeriveProof" => list => Bbs.DeriveProof(key.PublicKey, signature, list, NothingRevealed, PresentationHeader, Header),
            "VerifyProof" => list => Bbs.VerifyProof(key.PublicKey, proof, list, NothingRevealed, PresentationHeader, Header),
            _ => throw new ArgumentOutOfRangeException(nameof(operation)),
        };
        Rejection(() => call(new CountingList<byte[]>(source)));
        var messages = new CountingList<byte[]>(source);

        var (thrown, allocated) = Rejection(() => call(messages));

        var exception = thrown.Should().BeOfType<ArgumentException>().Which;
        exception.ParamName.Should().Be(operation == "VerifyProof" ? "revealedMessages" : "messages");
        exception.Message.Should().Contain($"index {nullAt}");
        messages.ElementReads.Should().Be(nullAt + 1, "nothing after the null element is read");
        allocated.Should().BeLessThan(RejectionAllocationCeiling);
    }

    [Theory]
    [InlineData(0, -1, typeof(ArgumentOutOfRangeException))]   // the first index is negative
    [InlineData(0, Many, typeof(ArgumentOutOfRangeException))] // the first index is one past the last message
    [InlineData(3, -1, typeof(ArgumentOutOfRangeException))]   // three good indices, then a bad one
    [InlineData(1, 0, typeof(ArgumentException))]              // the second index repeats the first
    [InlineData(40, 7, typeof(ArgumentException))]             // a repeat past the snapshot's first growth
    public void DeriveProof_AnInvalidIndex_StopsTheReadAtThatIndex_BeforeAnyMessageIsRead(
        int badAt, int badValue, Type expected)
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var indexValues = Enumerable.Range(0, Many).ToArray();
        indexValues[badAt] = badValue;
        var messageValues = ManyMessagesWithANullAt(0);
        var placeholder = new byte[80];
        Rejection(() => Bbs.DeriveProof(
            key.PublicKey, placeholder, new CountingList<byte[]>(messageValues), new CountingList<int>(indexValues), PresentationHeader, Header));
        var indices = new CountingList<int>(indexValues);
        var messages = new CountingList<byte[]>(messageValues);

        var (thrown, allocated) = Rejection(
            () => Bbs.DeriveProof(key.PublicKey, placeholder, messages, indices, PresentationHeader, Header));

        thrown.Should().BeOfType(expected);
        ((ArgumentException)thrown!).ParamName.Should().Be("revealedIndices");
        indices.ElementReads.Should().Be(badAt + 1, "nothing after the bad index is read");
        messages.ElementReads.Should().Be(0,
            "a bad index is reported before any message is read, so before the null first message");
        allocated.Should().BeLessThan(RejectionAllocationCeiling);
    }

    [Fact]
    public void DeriveProof_WithValidIndices_ThenReportsTheNullMessage_AtItsFirstRead()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        int[] indexValues = [0, 1, 2];
        var messageValues = ManyMessagesWithANullAt(0);
        var placeholder = new byte[80];
        Rejection(() => Bbs.DeriveProof(
            key.PublicKey, placeholder, new CountingList<byte[]>(messageValues), new CountingList<int>(indexValues), PresentationHeader, Header));
        var indices = new CountingList<int>(indexValues);
        var messages = new CountingList<byte[]>(messageValues);

        var (thrown, allocated) = Rejection(
            () => Bbs.DeriveProof(key.PublicKey, placeholder, messages, indices, PresentationHeader, Header));

        thrown.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("messages");
        indices.ElementReads.Should().Be(3);
        messages.ElementReads.Should().Be(1);
        allocated.Should().BeLessThan(RejectionAllocationCeiling);
    }

    // Exercise both sides of the old flag-array threshold and the largest list count.
    private const int FormerFlagThreshold = 1024 * 1024;

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(FormerFlagThreshold - 1)]
    [InlineData(FormerFlagThreshold)]
    [InlineData(FormerFlagThreshold + 1)]
    [InlineData(2_000_000_000)]
    [InlineData(int.MaxValue)]
    public void DeriveProof_DetectsARepeatedIndex_AtEveryMessageCount(int messageCount)
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        ScriptedList<byte[]> Claiming() => new([messageCount], _ => throw new InvalidOperationException("not read"), []);
        var last = messageCount - 1;
        var placeholder = new byte[80];
        int[] repeating = [last, last];
        Rejection(() => Bbs.DeriveProof(key.PublicKey, placeholder, Claiming(), repeating, PresentationHeader, Header));
        var messages = Claiming();

        var (thrown, allocated) = Rejection(
            () => Bbs.DeriveProof(key.PublicKey, placeholder, messages, repeating, PresentationHeader, Header));

        thrown.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("revealedIndices");
        messages.ElementReads.Should().Be(0);
        allocated.Should().BeLessThan(RejectionAllocationCeiling);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(FormerFlagThreshold - 1)]
    [InlineData(FormerFlagThreshold)]
    [InlineData(FormerFlagThreshold + 1)]
    [InlineData(int.MaxValue)]
    public void DeriveProof_AcceptsAscendingIndices_AtEveryMessageCount(int messageCount)
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var refusal = new InvalidOperationException("the messages are read only once the indices have passed");
        var messages = new ScriptedList<byte[]>([messageCount], _ => throw refusal, []);
        var indices = new CountingList<int>([0, 1, messageCount / 2, messageCount - 2, messageCount - 1]);

        var (thrown, _) = Rejection(
            () => Bbs.DeriveProof(key.PublicKey, new byte[80], messages, indices, PresentationHeader, Header));

        thrown.Should().BeSameAs(refusal, "all five indices are ascending and in range");
        indices.ElementReads.Should().Be(5);
        messages.ElementReads.Should().Be(1);
    }

    [Theory]
    [InlineData(new[] { 2, 0 }, 2)]
    [InlineData(new[] { 3, 0, 1 }, 2)]
    [InlineData(new[] { 0, 3, 1 }, 3)]
    public void DeriveProof_NonAscendingIndices_StopsAtTheFirstDescent(int[] indices, int reads)
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var messages = MessagesOf(4).ToArray();
        var signature = Bbs.Sign(key.PrivateKey, messages, Header);
        var observedMessages = new ScriptedList<byte[]>([messages.Length], i => messages[i], messages);
        var observedIndices = new ScriptedList<int>([indices.Length], i => indices[i], indices);

        Action derive = () => Bbs.DeriveProof(
            key.PublicKey, signature, observedMessages, observedIndices, PresentationHeader, Header);

        var exception = derive.Should().ThrowExactly<ArgumentException>().Which;
        exception.ParamName.Should().Be("revealedIndices");
        var position = reads - 1;
        var expectedMessage = "Revealed indices must be strictly ascending. " +
            $"Index {indices[position]} at position {position} is not greater than {indices[position - 1]}.";
        exception.Message.Should().Be(new ArgumentException(expectedMessage, "revealedIndices").Message);
        observedIndices.CountReads.Should().Be(1);
        observedIndices.ElementReads.Should().Be(reads);
        observedIndices.Enumerations.Should().Be(0);
        observedMessages.CountReads.Should().Be(1);
        observedMessages.ElementReads.Should().Be(0);
        observedMessages.Enumerations.Should().Be(0);
    }

    [Fact]
    public void DeriveProof_AscendingIndices_ProducesAProofThatVerifies()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var messages = MessagesOf(40);
        var signature = Bbs.Sign(key.PrivateKey, messages, Header);
        int[] revealed = [0, 1, 15, 16, 17, 20, 39];

        var proof = Bbs.DeriveProof(key.PublicKey, signature, messages, revealed, PresentationHeader, Header);

        proof.Should().HaveCount(ProofFloor + ScalarSize * (40 - revealed.Length));
        Bbs.VerifyProof(
                key.PublicKey, proof, revealed.Select(i => messages[i]).ToList(), revealed, PresentationHeader, Header)
            .Should().BeTrue();
    }

    /// <summary>
    /// A consistent list — <see cref="Count"/>, indexer and enumerator agree — that counts every
    /// element it hands out, by either route.
    /// </summary>
    private sealed class CountingList<T>(T[] items) : IReadOnlyList<T>
    {
        internal int ElementReads { get; private set; }

        public int Count => items.Length;

        public T this[int index]
        {
            get
            {
                ElementReads++;
                return items[index];
            }
        }

        public IEnumerator<T> GetEnumerator()
        {
            foreach (var item in items)
            {
                ElementReads++;
                yield return item;
            }
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }

    /// <summary>
    /// A list whose <see cref="Count"/> answers from a script (the last answer repeats), whose
    /// indexer and enumerator are independent of it and of each other, and which counts every
    /// way it is read.
    /// </summary>
    private sealed class ScriptedList<T>(int[] counts, Func<int, T> indexer, T[] enumerated) : IReadOnlyList<T>
    {
        internal int CountReads { get; private set; }

        internal int ElementReads { get; private set; }

        internal int Enumerations { get; private set; }

        public int Count => counts[Math.Min(CountReads++, counts.Length - 1)];

        public T this[int index]
        {
            get
            {
                ElementReads++;
                return indexer(index);
            }
        }

        public IEnumerator<T> GetEnumerator()
        {
            Enumerations++;
            return ((IEnumerable<T>)enumerated).GetEnumerator();
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }

    [Fact]
    public void NullLists_AreStillParameterNamedFaults()
    {
        using var key = KeyGen.Generate(KeyType.Bls12381G2);
        var signature = Bbs.Sign(key.PrivateKey, NoMessages, Header);

        ((Action)(() => Bbs.Sign(key.PrivateKey, null!, Header)))
            .Should().Throw<ArgumentNullException>().WithParameterName("messages");
        ((Action)(() => Bbs.Verify(key.PublicKey, signature, null!, Header)))
            .Should().Throw<ArgumentNullException>().WithParameterName("messages");
        ((Action)(() => Bbs.DeriveProof(key.PublicKey, signature, NoMessages, null!, PresentationHeader, Header)))
            .Should().Throw<ArgumentNullException>().WithParameterName("revealedIndices");
        ((Action)(() => Bbs.DeriveProof(key.PublicKey, signature, null!, NothingRevealed, PresentationHeader, Header)))
            .Should().Throw<ArgumentNullException>().WithParameterName("messages");
        ((Action)(() => Bbs.VerifyProof(key.PublicKey, new byte[ProofFloor], null!, NothingRevealed, PresentationHeader, Header)))
            .Should().Throw<ArgumentNullException>().WithParameterName("revealedMessages");
        ((Action)(() => Bbs.VerifyProof(key.PublicKey, new byte[ProofFloor], NoMessages, null!, PresentationHeader, Header)))
            .Should().Throw<ArgumentNullException>().WithParameterName("revealedIndices");
    }
}
