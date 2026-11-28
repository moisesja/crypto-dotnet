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
    public void TheVectorFile_IsTheSecondImplementations_OverTheDraftKeyPair_AndCoversBothShapes()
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
    [InlineData(ZeroMessagesWithHeaders)]
    [InlineData(ZeroMessagesNothingElse)]
    [InlineData(OneMessage)]
    [InlineData(TenMessages)]
    public void Sign_ProducesTheSameBytesAsTheSecondImplementation(string caseName)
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
    [InlineData(OneMessage)]
    [InlineData(TenMessages)]
    public void Verify_AcceptsTheSecondImplementationsSignature_AndNothingNearIt(string caseName)
    {
        var vectors = Vectors.Value;
        var vector = vectors.Cases[caseName];

        Bbs.Verify(vectors.PublicKey, vector.Signature, vector.Messages, vector.Header)
            .Should().BeTrue();

        Bbs.Verify(vectors.PublicKey, vector.Signature, [.. vector.Messages, Array.Empty<byte>()], vector.Header)
            .Should().BeFalse("one more message, even an empty one, is a different signed list");
        Bbs.Verify(vectors.PublicKey, vector.Signature, vector.Messages, [.. vector.Header, (byte)0x01])
            .Should().BeFalse("the header is bound into the signature");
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
    public void VerifyProof_AcceptsTheSecondImplementationsProofRevealingNothing(string caseName)
    {
        var vectors = Vectors.Value;
        var vector = vectors.Cases[caseName];

        vector.ProofRevealingNothing.Should().HaveCount(ProofFloor + ScalarSize * vector.Messages.Length);
        Bbs.VerifyProof(
                vectors.PublicKey, vector.ProofRevealingNothing, NoMessages, NothingRevealed,
                vector.PresentationHeader, vector.Header)
            .Should().BeTrue("a proof made by another implementation of the draft, disclosing nothing, verifies here");
    }

    [Theory]
    [InlineData(ZeroMessagesWithHeaders)]
    [InlineData(ZeroMessagesNothingElse)]
    [InlineData(OneMessage)]
    [InlineData(TenMessages)]
    public void VerifyProof_RejectsTheSecondImplementationsProof_OnceAnythingItCommitsToChanges(string caseName)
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
    public void DeriveProof_OverTheSecondImplementationsSignature_RevealingNothing_Verifies(string caseName)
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
