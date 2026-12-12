using System.Text;
using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #41 — <see cref="DefaultBbsCryptoProvider.VerifyProof"/> accepts only the proof lengths
/// draft-irtf-cfrg-bbs-signatures-10 defines: three G1 points and at least four scalars, and then
/// only whole scalars to the end (§4.2.4.5 steps 1–2 and 17). For BLS12-381-SHA-256 that is
/// exactly <c>272 + 32·k</c> bytes. A valid proof with bytes appended after its last scalar is a
/// proof that does not verify.
/// </summary>
/// <remarks>
/// <para>
/// The native wrapper rejects inputs shorter than the 272-byte fixed part. For longer proofs,
/// zkryptium 0.9.0's <c>BBSplusPoKSignature::from_bytes</c> checks for whole scalars after that
/// fixed part (FR-5). zkryptium 0.6.1, which NetCrypto built against through 1.7.1, read the
/// variable part with <c>chunks_exact(32)</c> and dropped a remainder under 32 bytes, so a valid
/// proof with 1 to 31 bytes appended still verified. These tests are the regression net for that
/// rule: they were shown to fail at their <c>false</c> assertion with the native library built
/// against 0.6.1 (the plan file's Review section records the run).
/// </para>
/// <para>
/// Every remainder 1..31 is tried, on an ordinary proof, on one that reveals nothing over three
/// messages, and on the 272-byte proof over no message, each with a non-zero tail and with an
/// all-zero one: a decoder that dropped only a zero remainder would pass the first alone. A whole
/// extra 32-byte scalar gives a valid length again; <c>BbsEmptyShapesTests</c> covers that case by
/// appending the proof's own challenge, which then fails at the challenge check. The native
/// FFI tests for issue #42 cover quiet rejection of an absent or undersized proof.
/// </para>
/// </remarks>
[Trait("Category", "NativeFFI")]
public class BbsProofLengthTests
{
    // Lazy, like the proofs below: the type initializer builds plain data only, so test discovery,
    // which reads ShapeSpecs, does not reach the provider's native-library probe.
    private static readonly Lazy<DefaultBbsCryptoProvider> Provider = new(() => new DefaultBbsCryptoProvider());
    private static DefaultBbsCryptoProvider Bbs => Provider.Value;

    private static readonly byte[] Header = "issuer header 41"u8.ToArray();
    private static readonly byte[] PresentationHeader = "verifier challenge 41"u8.ToArray();

    // The shapes, as plain data: test discovery enumerates these without calling the native library.
    private static readonly (string Name, int MessageCount, int[] Revealed, int ExpectedLength)[] ShapeSpecs =
    [
        ("3 messages, reveal {0, 2}", 3, [0, 2], 272 + 32 * 1),
        ("3 messages, reveal none", 3, [], 272 + 32 * 3),
        ("0 messages, reveal none", 0, [], 272),
    ];

    private sealed record Shape(
        byte[] PublicKey, byte[] Proof, IReadOnlyList<byte[]> RevealedMessages, IReadOnlyList<int> RevealedIndices,
        int ExpectedLength);

    // One proof per shape, derived on first use and shared by every case.
    private static readonly Lazy<IReadOnlyDictionary<string, Shape>> Shapes = new(() =>
        ShapeSpecs.ToDictionary(s => s.Name, s => Derive(s.MessageCount, s.Revealed, s.ExpectedLength)));

    private static Shape Derive(int messageCount, int[] revealed, int expectedLength)
    {
        using var key = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var messages = Enumerable.Range(0, messageCount)
            .Select(i => Encoding.UTF8.GetBytes($"statement {i}"))
            .ToArray();
        var signature = Bbs.Sign(key.PrivateKey, messages, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, messages, revealed, PresentationHeader, Header);
        return new Shape(key.PublicKey.ToArray(), proof, revealed.Select(i => messages[i]).ToArray(), revealed, expectedLength);
    }

    public enum Tail
    {
        /// <summary><c>0xA5 ^ i</c>: never zero for the lengths used here.</summary>
        NonZero,

        /// <summary>All zero bytes.</summary>
        Zero,
    }

    public static TheoryData<string, Tail, int> AppendedBytes()
    {
        var data = new TheoryData<string, Tail, int>();
        foreach (var shape in ShapeSpecs)
            foreach (var tail in Enum.GetValues<Tail>())
                for (var appended = 1; appended <= 31; appended++)
                    data.Add(shape.Name, tail, appended);
        return data;
    }

    [Theory]
    [MemberData(nameof(AppendedBytes))]
    public void VerifyProof_ReturnsFalse_ForAValidProofWithBytesAppendedAfterItsLastScalar(string shape, Tail tail, int appended)
    {
        var s = Shapes.Value[shape];

        // Not vacuous: the proof is the shape it is named for, and verifies as it is.
        s.Proof.Should().HaveCount(s.ExpectedLength);
        Bbs.VerifyProof(s.PublicKey, s.Proof, s.RevealedMessages, s.RevealedIndices, PresentationHeader, Header)
            .Should().BeTrue("the untouched proof is valid");

        var bytes = Enumerable.Range(0, appended).Select(i => tail == Tail.Zero ? (byte)0 : (byte)(0xA5 ^ i));
        byte[] extended = [.. s.Proof, .. bytes];

        Bbs.VerifyProof(s.PublicKey, extended, s.RevealedMessages, s.RevealedIndices, PresentationHeader, Header)
            .Should().BeFalse(
                $"a proof of {extended.Length} bytes is not 272 + 32·k bytes (draft-10 §4.2.4.5 step 17); " +
                $"zkryptium 0.6.1 ignored the {appended} appended byte(s) and accepted it");
    }
}
