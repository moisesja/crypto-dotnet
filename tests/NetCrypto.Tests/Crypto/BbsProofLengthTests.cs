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
/// The check is zkryptium 0.9.0's (<c>BBSplusPoKSignature::from_bytes</c>); NetCrypto adds no
/// managed copy of it (FR-5). zkryptium 0.6.1, which NetCrypto built against through 1.7.1, read the
/// variable part with <c>chunks_exact(32)</c> and dropped a remainder under 32 bytes, so a valid
/// proof with 1 to 31 bytes appended still verified. These tests are the regression net for that
/// rule: they were shown to fail at their <c>false</c> assertion with the native library built
/// against 0.6.1 (the plan file's Review section records the run).
/// </para>
/// <para>
/// Every remainder 1..31 is tried, on an ordinary proof, on one that reveals nothing over three
/// messages, and on the 272-byte proof over no message. A remainder of 32 or more is a whole extra
/// scalar, which fails for a different reason and is covered by <c>BbsEmptyShapesTests</c>; lengths
/// below 272 are <c>false</c> on both zkryptium versions and are issue #42's.
/// </para>
/// </remarks>
[Trait("Category", "NativeFFI")]
public class BbsProofLengthTests
{
    private static readonly DefaultBbsCryptoProvider Bbs = new();

    private static readonly byte[] Header = "issuer header 41"u8.ToArray();
    private static readonly byte[] PresentationHeader = "verifier challenge 41"u8.ToArray();

    private sealed record Shape(
        byte[] PublicKey, byte[] Proof, IReadOnlyList<byte[]> RevealedMessages, IReadOnlyList<int> RevealedIndices,
        int ExpectedLength);

    // One proof per shape, derived once: (message count, revealed indices, expected proof length).
    private static readonly IReadOnlyDictionary<string, Shape> Shapes = new Dictionary<string, Shape>
    {
        ["3 messages, reveal {0, 2}"] = Derive(3, [0, 2], expectedLength: 272 + 32 * 1),
        ["3 messages, reveal none"] = Derive(3, [], expectedLength: 272 + 32 * 3),
        ["0 messages, reveal none"] = Derive(0, [], expectedLength: 272),
    };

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

    public static TheoryData<string, int> AppendedBytes()
    {
        var data = new TheoryData<string, int>();
        foreach (var shape in new[] { "3 messages, reveal {0, 2}", "3 messages, reveal none", "0 messages, reveal none" })
            for (var appended = 1; appended <= 31; appended++)
                data.Add(shape, appended);
        return data;
    }

    [Theory]
    [MemberData(nameof(AppendedBytes))]
    public void VerifyProof_ReturnsFalse_ForAValidProofWithBytesAppendedAfterItsLastScalar(string shape, int appended)
    {
        var s = Shapes[shape];

        // Not vacuous: the proof is the shape it is named for, and verifies as it is.
        s.Proof.Should().HaveCount(s.ExpectedLength);
        Bbs.VerifyProof(s.PublicKey, s.Proof, s.RevealedMessages, s.RevealedIndices, PresentationHeader, Header)
            .Should().BeTrue("the untouched proof is valid");

        // Non-zero bytes (an all-zero tail is a blind spot, lesson L3); they are never part of a scalar.
        byte[] extended = [.. s.Proof, .. Enumerable.Range(0, appended).Select(i => (byte)(0xA5 ^ i))];

        Bbs.VerifyProof(s.PublicKey, extended, s.RevealedMessages, s.RevealedIndices, PresentationHeader, Header)
            .Should().BeFalse(
                $"a proof of {extended.Length} bytes is not 272 + 32·k bytes (draft-10 §4.2.4.5 step 17); " +
                $"zkryptium 0.6.1 ignored the {appended} appended byte(s) and accepted it");
    }
}
