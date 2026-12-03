using System.Diagnostics;
using System.Text;
using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #56 — <see cref="DefaultBbsCryptoProvider.VerifyProof"/> bounds the work a proof can
/// cost. Verification creates one generator and does one scalar multiplication for each message
/// the proof covers: <c>L = R + U</c>, the revealed indices plus the hidden messages implied by the
/// proof's length (draft-10 §3.5.4). The sender chooses both. A proof with
/// <c>L &gt; MaxProofMessageCount</c> returns <c>false</c> without calling the native library.
/// </summary>
/// <remarks>
/// <para>
/// The boundary tests need no clock. Each proof is valid, so the native library would accept it.
/// It verifies at a limit equal to its message count and returns <c>false</c> one below it, so only
/// the bound can make it false. Revealing all, some, or none of the messages gives
/// <c>U = 0</c>, <c>0 &lt; U &lt; L</c> and <c>R = 0</c>, so a bound that counted only U, or only
/// R, fails one of them.
/// </para>
/// <para>
/// The timing tests show the bound comes before the native work. Without it, the same calls take
/// about 4.2 s each on an Apple M3 Max (about 0.42 ms per message). With it, they take
/// well under a millisecond (about 0.1 ms for 10,000 revealed messages, most of it reading the
/// lists). The assertion is 250 ms, best of three after one unmeasured warm-up call, a margin of
/// over ×16 on the failing side and over ×10³ on the passing side. These tests show the
/// rejection does not wait for the native work. They do not show that the native library is never
/// called.
/// </para>
/// </remarks>
[Trait("Category", "NativeFFI")]
public class BbsVerifyProofWorkBoundTests
{
    private static readonly byte[] Header = "issuer header 56"u8.ToArray();
    private static readonly byte[] PresentationHeader = "verifier challenge 56"u8.ToArray();

    // A proof over U hidden messages is 272 + 32·U bytes for BLS12-381-SHA-256: Abar, Bbar, D
    // (3 × 48), then e^, r1^, r3^ (3 × 32), the U values m^_j, and the challenge (32).
    private const int FixedLength = 272;
    private const int ScalarSize = 32;
    private const int FirstHiddenScalarOffset = 3 * 48 + 3 * 32;   // 240

    private static readonly Lazy<DefaultBbsCryptoProvider> Provider = new(() => new DefaultBbsCryptoProvider());
    private static DefaultBbsCryptoProvider Bbs => Provider.Value;

    private sealed record Presentation(
        byte[] PublicKey, byte[] Proof, IReadOnlyList<byte[]> RevealedMessages, IReadOnlyList<int> RevealedIndices);

    private static Presentation Derive(int messageCount, int[] revealed)
    {
        using var key = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var messages = Enumerable.Range(0, messageCount)
            .Select(i => Encoding.UTF8.GetBytes($"statement {i}"))
            .ToArray();
        var signature = Bbs.Sign(key.PrivateKey, messages, Header);
        var proof = Bbs.DeriveProof(key.PublicKey, signature, messages, revealed, PresentationHeader, Header);
        proof.Should().HaveCount(FixedLength + ScalarSize * (messageCount - revealed.Length));
        return new Presentation(key.PublicKey.ToArray(), proof, revealed.Select(i => messages[i]).ToArray(), revealed);
    }

    private static bool Verify(DefaultBbsCryptoProvider bbs, Presentation p, byte[]? proof = null) =>
        bbs.VerifyProof(p.PublicKey, proof ?? p.Proof, p.RevealedMessages, p.RevealedIndices, PresentationHeader, Header);

    private static DefaultBbsCryptoProvider Limited(int maxProofMessageCount) =>
        new() { MaxProofMessageCount = maxProofMessageCount };

    /// <summary>
    /// The proof with <paramref name="extra"/> copies of its first hidden scalar inserted before
    /// the challenge: a valid length for <c>U + extra</c> hidden messages, which does not verify.
    /// </summary>
    private static byte[] Padded(byte[] proof, int extra)
    {
        var padded = new byte[proof.Length + ScalarSize * extra];
        proof.AsSpan(0, proof.Length - ScalarSize).CopyTo(padded);
        var hidden = proof.AsSpan(FirstHiddenScalarOffset, ScalarSize);
        for (var i = 0; i < extra; i++)
            hidden.CopyTo(padded.AsSpan(proof.Length - ScalarSize + ScalarSize * i));
        proof.AsSpan(proof.Length - ScalarSize).CopyTo(padded.AsSpan(padded.Length - ScalarSize));
        return padded;
    }

    // ── The bound counts revealed and hidden messages, no clock ────────────────────────────────

    public static TheoryData<int, int[]> Shapes() => new()
    {
        { 3, [0, 2] },      // R = 2, U = 1
        { 3, [] },          // R = 0, U = 3
        { 3, [0, 1, 2] },   // R = 3, U = 0
        { 10, [3, 7] },     // R = 2, U = 8
        { 1, [0] },         // R = 1, U = 0
    };

    [Theory]
    [MemberData(nameof(Shapes))]
    public void ValidProof_VerifiesAtItsMessageCount_AndNotOneBelow(int messageCount, int[] revealed)
    {
        var p = Derive(messageCount, revealed);

        Verify(Bbs, p).Should().BeTrue("the default limit is far above this proof");
        Verify(Limited(messageCount), p).Should().BeTrue(
            "a proof over exactly MaxProofMessageCount messages is within the bound");
        Verify(Limited(messageCount - 1), p).Should().BeFalse(
            $"this proof covers {messageCount} message(s) ({revealed.Length} revealed, " +
            $"{messageCount - revealed.Length} hidden) and the limit is one less");
    }

    [Fact]
    public void ProofOverNoMessage_VerifiesUnderALimitOfZero()
    {
        var p = Derive(0, []);

        Verify(Limited(0), p).Should().BeTrue("the 272-byte proof over no message covers zero messages");
    }

    [Fact]
    public void NoLimit_DoesNotOverflow()
    {
        // 32 · (int.MaxValue − R) does not fit an int; computed in int it wraps negative and every
        // proof would be refused.
        var p = Derive(3, [0, 2]);

        Verify(Limited(int.MaxValue), p).Should().BeTrue();
        Verify(Limited(int.MaxValue - 1), p).Should().BeTrue();
    }

    // ── Over the bound, the rejection does not wait for the native work ────────────────────────

    private static double BestOfThreeMilliseconds(Func<bool> verify)
    {
        verify().Should().BeFalse("the input is over the default limit");   // warm-up, unmeasured
        var best = double.MaxValue;
        for (var run = 0; run < 3 && best >= RejectionBudgetMilliseconds; run++)
        {
            var clock = Stopwatch.StartNew();
            var result = verify();
            clock.Stop();
            result.Should().BeFalse();
            best = Math.Min(best, clock.Elapsed.TotalMilliseconds);
        }

        return best;
    }

    private const double RejectionBudgetMilliseconds = 250;

    [Fact]
    public void ManyHiddenMessages_AreRejectedWithoutTheNativeWork()
    {
        // 336-byte proof (3 messages, reveal one: U = 2) padded to U = 10,002 hidden messages,
        // 320,336 bytes — over the default limit of 4096.
        var p = Derive(3, [0]);
        var oversized = Padded(p.Proof, 10_000);

        BestOfThreeMilliseconds(() => Verify(Bbs, p, oversized))
            .Should().BeLessThan(RejectionBudgetMilliseconds,
                "a proof over MaxProofMessageCount is rejected before the native library creates a " +
                "generator per message (about 4.2 s here without the bound)");
    }

    [Fact]
    public void ManyRevealedMessages_AreRejectedWithoutTheNativeWork()
    {
        // The 272-byte proof over no message (U = 0), presented with 10,000 revealed messages: the
        // revealed messages cost the verifier as much as hidden ones.
        var p = Derive(0, []);
        var messages = Enumerable.Range(0, 10_000).Select(i => new[] { (byte)i }).ToArray();
        var indices = Enumerable.Range(0, 10_000).ToArray();

        BestOfThreeMilliseconds(() => Bbs.VerifyProof(p.PublicKey, p.Proof, messages, indices, PresentationHeader, Header))
            .Should().BeLessThan(RejectionBudgetMilliseconds,
                "revealed messages count toward MaxProofMessageCount (about 4.2 s here without the bound)");
    }

    [Fact]
    public void MismatchedCounts_AreRejectedBeforeEncodingMessages()
    {
        var p = Derive(3, [0]);
        byte[] message = new byte[64 * 1024];
        byte[][] messages = [message, message];
        bool VerifyMismatch() => Bbs.VerifyProof(p.PublicKey, p.Proof, messages, p.RevealedIndices, PresentationHeader, Header);

        VerifyMismatch().Should().BeFalse();
        var before = GC.GetAllocatedBytesForCurrentThread();
        var verified = VerifyMismatch();
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        verified.Should().BeFalse();
        allocated.Should().BeLessThan(message.Length, "a count mismatch needs no message encoding buffer");
    }

    [Fact]
    public void Rejection_AllocatesNothingSizedFromTheProof()
    {
        // Pins the claim against a managed copy or parse of the proof before the bound. This is
        // not the regression proof for the bound itself: without it, the native library's
        // allocations are not on the managed heap either.
        var p = Derive(3, [0]);
        var limited = Limited(10);
        var small = Padded(p.Proof, 1_000);     // 32,336 bytes
        var large = Padded(p.Proof, 10_000);    // 320,336 bytes

        long Allocated(byte[] proof)
        {
            Verify(limited, p, proof).Should().BeFalse();   // warm-up, unmeasured
            var before = GC.GetAllocatedBytesForCurrentThread();
            var result = Verify(limited, p, proof);
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            result.Should().BeFalse();
            return allocated;
        }

        Allocated(small).Should().BeLessThan(4096);
        Allocated(large).Should().BeLessThan(4096, "a 320 KB proof costs no more managed memory than a 32 KB one");
    }

    // ── Every argument fault is reported as before ─────────────────────────────────────────────

    [Fact]
    public void BesideAnOversizedProof_ANullRevealedMessage_IsStillAnArgumentFault()
    {
        // The bound is checked after the lists are read, so a null message is still reported, not
        // folded into "does not verify". (The name is "messages" as before; #43.)
        var p = Derive(3, [0, 2]);
        var act = () => Limited(1).VerifyProof(
            p.PublicKey, p.Proof, [p.RevealedMessages[0], null!], p.RevealedIndices, PresentationHeader, Header);

        act.Should().Throw<ArgumentException>().WithParameterName("messages");
    }

    [Fact]
    public void BesideAnOversizedProof_AWrongLengthPublicKey_IsStillAnArgumentFault()
    {
        var p = Derive(3, [0, 2]);
        var act = () => Limited(1).VerifyProof(
            p.PublicKey.AsSpan(0, 95), p.Proof, p.RevealedMessages, p.RevealedIndices, PresentationHeader, Header);

        act.Should().Throw<ArgumentException>().WithParameterName("publicKey");
    }
}

/// <summary>
/// Issue #56 — the <see cref="DefaultBbsCryptoProvider.MaxProofMessageCount"/> setting itself. No
/// native call, so these run on every CI leg.
/// </summary>
public class BbsProofMessageLimitSettingTests
{
    [Fact]
    public void Default_Is4096_TheStoresSigningCap()
    {
        new DefaultBbsCryptoProvider().MaxProofMessageCount.Should().Be(4096);
        DefaultBbsCryptoProvider.DefaultMaxProofMessageCount.Should().Be(
            CapableInMemoryKeyStore.MaxBbsMessageCount,
            "every proof derived from a signature CapableInMemoryKeyStore can make must verify by default");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(64)]
    [InlineData(int.MaxValue)]
    public void NonNegativeValues_AreKept(int value)
    {
        new DefaultBbsCryptoProvider { MaxProofMessageCount = value }.MaxProofMessageCount.Should().Be(value);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void NegativeValues_AreRejected(int value)
    {
        var act = () => new DefaultBbsCryptoProvider { MaxProofMessageCount = value };

        act.Should().Throw<ArgumentOutOfRangeException>().WithParameterName("value");
    }
}
