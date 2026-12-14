using System.Diagnostics;
using System.Security.Cryptography;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCid;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #138, adversarial round 1: a prefix byte outside the SEC1 grammar must never be decoded,
/// even when it is written to the caller's array during the call. Several paths checked the prefix
/// on the caller's array and then let a decoder read it again
/// (<c>DecompressEcPoint</c> for the NIST curves; for secp256k1, NBitcoin's parser, which can read it
/// once for the grammar and again for the parity). A writer changing byte 0 between the two reads got the
/// negated point, or a refusal of a valid key. The NIST decoder now refuses a prefix outside the
/// compressed grammar, and the secp256k1 paths check and parse one private copy.
/// </summary>
/// <remarks>
/// Each test follows <c>BlsPublicKeyValidationTests.Validator_CallerBufferChangingDuringDecode_…</c>:
/// a background thread toggles only byte 0 of the caller's array between two values while the call
/// runs in a loop, for at most two seconds, stopping at the first forbidden result. X (and Y) never
/// change, and the other value is outside the grammar for that length, so each forbidden result
/// needs a check that saw the valid prefix followed by a decode of the other value. The fixed code
/// never decodes that value, so these tests cannot fail spuriously; a refusal with the
/// method's documented exception is an allowed outcome. They detect a regression only where the
/// writer runs at the same time as the call, which needs two or more cores; on a single CPU the race
/// is almost never hit and they pass against broken code too. The class runs in a collection with
/// parallelization disabled, so other test classes do not compete for the cores while it runs.
/// Whether NBitcoin reads the secp256k1 prefix twice depends on how the JIT compiled its parser, so
/// the three secp256k1 rows that hand the caller's array to the gate (<c>ToUncompressed</c>,
/// <c>ToPublicJwk</c> and <c>Verify</c>) can miss a gate that parses the caller's span instead of its
/// copy, or a call site that parses the caller's span without the gate;
/// <see cref="Secp256k1PublicKeyGateTests"/> checks deterministically which buffer the gate hands to
/// its parse step, and that NBitcoin's parser is called only from that step. No other row here
/// depends on that copy.
/// The deterministic test of the NIST decoder is
/// <c>EcPointValidatorTests.DecompressEcPoint_PrefixOutsideCompressedGrammar_…</c>.
/// The DER row (issue #83) uses the same writer on one byte of a P-256 signature instead of a
/// key prefix; its remarks give the construction and the platforms where it is evidence.
/// </remarks>
[Collection(nameof(Sec1PrefixChangingDuringCallTests))]
public class Sec1PrefixChangingDuringCallTests
{
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(2);

    [Fact]
    public void ToUncompressed_Secp256k1PrefixChangingDuringCall_NeverDecodesTheEvenYPoint()
    {
        // 0x03 ‖ Gx is the odd-Y point; 0x07 is outside the compressed grammar. A parse that checked
        // 0x03 and then read 0x07 as the parity would return −G's even Y.
        var buffer = Sec1HybridInputs.Compressed(KeyType.Secp256k1, oddY: true);
        YParity(KeyType.Secp256k1.ToUncompressed(buffer)).Should().Be(1, "precondition: 0x03 ‖ Gx has odd Y");

        var forbidden = FirstForbiddenOutcome(buffer, 0x03, 0x07, () =>
        {
            try
            {
                var uncompressed = KeyType.Secp256k1.ToUncompressed(buffer);
                return YParity(uncompressed) == 0 ? Convert.ToHexString(uncompressed) : null;
            }
            catch (ArgumentException ex) when (IsDocumentedRefusal(ex))
            {
                return null;
            }
        });

        forbidden.Should().BeNull("the prefix that was checked must be the prefix that selects Y");
    }

    [Theory]
    [InlineData(KeyType.P256, (byte)0x06)]
    [InlineData(KeyType.P384, (byte)0x06)]
    [InlineData(KeyType.P521, (byte)0x06)]
    [InlineData(KeyType.P256, (byte)0x00)]
    public void ToUncompressed_NistPrefixChangingDuringCall_NeverDecodesTheOddYPoint(KeyType keyType, byte other)
    {
        // 0x02 ‖ Gx is the even-Y point. The NIST decoder took any byte other than 0x02 as odd Y, so a
        // caller check that saw 0x02 followed by a decoder read of `other` returned −G.
        var buffer = Sec1HybridInputs.Compressed(keyType, oddY: false);
        YParity(keyType.ToUncompressed(buffer)).Should().Be(0, "precondition: 0x02 ‖ Gx has even Y");

        var forbidden = FirstForbiddenOutcome(buffer, 0x02, other, () =>
        {
            try
            {
                var uncompressed = keyType.ToUncompressed(buffer);
                return YParity(uncompressed) == 1 ? Convert.ToHexString(uncompressed) : null;
            }
            catch (ArgumentException ex) when (IsDocumentedRefusal(ex))
            {
                return null;
            }
        });

        forbidden.Should().BeNull("the prefix that was checked must be the prefix that selects Y");
    }

    [Fact]
    public void ToPublicJwk_Secp256k1PrefixChangingDuringCall_NeverEmitsTheEvenYPoint()
    {
        var buffer = Sec1HybridInputs.Compressed(KeyType.Secp256k1, oddY: true);
        JwkYParity(JwkConverter.ToPublicJwk(KeyType.Secp256k1, buffer)).Should().Be(1, "precondition: 0x03 ‖ Gx has odd Y");

        var forbidden = FirstForbiddenOutcome(buffer, 0x03, 0x07, () =>
        {
            try
            {
                var jwk = JwkConverter.ToPublicJwk(KeyType.Secp256k1, buffer);
                return JwkYParity(jwk) == 0 ? $"y = {jwk.Y}" : null;
            }
            catch (ArgumentException ex) when (IsDocumentedRefusal(ex))
            {
                return null;
            }
        });

        forbidden.Should().BeNull("the prefix that was checked must be the prefix that selects Y");
    }

    [Fact]
    public void ToPublicJwk_P256PrefixChangingDuringCall_NeverEmitsTheOddYPoint()
    {
        var buffer = Sec1HybridInputs.Compressed(KeyType.P256, oddY: false);
        JwkYParity(JwkConverter.ToPublicJwk(KeyType.P256, buffer)).Should().Be(0, "precondition: 0x02 ‖ Gx has even Y");

        var forbidden = FirstForbiddenOutcome(buffer, 0x02, 0x06, () =>
        {
            try
            {
                var jwk = JwkConverter.ToPublicJwk(KeyType.P256, buffer);
                return JwkYParity(jwk) == 1 ? $"y = {jwk.Y}" : null;
            }
            // The converter's prefix check refuses 0x06 with ArgumentException; the NIST decoder
            // refuses it with CryptographicException, which ToPublicJwk documents for a NIST
            // compressed key whose prefix changes during the call.
            catch (ArgumentException ex) when (IsDocumentedRefusal(ex))
            {
                return null;
            }
            catch (CryptographicException ex) when (ex.GetType() == typeof(CryptographicException))
            {
                return null;
            }
        });

        forbidden.Should().BeNull("the prefix that was checked must be the prefix that selects Y");
    }

    [Fact]
    public void Verify_Secp256k1PrefixChangingDuringCall_NeverVerifiesUnderTheEvenYPoint()
    {
        // The buffer holds 0x03 ‖ Gx, which is −G; the signature is G's (private scalar 1), so it
        // never verifies under the key the buffer holds. 0x07 is outside the compressed grammar. A
        // parse that checked 0x03 and then read 0x07 as the parity would decode G, under which the
        // signature verifies (issue #83).
        var crypto = new DefaultCryptoProvider();
        var privateKey = new byte[32];
        privateKey[^1] = 1;
        var data = "issue 83: secp256k1 Verify with a prefix changing during the call"u8.ToArray();
        var signature = crypto.Sign(KeyType.Secp256k1, privateKey, data);
        var buffer = Sec1HybridInputs.Compressed(KeyType.Secp256k1, oddY: true);
        crypto.Verify(KeyType.Secp256k1, Sec1HybridInputs.Compressed(KeyType.Secp256k1, oddY: false), data, signature)
            .Should().BeTrue("precondition: the signature verifies under G, 0x02 ‖ Gx");
        crypto.Verify(KeyType.Secp256k1, buffer, data, signature)
            .Should().BeFalse("precondition: the signature does not verify under −G, 0x03 ‖ Gx");

        var forbidden = FirstForbiddenOutcome(buffer, 0x03, 0x07, () =>
            crypto.Verify(KeyType.Secp256k1, buffer, data, signature) ? "verified under G" : null);

        forbidden.Should().BeNull("the prefix that was checked must be the prefix that selects Y");
    }

    /// <summary>
    /// Issue #83 (d): <c>VerifyEcDsa</c> checks a DER signature for canonical form and hands the
    /// platform the same private copy, so a caller changing its array during the call cannot pass
    /// the check with one encoding and reach the platform with another.
    /// </summary>
    /// <remarks>
    /// B is the published RFC 6979 A.2.5 P-256 "sample" signature with the <c>00</c> sign byte of
    /// <c>r</c> removed and the lengths fixed: not canonical, but a reader that takes the
    /// <c>INTEGER</c> as a magnitude recovers the valid pair. C is B with the top bit of the first
    /// byte of <c>r</c> cleared: the canonical DER of a different, positive <c>r</c>, which fails
    /// the verification equation. B and C have the same length and differ only in that byte, which
    /// the writer toggles. The buffer never holds a canonical valid signature, so <c>true</c> is
    /// forbidden. With the copy, the bytes checked and verified are B (refused by the check) or C
    /// (canonical, refused by the equation); without it, the check can read C and the platform B.
    /// That forbidden outcome needs a platform DER reader that accepts B, as macOS's does (the
    /// issue #83 revert proof in <see cref="DerSignatureCanonicalityTests"/>). Where the platform
    /// refuses B itself, it cannot occur even without the copy, so the row is regression evidence
    /// only on a lenient platform; it runs unchanged on every OS.
    /// </remarks>
    [Fact]
    public void Verify_P256DerSignatureChangingDuringCall_NeverVerifiesAnEncodingTheCheckDidNotSee()
    {
        var crypto = new DefaultCryptoProvider();
        var publicKey = Convert.FromHexString("04" + DerSignatureCanonicalityTests.P256Ux + DerSignatureCanonicalityTests.P256Uy);
        var data = "sample"u8.ToArray();
        var r = Convert.FromHexString(DerSignatureCanonicalityTests.P256SampleR);
        var s = Convert.FromHexString(DerSignatureCanonicalityTests.P256SampleS);
        (r[0] >= 0x80 && s[0] >= 0x80).Should().BeTrue("precondition: r and s each carry a sign byte in DER");

        const int FirstByteOfR = 4;
        byte[] published = [0x30, 0x46, 0x02, 0x21, 0x00, .. r, 0x02, 0x21, 0x00, .. s];
        byte[] signByteRemoved = [0x30, 0x45, 0x02, 0x20, .. r, 0x02, 0x21, 0x00, .. s];
        var otherR = (byte[])signByteRemoved.Clone();
        otherR[FirstByteOfR] &= 0x7F;

        crypto.Verify(KeyType.P256, publicKey, data, published, EcdsaSignatureFormat.Der)
            .Should().BeTrue("precondition: the published signature verifies");
        DefaultCryptoProvider.IsCanonicalDerEcdsaSignature(signByteRemoved).Should().BeFalse("precondition: B is not canonical");
        DefaultCryptoProvider.IsCanonicalDerEcdsaSignature(otherR).Should().BeTrue("precondition: C is canonical");
        crypto.Verify(KeyType.P256, publicKey, data, signByteRemoved, EcdsaSignatureFormat.Der)
            .Should().BeFalse("precondition: B, the published pair with r's sign byte removed, is refused");
        crypto.Verify(KeyType.P256, publicKey, data, otherR, EcdsaSignatureFormat.Der)
            .Should().BeFalse("precondition: C, a different r, does not verify");

        var buffer = (byte[])signByteRemoved.Clone();
        var forbidden = FirstForbiddenOutcome(buffer, otherR[FirstByteOfR], signByteRemoved[FirstByteOfR], () =>
            crypto.Verify(KeyType.P256, publicKey, data, buffer, EcdsaSignatureFormat.Der) ? "verified" : null,
            index: FirstByteOfR);

        forbidden.Should().BeNull("the encoding the check read must be the encoding the platform verifies");
    }

    [Fact]
    public void NormalizeToCompressed_Secp256k1PrefixChangingDuringCall_NeverRefusesTheCheckedPoint()
    {
        // 0x04 ‖ Gx ‖ Gy (Gy is even) is a valid point; 0x07 ‖ Gx ‖ Gy is a hybrid whose prefix
        // contradicts Y, which NBitcoin refuses. Seeing 0x07 the method returns the caller's array;
        // seeing 0x04 it compresses G. Only a check that saw 0x04 followed by a parse that read 0x07
        // can throw.
        var compressedG = Sec1HybridInputs.Compressed(KeyType.Secp256k1, oddY: false);
        var buffer = KeyType.Secp256k1.ToUncompressed(compressedG);
        YParity(buffer).Should().Be(0, "precondition: Gy is even, so 0x07 contradicts it");

        var forbidden = FirstForbiddenOutcome(buffer, 0x04, 0x07, () =>
        {
            try
            {
                var result = KeyType.Secp256k1.NormalizeToCompressed(buffer);
                return ReferenceEquals(result, buffer) || result.AsSpan().SequenceEqual(compressedG)
                    ? null
                    : $"unexpected result {Convert.ToHexString(result)}";
            }
            catch (ArgumentException ex)
            {
                return $"{ex.GetType().Name}: {ex.Message}";
            }
        });

        forbidden.Should().BeNull("the prefix that was checked must be the prefix that is parsed");
    }

    /// <summary>
    /// Runs <paramref name="call"/> repeatedly while a background thread toggles only
    /// <c>buffer[index]</c> (the prefix, byte 0, unless given) between
    /// <paramref name="checkedPrefix"/> and <paramref name="other"/>, and returns the first
    /// forbidden outcome <paramref name="call"/> describes, or <c>null</c> if none appears within
    /// <see cref="Budget"/>.
    /// </summary>
    private static string? FirstForbiddenOutcome(byte[] buffer, byte checkedPrefix, byte other, Func<string?> call, int index = 0)
    {
        var stop = 0;
        var writer = new Thread(() =>
        {
            while (Volatile.Read(ref stop) == 0)
            {
                buffer[index] = other;
                buffer[index] = checkedPrefix;
            }
        }) { IsBackground = true };
        writer.Start();

        string? forbidden = null;
        try
        {
            var elapsed = Stopwatch.StartNew();
            while (forbidden is null && elapsed.Elapsed < Budget)
            {
                for (var i = 0; i < 256 && forbidden is null; i++)
                    forbidden = call();
            }
        }
        finally
        {
            Volatile.Write(ref stop, 1);
            writer.Join(TimeSpan.FromSeconds(5)).Should().BeTrue("the writer thread stops");
        }

        return forbidden;
    }

    // The contractual refusal of these methods: exactly ArgumentException, naming publicKey (NFR-3).
    private static bool IsDocumentedRefusal(ArgumentException ex) =>
        ex.GetType() == typeof(ArgumentException) && ex.ParamName == "publicKey";

    private static int YParity(byte[] uncompressed) => uncompressed[^1] & 1;

    private static int JwkYParity(JsonWebKey jwk) => Multibase.Decode("u" + jwk.Y)[^1] & 1;
}

/// <summary>
/// Runs <see cref="Sec1PrefixChangingDuringCallTests"/> with no other test class in parallel, so
/// other tests do not compete with the writer thread and the call for the cores.
/// </summary>
[CollectionDefinition(nameof(Sec1PrefixChangingDuringCallTests), DisableParallelization = true)]
public class Sec1PrefixChangingDuringCallCollection;
