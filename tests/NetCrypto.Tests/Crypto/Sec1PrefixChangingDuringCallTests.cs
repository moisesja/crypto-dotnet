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
    /// <c>buffer[0]</c> between <paramref name="checkedPrefix"/> and <paramref name="other"/>, and
    /// returns the first forbidden outcome <paramref name="call"/> describes, or <c>null</c> if none
    /// appears within <see cref="Budget"/>.
    /// </summary>
    private static string? FirstForbiddenOutcome(byte[] buffer, byte checkedPrefix, byte other, Func<string?> call)
    {
        var stop = 0;
        var writer = new Thread(() =>
        {
            while (Volatile.Read(ref stop) == 0)
            {
                buffer[0] = other;
                buffer[0] = checkedPrefix;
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
