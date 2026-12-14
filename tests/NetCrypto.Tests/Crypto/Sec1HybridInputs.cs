using FluentAssertions;
using NBitcoin.Secp256k1;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Deterministic SEC1 inputs for the hybrid-encoding tests (issue #138). A curve's published
/// generator X is the X of two points on the curve. The compressed prefix selects the point with
/// even Y (<c>0x02</c>) or odd Y (<c>0x03</c>), so no row depends on a random key's parity.
/// </summary>
internal static class Sec1HybridInputs
{
    public static TheoryData<KeyType, bool> EcTypesByYParity => new()
    {
        { KeyType.P256, false }, { KeyType.P256, true },
        { KeyType.P384, false }, { KeyType.P384, true },
        { KeyType.P521, false }, { KeyType.P521, true },
        { KeyType.Secp256k1, false }, { KeyType.Secp256k1, true },
    };

    public static TheoryData<KeyType, byte> EcTypesByHybridPrefix => new()
    {
        { KeyType.P256, 0x06 }, { KeyType.P256, 0x07 },
        { KeyType.P384, 0x06 }, { KeyType.P384, 0x07 },
        { KeyType.P521, 0x06 }, { KeyType.P521, 0x07 },
        { KeyType.Secp256k1, 0x06 }, { KeyType.Secp256k1, 0x07 },
    };

    /// <summary>The compressed SEC1 point with the curve generator's X and the given Y parity.</summary>
    public static byte[] Compressed(KeyType keyType, bool oddY) =>
        Convert.FromHexString((oddY ? "03" : "02") + keyType switch
        {
            // Gx from SEC 2 v2 §2.4.1.
            KeyType.Secp256k1 => "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798",
            // Gx from NIST SP 800-186 §§3.2.1.3–3.2.1.5.
            KeyType.P256 => "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
            KeyType.P384 => "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38" +
                            "5502F25DBF55296C3A545E3872760AB7",
            KeyType.P521 => "00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3D" +
                            "BAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66",
            _ => throw new ArgumentOutOfRangeException(nameof(keyType)),
        });

    /// <summary>A copy of an uncompressed SEC1 point with its <c>0x04</c> prefix replaced.</summary>
    public static byte[] WithPrefix(byte[] uncompressed, byte prefix)
    {
        var encoding = (byte[])uncompressed.Clone();
        encoding[0] = prefix;
        return encoding;
    }

    /// <summary>
    /// The hybrid encoding <paramref name="prefix"/> ‖ X ‖ Y of the point whose Y parity the prefix
    /// states: even for <c>0x06</c>, odd for <c>0x07</c>. Before returning, it asserts that the bytes
    /// pass every check except the encoding grammar, so a test that sees them refused has tested the
    /// grammar: the compressed and uncompressed forms of the same point are valid, the prefix parity
    /// matches Y, and for secp256k1 NBitcoin's own parser accepts the hybrid bytes.
    /// </summary>
    public static byte[] MatchingParityHybrid(KeyType keyType, byte prefix)
    {
        var compressed = Compressed(keyType, oddY: prefix == 0x07);
        var uncompressed = keyType.ToUncompressed(compressed);
        var hybrid = WithPrefix(uncompressed, prefix);

        keyType.IsValidEcPoint(compressed).Should().BeTrue("precondition: the compressed form of the point is valid");
        keyType.IsValidEcPoint(uncompressed).Should().BeTrue("precondition: the uncompressed form of the point is valid");
        (hybrid[^1] & 1).Should().Be(prefix - 0x06, "precondition: the hybrid prefix states Y's parity");
        if (keyType == KeyType.Secp256k1)
        {
            ECPubKey.TryCreate(hybrid, null, out _, out _).Should().BeTrue(
                "precondition: NBitcoin accepts these hybrid bytes, so only NetCrypto's grammar gate can refuse them");
        }

        return hybrid;
    }
}
