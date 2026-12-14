using FluentAssertions;
using NBitcoin.Secp256k1;

namespace NetCrypto.Tests.Crypto;

public class KeyTypeExtensionsPointPredicateTests
{
    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.X25519)]
    public void IsValidEcPoint_OkpNull_NamesRawKey(KeyType keyType)
    {
        FluentActions.Invoking(() => keyType.IsValidEcPoint(null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("rawKey");
    }

    [Theory]
    [InlineData(KeyType.Ed25519, 0, false)]
    [InlineData(KeyType.Ed25519, 31, false)]
    [InlineData(KeyType.Ed25519, 32, true)]
    [InlineData(KeyType.Ed25519, 33, false)]
    [InlineData(KeyType.X25519, 0, false)]
    [InlineData(KeyType.X25519, 31, false)]
    [InlineData(KeyType.X25519, 32, true)]
    [InlineData(KeyType.X25519, 33, false)]
    public void IsValidEcPoint_OkpEncodingLength_ReturnsExpectedResult(KeyType keyType, int length, bool expected)
        => keyType.IsValidEcPoint(new byte[length]).Should().Be(expected);

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    [InlineData(KeyType.Secp256k1)]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void IsValidEcPoint_EcAndBlsNull_ReturnsFalse(KeyType keyType)
        => keyType.IsValidEcPoint(null!).Should().BeFalse();

    // -------- SEC1 grammar: compressed or uncompressed, never hybrid (issue #138) --------

    [Theory]
    [MemberData(nameof(Sec1HybridInputs.EcTypesByYParity), MemberType = typeof(Sec1HybridInputs))]
    public void IsValidEcPoint_CompressedAndUncompressedPointOfEitherYParity_ReturnsTrue(KeyType keyType, bool oddY)
    {
        var compressed = Sec1HybridInputs.Compressed(keyType, oddY);
        var uncompressed = keyType.ToUncompressed(compressed);

        keyType.IsValidEcPoint(compressed).Should().BeTrue();
        keyType.IsValidEcPoint(uncompressed).Should().BeTrue();
    }

    [Theory]
    [MemberData(nameof(Sec1HybridInputs.EcTypesByHybridPrefix), MemberType = typeof(Sec1HybridInputs))]
    public void IsValidEcPoint_HybridEncodingWithMatchingYParity_ReturnsFalse(KeyType keyType, byte prefix)
    {
        var hybrid = Sec1HybridInputs.MatchingParityHybrid(keyType, prefix);

        keyType.IsValidEcPoint(hybrid).Should().BeFalse(
            "a SEC1 hybrid encoding (0x06/0x07 ‖ X ‖ Y) is outside the accepted grammar, even for a point on the curve");
    }

    [Theory]
    [MemberData(nameof(Sec1HybridInputs.EcTypesByHybridPrefix), MemberType = typeof(Sec1HybridInputs))]
    public void IsValidEcPoint_HybridEncodingWithWrongYParity_ReturnsFalse(KeyType keyType, byte prefix)
    {
        // This case proves nothing about the grammar gate on its own: NBitcoin refuses a secp256k1
        // hybrid whose prefix contradicts Y, and the NIST arms refuse every 0x06/0x07 prefix, so it
        // passes with or without the gate. The matching-parity theory above is the one that tests it.
        var uncompressed = keyType.ToUncompressed(Sec1HybridInputs.Compressed(keyType, oddY: prefix == 0x06));
        var hybrid = Sec1HybridInputs.WithPrefix(uncompressed, prefix);
        (hybrid[^1] & 1).Should().NotBe(prefix - 0x06, "precondition: the hybrid prefix contradicts Y's parity");
        if (keyType == KeyType.Secp256k1)
            ECPubKey.TryCreate(hybrid, null, out _, out _).Should().BeFalse("NBitcoin checks a hybrid prefix against Y");

        keyType.IsValidEcPoint(hybrid).Should().BeFalse();
    }

    // -------- SEC1 grammar: a prefix belongs to one length, and a length to the curve --------

    public static TheoryData<KeyType, bool, string> EcTypesByWrongShape
    {
        get
        {
            var data = new TheoryData<KeyType, bool, string>();
            foreach (var keyType in new[] { KeyType.P256, KeyType.P384, KeyType.P521, KeyType.Secp256k1 })
            {
                data.Add(keyType, false, "empty");
                foreach (var oddY in new[] { false, true })
                {
                    foreach (var shape in new[]
                             {
                                 "compressed + 1 trailing byte", "uncompressed + 1 trailing byte",
                                 "uncompressed - last byte", "0x02/0x03 on uncompressed bytes",
                                 "0x04 on compressed bytes",
                             })
                    {
                        data.Add(keyType, oddY, shape);
                    }
                }
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(EcTypesByWrongShape))]
    public void IsValidEcPoint_RealPointInAWrongShape_ReturnsFalse(KeyType keyType, bool oddY, string shape)
    {
        // Each input is a genuine point's compressed or uncompressed encoding with only its length or
        // its prefix/length pairing broken: the point itself is valid, and only the encoding's shape
        // is wrong.
        var compressed = Sec1HybridInputs.Compressed(keyType, oddY);
        var uncompressed = keyType.ToUncompressed(compressed);
        keyType.IsValidEcPoint(compressed).Should().BeTrue("precondition: the compressed form of the point is valid");
        keyType.IsValidEcPoint(uncompressed).Should().BeTrue("precondition: the uncompressed form of the point is valid");

        byte[] input = shape switch
        {
            "empty" => [],
            "compressed + 1 trailing byte" => [.. compressed, 0x00],
            "uncompressed + 1 trailing byte" => [.. uncompressed, 0x00],
            "uncompressed - last byte" => uncompressed[..^1],
            "0x02/0x03 on uncompressed bytes" => Sec1HybridInputs.WithPrefix(uncompressed, compressed[0]),
            "0x04 on compressed bytes" => [0x04, .. compressed.AsSpan(1)],
            _ => throw new ArgumentOutOfRangeException(nameof(shape)),
        };

        keyType.IsValidEcPoint(input).Should().BeFalse($"{shape} is not a SEC1 encoding of a {keyType} point");
    }
}
