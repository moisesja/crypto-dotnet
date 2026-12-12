using FluentAssertions;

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
}
