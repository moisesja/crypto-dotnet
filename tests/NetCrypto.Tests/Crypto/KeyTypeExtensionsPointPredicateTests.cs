using FluentAssertions;

namespace NetCrypto.Tests.Crypto;

public class KeyTypeExtensionsPointPredicateTests
{
    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.X25519)]
    public void IsValidEcPoint_OkpNull_ThrowsAndNonNullInputSkipsPointCheck(KeyType keyType)
    {
        FluentActions.Invoking(() => keyType.IsValidEcPoint(null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("rawKey");
        keyType.IsValidEcPoint([]).Should().BeTrue();
    }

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
