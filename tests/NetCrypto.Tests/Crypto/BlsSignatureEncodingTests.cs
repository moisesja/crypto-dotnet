using FluentAssertions;
using Bls = Nethermind.Crypto.Bls;

namespace NetCrypto.Tests.Crypto;

public class BlsSignatureEncodingTests
{
    [Theory]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void Verify_AcceptsOnlyTheCompressedKeyAndSignature(KeyType type)
    {
        using var pair = new DefaultKeyGenerator().Generate(type);
        var crypto = new DefaultCryptoProvider();
        byte[] data = "encoding check"u8.ToArray();
        var signature = pair.WithPrivateKey(key => crypto.Sign(type, key, data));
        var key = pair.PublicKey;
        var fullKey = Uncompressed(key);
        var fullSignature = Uncompressed(signature);

        crypto.Verify(type, key, data, signature).Should().BeTrue();
        crypto.Verify(type, fullKey, data, signature).Should().BeFalse();
        crypto.Verify(type, key, data, fullSignature).Should().BeFalse();
        crypto.Verify(type, fullKey, data, fullSignature).Should().BeFalse();
    }

    private static byte[] Uncompressed(byte[] point)
    {
        if (point.Length == 48)
        {
            var g1 = new Bls.P1Affine();
            g1.Decode(point);
            return g1.Serialize();
        }

        var g2 = new Bls.P2Affine();
        g2.Decode(point);
        return g2.Serialize();
    }
}
