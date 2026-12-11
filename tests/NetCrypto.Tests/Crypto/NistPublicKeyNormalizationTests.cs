using System.Security.Cryptography;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCid;
using NetCrypto.Tests.KeyStore;

namespace NetCrypto.Tests.Crypto;

public class NistPublicKeyNormalizationTests
{
    private readonly DefaultKeyGenerator _generator = new();

    [Theory]
    [InlineData(KeyType.P256, 32)]
    [InlineData(KeyType.P384, 48)]
    [InlineData(KeyType.P521, 66)]
    public void NormalizeToCompressed_RejectsInvalidUncompressedPoints(KeyType keyType, int width)
    {
        var invalidAffinePoint = new byte[1 + 2 * width];
        invalidAffinePoint[0] = 0x04;
        invalidAffinePoint[width] = 1;
        invalidAffinePoint[^1] = 1;

        var outOfRangeX = (byte[])invalidAffinePoint.Clone();
        outOfRangeX.AsSpan(1, width).Fill(0xff);

        foreach (var invalid in new byte[][] { invalidAffinePoint, outOfRangeX, [0x04, .. new byte[2 * width]], [0x00] })
        {
            FluentActions.Invoking(() => keyType.NormalizeToCompressed(invalid))
                .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        }
    }

    [Theory]
    [InlineData(KeyType.P256, 32)]
    [InlineData(KeyType.P384, 48)]
    [InlineData(KeyType.P521, 66)]
    public void NormalizeToCompressed_PreservesEncodingDispatch(KeyType keyType, int width)
    {
        FluentActions.Invoking(() => keyType.NormalizeToCompressed(null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("publicKey");

        using var pair = _generator.Generate(keyType);
        var compressed = pair.PublicKey;
        keyType.NormalizeToCompressed(compressed).Should().BeSameAs(compressed);

        byte[] wrongLength = [0x04, 0x01];
        keyType.NormalizeToCompressed(wrongLength).Should().BeSameAs(wrongLength);

        var wrongPrefix = new byte[1 + 2 * width];
        wrongPrefix[0] = 0x05;
        keyType.NormalizeToCompressed(wrongPrefix).Should().BeSameAs(wrongPrefix);
    }

    [Theory]
    [InlineData(KeyType.P256, 32, "P-256")]
    [InlineData(KeyType.P384, 48, "P-384")]
    [InlineData(KeyType.P521, 66, "P-521")]
    public void JwkConversion_ValidatesBothCoordinates(KeyType keyType, int width, string curve)
    {
        using var pair = _generator.Generate(keyType);
        var uncompressed = keyType.ToUncompressed(pair.PublicKey);
        var jwk = JwkConverter.ToPublicJwk(keyType, uncompressed);
        var imported = JwkConverter.ExtractPublicKey(jwk);
        imported.KeyType.Should().Be(keyType);
        imported.PublicKey.Should().Equal(pair.PublicKey);

        var wrongCoordinate = new byte[width];
        wrongCoordinate.AsSpan().Fill(0xff);
        var encoded = Base64Url.Encode(wrongCoordinate);
        var invalidX = new JsonWebKey { Kty = "EC", Crv = curve, X = encoded, Y = jwk.Y };
        var invalidY = new JsonWebKey { Kty = "EC", Crv = curve, X = jwk.X, Y = encoded };
        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(invalidX))
            .Should().ThrowExactly<CryptographicException>();
        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(invalidY))
            .Should().ThrowExactly<CryptographicException>();

        wrongCoordinate.CopyTo(uncompressed, 1);
        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(keyType, uncompressed))
            .Should().ThrowExactly<CryptographicException>();
    }

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    public void PublicKeyImport_DecodedMultikeyStillRequiresCompressedSec1(KeyType keyType)
    {
        using var pair = _generator.Generate(keyType);
        var uncompressed = keyType.ToUncompressed(pair.PublicKey);
        var encoded = Multibase.Encode(Multicodec.Prefix(keyType.GetMulticodec(), uncompressed),
            MultibaseEncoding.Base58Btc);
        var (codec, rawKey) = Multicodec.Decode(Multibase.Decode(encoded));
        var decodedKeyType = KeyTypeExtensions.FromMulticodec(codec);
        decodedKeyType.Should().Be(keyType);
        rawKey.Should().Equal(uncompressed);

        FluentActions.Invoking(() => _generator.FromPublicKey(decodedKeyType, rawKey))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        _generator.FromPublicKey(decodedKeyType, decodedKeyType.NormalizeToCompressed(rawKey)).PublicKey
            .Should().Equal(pair.PublicKey);
    }

    [Theory]
    [InlineData(KeyType.P256, 32)]
    [InlineData(KeyType.P384, 48)]
    [InlineData(KeyType.P521, 66)]
    public async Task KeyStoreImport_TransferFactoriesRequireCompressedSec1(KeyType keyType, int width)
    {
        using var pair = _generator.Generate(keyType);
        var uncompressed = keyType.ToUncompressed(pair.PublicKey);
        using var uncompressedPair = new KeyPair { KeyType = keyType, PublicKey = uncompressed, PrivateKey = new byte[width] };

        FluentActions.Invoking(() => TransferableKeyMaterial.FromKeyPair(uncompressedPair))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        FluentActions.Invoking(() => TransferableKeyMaterial.FromRawKey(keyType, uncompressed, new byte[width]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");

        using var store = CapableStoreTestSupport.NewStore();
        using var material = TransferableKeyMaterial.FromKeyPair(pair);
        var request = new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "key", material);
        var imported = await store.ImportAsync(request);
        imported.Info.PublicKey.Should().Equal(pair.PublicKey);
    }
}
