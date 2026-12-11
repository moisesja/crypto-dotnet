using System.Reflection;
using System.Reflection.Emit;
using System.Security.Cryptography;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCid;
using NetCrypto.Tests.KeyStore;
using NetCrypto.Tests.NonFunctional;

namespace NetCrypto.Tests.Crypto;

public class NistPublicKeyNormalizationTests
{
    private readonly DefaultKeyGenerator _generator = new();

    // Pin the direct call chain without depending on instruction offsets or local variables.
    [Theory]
    [InlineData(nameof(KeyTypeExtensions.NormalizeToCompressed), typeof(KeyTypeExtensions), "NormalizeNistPoint")]
    [InlineData("NormalizeNistPoint", typeof(KeyTypeExtensions), "EnsureValidUncompressedNistPoint")]
    [InlineData("EnsureValidUncompressedNistPoint", typeof(EcPointValidator), nameof(EcPointValidator.EnsureOnCurve))]
    public void NistNormalization_CallsTheFullCoordinateValidator(string callerName, Type calleeType, string calleeName)
    {
        var caller = typeof(KeyTypeExtensions).GetMethod(
            callerName, BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static);
        caller.Should().NotBeNull();
        RandomSourceWiringTests.Instructions(caller!).Should().Contain(instruction =>
            instruction.OpCode == OpCodes.Call
            && instruction.Member != null
            && instruction.Member.DeclaringType == calleeType
            && instruction.Member.Name == calleeName);
    }

    // NIST SP 800-186 §§3.2.1.3–3.2.1.5, affine base points with fixed-width SEC1 coordinates.
    [Theory]
    [InlineData(KeyType.P256, "03",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")]
    [InlineData(KeyType.P384, "03",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")]
    [InlineData(KeyType.P521, "02",
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de" +
        "3348b3c1856a429bf97e7e31c2e5bd66",
        "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761" +
        "353c7086a272c24088be94769fd16650")]
    public void PublishedNistBasePoint_ConvertsBetweenSec1Forms(KeyType keyType, string prefix, string x, string y)
    {
        var uncompressed = Convert.FromHexString("04" + x + y);
        var compressed = Convert.FromHexString(prefix + x);

        keyType.NormalizeToCompressed(uncompressed).Should().Equal(compressed);
        keyType.ToUncompressed(compressed).Should().Equal(uncompressed);
    }

    public static TheoryData<KeyType, string, byte[], string> InvalidUncompressedPoints()
    {
        var cases = new TheoryData<KeyType, string, byte[], string>();
        foreach (var (keyType, width) in new[] { (KeyType.P256, 32), (KeyType.P384, 48), (KeyType.P521, 66) })
        {
            // With the parameters in NIST SP 800-186, 7^3 - 3*7 + b is a quadratic
            // non-residue on each curve. X = 7 has no corresponding affine point.
            var noCurveSolution = new byte[1 + 2 * width];
            noCurveSolution[0] = 0x04;
            noCurveSolution[width] = 7;
            noCurveSolution[^1] = 1;

            var outOfRangeX = (byte[])noCurveSolution.Clone();
            outOfRangeX.AsSpan(1, width).Fill(0xff);
            var outOfRangeY = (byte[])noCurveSolution.Clone();
            outOfRangeY.AsSpan(1 + width, width).Fill(0xff);

            cases.Add(keyType, "curve equation", noCurveSolution, "*not on the stated curve*");
            cases.Add(keyType, "X range", outOfRangeX, "*coordinate is out of range*");
            cases.Add(keyType, "Y range", outOfRangeY, "*coordinate is out of range*");
            cases.Add(keyType, "zero coordinates", [0x04, .. new byte[2 * width]], "*identity*");
        }

        return cases;
    }

    [Theory]
    [MemberData(nameof(InvalidUncompressedPoints))]
    public void NormalizeToCompressed_RejectsInvalidUncompressedPoints(
        KeyType keyType, string failure, byte[] invalid, string diagnostic)
    {
        var result = FluentActions.Invoking(() => keyType.NormalizeToCompressed(invalid))
            .Should().ThrowExactly<ArgumentException>(failure).WithParameterName("publicKey").Which;
        result.InnerException.Should().BeOfType<CryptographicException>().Which.Message.Should().Match(diagnostic);
    }

    [Theory]
    [MemberData(nameof(InvalidUncompressedPoints))]
    public void ToUncompressed_RejectsInvalidUncompressedPoints(
        KeyType keyType, string failure, byte[] invalid, string diagnostic)
    {
        var result = FluentActions.Invoking(() => keyType.ToUncompressed(invalid))
            .Should().ThrowExactly<ArgumentException>(failure).WithParameterName("publicKey").Which;
        result.InnerException.Should().BeOfType<CryptographicException>().Which.Message.Should().Match(diagnostic);
    }

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    [InlineData(KeyType.Secp256k1)]
    public void InfinityEncoding_IsPassedThroughByNormalizationAndRejectedByStrictImports(KeyType keyType)
    {
        byte[] infinity = [0x00];
        keyType.NormalizeToCompressed(infinity).Should().BeSameAs(infinity);
        FluentActions.Invoking(() => keyType.ToUncompressed(infinity))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        FluentActions.Invoking(() => _generator.FromPublicKey(keyType, infinity))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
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

        byte[] empty = [];
        keyType.NormalizeToCompressed(empty).Should().BeSameAs(empty);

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
    public void JwkConversion_RejectsCoordinatesOutsideTheField(KeyType keyType, int width, string curve)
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
        var noCurveSolution = new byte[width];
        noCurveSolution[^1] = 7;
        var invalidX = new JsonWebKey { Kty = "EC", Crv = curve, X = encoded, Y = Base64Url.Encode(new byte[width]) };
        var invalidY = new JsonWebKey { Kty = "EC", Crv = curve, X = Base64Url.Encode(noCurveSolution), Y = encoded };
        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(invalidX))
            .Should().ThrowExactly<CryptographicException>().WithMessage("*coordinate is out of range*");
        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(invalidY))
            .Should().ThrowExactly<CryptographicException>().WithMessage("*coordinate is out of range*");

        wrongCoordinate.CopyTo(uncompressed, 1);
        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(keyType, uncompressed))
            .Should().ThrowExactly<CryptographicException>().WithMessage("*coordinate is out of range*");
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
