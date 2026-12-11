using FluentAssertions;
using Microsoft.IdentityModel.Tokens;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// Issue #113 (NFR-3): a public method that rejects a key type it cannot use, a JWK <c>kty</c> or
/// <c>crv</c> it does not support, an unknown multicodec, or a secp256k1 point that is not on the
/// curve throws an <see cref="ArgumentException"/> naming the public parameter that carries the
/// value. Each of these used to build the exception without a parameter name, so
/// <see cref="ArgumentException.ParamName"/> was <c>null</c>. Every test calls the public method;
/// none passes a helper the name it asserts.
/// </summary>
public class UnsupportedInputParameterNameTests
{
    private static readonly DefaultCryptoProvider Crypto = new();
    private static readonly DefaultKeyGenerator Generator = new();
    private static readonly byte[] Data = "payload"u8.ToArray();

    // Non-zero, so no row depends on a zero buffer taking some other path.
    private static byte[] Key32() => Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    // ── ICryptoProvider: a key type that cannot sign or verify ──

    [Theory]
    [InlineData(KeyType.X25519)]
    [InlineData((KeyType)8)]
    [InlineData((KeyType)(-1))]
    [InlineData((KeyType)int.MaxValue)]
    public void Sign_KeyTypeThatCannotSign_NamesKeyType_InBothOverloads(KeyType keyType)
    {
        FluentActions.Invoking(() => Crypto.Sign(keyType, Key32(), Data))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
        FluentActions.Invoking(() => Crypto.Sign(keyType, Key32(), Data, EcdsaSignatureFormat.Der))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
        FluentActions.Invoking(() => Crypto.Sign(keyType, Key32(), Data, EcdsaSignatureFormat.IeeeP1363))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
    }

    [Theory]
    [InlineData(KeyType.X25519)]
    [InlineData((KeyType)8)]
    [InlineData((KeyType)(-1))]
    [InlineData((KeyType)int.MaxValue)]
    public void Verify_KeyTypeThatCannotVerify_NamesKeyType_InBothOverloads(KeyType keyType)
    {
        FluentActions.Invoking(() => Crypto.Verify(keyType, Key32(), Data, new byte[64]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
        FluentActions.Invoking(() => Crypto.Verify(keyType, Key32(), Data, new byte[64], EcdsaSignatureFormat.Der))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
        FluentActions.Invoking(() => Crypto.Verify(keyType, Key32(), Data, new byte[64], EcdsaSignatureFormat.IeeeP1363))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
    }

    [Theory]
    [InlineData(KeyType.X25519)]
    [InlineData((KeyType)8)]
    public void SignAndVerify_KeyTypeAndFormatBothInvalid_NameFormat(KeyType keyType)
    {
        // The documented precedence: the format is checked before the key type.
        FluentActions.Invoking(() => Crypto.Sign(keyType, Key32(), Data, (EcdsaSignatureFormat)9))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("format");
        FluentActions.Invoking(() => Crypto.Verify(keyType, Key32(), Data, new byte[64], (EcdsaSignatureFormat)9))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("format");
    }

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.P256)]
    public void SignAndVerify_KeyAndFormatBothInvalid_NameFormat(KeyType keyType)
    {
        // The format is also checked before the key bytes: a 1-byte key is wrong for every type.
        FluentActions.Invoking(() => Crypto.Sign(keyType, new byte[] { 1 }, Data, (EcdsaSignatureFormat)9))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("format");
        FluentActions.Invoking(() => Crypto.Verify(keyType, new byte[] { 1 }, Data, new byte[64], (EcdsaSignatureFormat)9))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("format");
    }

    [Theory]
    [InlineData(KeyType.Ed25519, 1, 0x01)]
    [InlineData(KeyType.P256, 1, 0x02)]
    [InlineData(KeyType.P384, 1, 0x02)]
    [InlineData(KeyType.P521, 1, 0x02)]
    [InlineData(KeyType.P256, 33, 0x05)]   // the compressed length with a prefix SEC1 does not define
    [InlineData(KeyType.P384, 49, 0x04)]   // the uncompressed prefix at the compressed length
    [InlineData(KeyType.P521, 133, 0x06)]  // hybrid
    public void Verify_PublicKeyOfAWrongLengthOrPrefix_NamesPublicKey(KeyType keyType, int length, byte prefix)
    {
        // The ICryptoProvider.Verify documentation's other ArgumentException.
        var publicKey = Key32().Concat(Key32()).Concat(Key32()).Concat(Key32()).Concat(Key32()).Take(length).ToArray();
        publicKey[0] = prefix;

        FluentActions.Invoking(() => Crypto.Verify(keyType, publicKey, Data, new byte[64]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
    }

    [Fact]
    public void FromPrivateKey_UndefinedKeyTypeAndAWrongLengthKey_NamesKeyType()
    {
        // IKeyGenerator.FromPrivateKey documents keyType when both arguments are at fault.
        FluentActions.Invoking(() => Generator.FromPrivateKey((KeyType)8, new byte[] { 1 }))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
    }

    // ── KeyPairSigner: a pair of the right raw length reaches the provider's Sign ──
    // (A pair of the wrong length is refused by the signer's own length check before the provider
    // runs; CapableKeyStoreHardeningTests.MalformedSigningPair_PreservesUnsupportedAlgorithmDiagnostic
    // covers that route.)

    [Theory]
    [InlineData(KeyType.X25519)]
    [InlineData((KeyType)8)]
    [InlineData((KeyType)(-1))]
    public async Task KeyPairSigner_KeyTypeThatCannotSign_NamesKeyType_TheKeyPairs(KeyType keyType)
    {
        using var pair = new KeyPair { KeyType = keyType, PrivateKey = Key32(), PublicKey = Key32() };
        using var signer = new KeyPairSigner(pair, Crypto, ownsKeyPair: false);

        var sign = () => signer.SignAsync(Data);

        (await sign.Should().ThrowExactlyAsync<ArgumentException>()).WithParameterName("keyType");
    }

    // ── DefaultKeyGenerator: an undefined key type ──

    [Theory]
    [InlineData((KeyType)8)]
    [InlineData((KeyType)(-1))]
    [InlineData((KeyType)int.MaxValue)]
    public void Generate_And_FromPrivateKey_UndefinedKeyType_NameKeyType(KeyType keyType)
    {
        FluentActions.Invoking(() => Generator.Generate(keyType))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
        FluentActions.Invoking(() => Generator.FromPrivateKey(keyType, Key32()))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
    }

    // ── JwkConverter: an undefined key type ──

    [Theory]
    [InlineData((KeyType)8)]
    [InlineData((KeyType)(-1))]
    public void ToPublicJwk_FromRawKey_UndefinedKeyType_NamesKeyType(KeyType keyType)
    {
        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(keyType, Key32()))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
    }

    public static TheoryData<string> KeyPairJwkPaths() => new()
    {
        "JwkConverter.ToPublicJwk(KeyPair)",
        "JwkConverter.ToPrivateJwk(KeyPair)",
        "KeyPair.ToPublicJwk()",
        "KeyPair.ToPrivateJwk()",
    };

    private static JsonWebKey ConvertThrough(string path, KeyPair pair) => path switch
    {
        "JwkConverter.ToPublicJwk(KeyPair)" => JwkConverter.ToPublicJwk(pair),
        "JwkConverter.ToPrivateJwk(KeyPair)" => JwkConverter.ToPrivateJwk(pair),
        "KeyPair.ToPublicJwk()" => pair.ToPublicJwk(),
        "KeyPair.ToPrivateJwk()" => pair.ToPrivateJwk(),
        _ => throw new InvalidOperationException(path),
    };

    [Theory]
    [MemberData(nameof(KeyPairJwkPaths))]
    public void KeyPairJwkPaths_UndefinedKeyType_NameKeyType_ThePairs(string path)
    {
        // These four name the component at fault, not the containing pair, as
        // TransferableKeyMaterial.FromKeyPair documents: keyType here, publicKey for the pair's
        // public half below.
        using var pair = new KeyPair { KeyType = (KeyType)8, PrivateKey = Key32(), PublicKey = Key32() };

        FluentActions.Invoking(() => ConvertThrough(path, pair))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
    }

    [Theory]
    [MemberData(nameof(KeyPairJwkPaths))]
    public void KeyPairJwkPaths_DisposedPair_UndefinedKeyTypeIsReportedFirst_OtherwiseDisposal(string path)
    {
        // The documented order: the key type stays readable after disposal and is checked first.
        var undefined = new KeyPair { KeyType = (KeyType)8, PrivateKey = Key32(), PublicKey = Key32() };
        undefined.Dispose();
        var defined = Generator.Generate(KeyType.Secp256k1);
        defined.Dispose();

        FluentActions.Invoking(() => ConvertThrough(path, undefined))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
        FluentActions.Invoking(() => ConvertThrough(path, defined))
            .Should().ThrowExactly<ObjectDisposedException>();
    }

    // ── JwkConverter: a compressed secp256k1 point that is not on the curve ──

    // 0x02 ‖ x with x = 5: x³ + 7 has no square root modulo p, so no point has this x.
    private static byte[] OffCurveCompressedSecp256k1()
    {
        var point = new byte[33];
        point[0] = 0x02;
        point[32] = 5;
        return point;
    }

    [Fact]
    public void ToPublicJwk_FromRawKey_OffCurveCompressedSecp256k1_NamesPublicKey()
    {
        var point = OffCurveCompressedSecp256k1();
        KeyType.Secp256k1.IsValidEcPoint(point).Should().BeFalse("the input must be well-formed but off the curve");

        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(KeyType.Secp256k1, point))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
    }

    [Theory]
    [MemberData(nameof(KeyPairJwkPaths))]
    public void KeyPairJwkPaths_OffCurveCompressedSecp256k1_NamePublicKey_ThePairs(string path)
    {
        // The name the same method's wrong-length check already reports for the pair's public half.
        using var pair = new KeyPair
        {
            KeyType = KeyType.Secp256k1, PrivateKey = Key32(), PublicKey = OffCurveCompressedSecp256k1(),
        };

        FluentActions.Invoking(() => ConvertThrough(path, pair))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
    }

    [Fact]
    public void ToPublicJwk_FromRawKey_OtherOffCurvePoints_AreCryptographicExceptions_AsDocumented()
    {
        // The documented boundary of the ArgumentException above: the other off-curve shapes keep
        // their CryptographicException (unchanged by #113).
        // A fixed vector, not a search through IsValidEcPoint (which shares DecompressEcPoint with
        // the converter under test): x = 1 on P-256, where x³ − 3x + b is a quadratic non-residue,
        // so no point has this x. The same vector as ReviewRegressionTests'
        // FromPublicKey_OffCurveCompressedPoint_ThrowsArgumentException.
        var compressedP256 = new byte[33];
        compressedP256[0] = 0x02;
        compressedP256[32] = 0x01;
        var uncompressed = new byte[65];
        uncompressed[0] = 0x04;
        uncompressed[32] = 5;
        uncompressed[64] = 7;

        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(KeyType.P256, compressedP256))
            .Should().ThrowExactly<System.Security.Cryptography.CryptographicException>();
        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(KeyType.P256, uncompressed))
            .Should().ThrowExactly<System.Security.Cryptography.CryptographicException>();
        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(KeyType.Secp256k1, uncompressed))
            .Should().ThrowExactly<System.Security.Cryptography.CryptographicException>();

        // All-zero coordinates and an off-curve point on the larger curves. Both are off the curve
        // (b ≠ 0), so these rows show the exception type only; the identity check itself is pinned
        // by EcPointValidatorTests.ExtractPublicKey_IdentityJwk_Throws.
        foreach (var (keyType, coordinate) in new[] { (KeyType.P256, 32), (KeyType.P384, 48), (KeyType.P521, 66) })
        {
            var identity = new byte[1 + 2 * coordinate];
            identity[0] = 0x04;
            var offCurve = (byte[])identity.Clone();
            offCurve[coordinate] = 5;
            offCurve[2 * coordinate] = 7;

            FluentActions.Invoking(() => JwkConverter.ToPublicJwk(keyType, identity))
                .Should().ThrowExactly<System.Security.Cryptography.CryptographicException>(keyType.ToString());
            FluentActions.Invoking(() => JwkConverter.ToPublicJwk(keyType, offCurve))
                .Should().ThrowExactly<System.Security.Cryptography.CryptographicException>(keyType.ToString());
        }
    }

    // ── JwkConverter.ExtractPublicKey: an unsupported kty or crv ──

    [Theory]
    [InlineData("RSA", null)]
    [InlineData("oct", null)]
    [InlineData(null, null)]
    [InlineData("ec", "P-256")]       // kty is case-sensitive
    [InlineData("okp", "Ed25519")]
    [InlineData("OKP", "X448")]
    [InlineData("OKP", "ed25519")]    // crv is case-sensitive
    [InlineData("OKP", null)]
    [InlineData("EC", "P-192")]
    [InlineData("EC", "Ed25519")]     // an OKP curve under EC
    [InlineData("EC", null)]
    public void ExtractPublicKey_UnsupportedKtyOrCrv_NamesJwk(string? kty, string? crv)
    {
        // Well-formed coordinates, so the key type or curve is the only thing wrong.
        var jwk = new JsonWebKey { Kty = kty, Crv = crv, X = Base64Url.Encode(Key32()), Y = Base64Url.Encode(Key32()) };

        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk");
    }

    // ── KeyTypeExtensions ──

    [Theory]
    [InlineData(0UL)]
    [InlineData(0x12UL)]              // sha2-256: a real multicodec, but not a key type
    [InlineData(0xFFFFUL)]
    [InlineData(ulong.MaxValue)]
    public void FromMulticodec_UnknownCodec_NamesCodec(ulong codec)
    {
        FluentActions.Invoking(() => KeyTypeExtensions.FromMulticodec(codec))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("codec");
    }

    [Theory]
    [InlineData(5, 7)]       // x in range, but (x, y) does not satisfy y² = x³ + 7
    [InlineData(0xFF, 1)]    // x = 2²⁵⁶ − 1, at or above the field prime
    public void NormalizeToCompressed_UncompressedSecp256k1NotOnTheCurve_NamesPublicKey(byte xFill, byte yLast)
    {
        var point = new byte[65];
        point[0] = 0x04;
        if (xFill == 0xFF)
            point.AsSpan(1, 32).Fill(0xFF);
        else
            point[32] = xFill;
        point[64] = yLast;

        FluentActions.Invoking(() => KeyType.Secp256k1.NormalizeToCompressed(point))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
    }
}
