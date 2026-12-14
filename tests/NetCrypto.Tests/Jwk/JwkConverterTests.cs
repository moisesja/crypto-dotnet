using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Reflection;
using System.Security.Cryptography;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCrypto;
using NetCrypto.Tests.NonFunctional;

namespace NetCrypto.Tests.Jwk;

public class JwkConverterTests
{
    private readonly DefaultKeyGenerator _keyGen = new();

    [Theory]
    [InlineData(KeyType.Ed25519, 0)]
    [InlineData(KeyType.Ed25519, 31)]
    [InlineData(KeyType.Ed25519, 33)]
    [InlineData(KeyType.X25519, 0)]
    [InlineData(KeyType.X25519, 31)]
    [InlineData(KeyType.X25519, 33)]
    [InlineData(KeyType.Bls12381G1, 0)]
    [InlineData(KeyType.Bls12381G1, 47)]
    [InlineData(KeyType.Bls12381G1, 49)]
    [InlineData(KeyType.Bls12381G2, 0)]
    [InlineData(KeyType.Bls12381G2, 95)]
    [InlineData(KeyType.Bls12381G2, 97)]
    public void ToPublicJwk_OkpWrongLength_NamesPublicKey(KeyType keyType, int length)
    {
        using var pair = new KeyPair
        {
            KeyType = keyType,
            PrivateKey = new byte[32],
            PublicKey = new byte[length],
        };

        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(keyType, pair.PublicKey))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        FluentActions.Invoking(() => JwkConverter.ToPublicJwk(pair))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
        FluentActions.Invoking(() => JwkConverter.ToPrivateJwk(pair))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
    }

    [Theory]
    [InlineData("Ed25519", 0)]
    [InlineData("Ed25519", 31)]
    [InlineData("Ed25519", 33)]
    [InlineData("X25519", 0)]
    [InlineData("X25519", 31)]
    [InlineData("X25519", 33)]
    public void ExtractPublicKey_OkpWrongLength_NamesJwk(string curve, int length)
    {
        var coordinate = Base64Url.Encode(Enumerable.Repeat((byte)0x2a, length).ToArray());
        var jwk = new JsonWebKey { Kty = "OKP", Crv = curve, X = coordinate };

        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk");
    }

    [Theory]
    [InlineData("Ed25519")]
    [InlineData("X25519")]
    public void ExtractPublicKey_OkpMissingCoordinate_NamesJwk(string curve)
    {
        var jwk = new JsonWebKey { Kty = "OKP", Crv = curve };

        // The message tells "missing" from the length check's refusal of an empty x.
        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk")
            .WithMessage("*missing the required 'x' coordinate*");
    }

    [Theory]
    [InlineData("Ed25519")]
    [InlineData("X25519")]
    public void ExtractPublicKey_OkpStandardBase64AtTheExpectedLength_NamesJwk(string curve)
    {
        var bytes = Enumerable.Repeat((byte)0xfb, 32).ToArray();
        var coordinate = Convert.ToBase64String(bytes).TrimEnd('=');
        coordinate.Should().Contain("+");
        var jwk = new JsonWebKey { Kty = "OKP", Crv = curve, X = coordinate };

        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk");
    }

    [Fact]
    public void ToPublicJwk_Ed25519_ProducesCorrectFormat()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        jwk.Kty.Should().Be("OKP");
        jwk.Crv.Should().Be("Ed25519");
        jwk.X.Should().NotBeNullOrEmpty();
        jwk.D.Should().BeNull();
    }

    [Fact]
    public void ToPublicJwk_X25519_ProducesCorrectFormat()
    {
        var keyPair = _keyGen.Generate(KeyType.X25519);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        jwk.Kty.Should().Be("OKP");
        jwk.Crv.Should().Be("X25519");
        jwk.X.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public void ToPublicJwk_P256_ProducesCorrectFormat()
    {
        var keyPair = _keyGen.Generate(KeyType.P256);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        jwk.Kty.Should().Be("EC");
        jwk.Crv.Should().Be("P-256");
        jwk.X.Should().NotBeNullOrEmpty();
        jwk.Y.Should().NotBeNullOrEmpty();
        jwk.D.Should().BeNull();
    }

    [Fact]
    public void ToPublicJwk_P384_ProducesCorrectFormat()
    {
        var keyPair = _keyGen.Generate(KeyType.P384);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        jwk.Kty.Should().Be("EC");
        jwk.Crv.Should().Be("P-384");
        jwk.X.Should().NotBeNullOrEmpty();
        jwk.Y.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public void ToPublicJwk_P521_ProducesCorrectFormat()
    {
        var keyPair = _keyGen.Generate(KeyType.P521);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        jwk.Kty.Should().Be("EC");
        jwk.Crv.Should().Be("P-521"); // RFC 7518 §6.2.1.1 — exact case-sensitive name
        jwk.X.Should().NotBeNullOrEmpty();
        jwk.Y.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public void ToPublicJwk_Secp256k1_ProducesCorrectFormat()
    {
        var keyPair = _keyGen.Generate(KeyType.Secp256k1);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        jwk.Kty.Should().Be("EC");
        jwk.Crv.Should().Be("secp256k1");
        jwk.X.Should().NotBeNullOrEmpty();
        jwk.Y.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public void ToPrivateJwk_IncludesDParameter()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var jwk = JwkConverter.ToPrivateJwk(keyPair);

        jwk.Kty.Should().Be("OKP");
        jwk.D.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public void ExtractPublicKey_Ed25519_RoundTrips()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        var (keyType, publicKey) = JwkConverter.ExtractPublicKey(jwk);

        keyType.Should().Be(KeyType.Ed25519);
        publicKey.Should().Equal(keyPair.PublicKey);
    }

    [Fact]
    public void ExtractPublicKey_X25519_RoundTrips()
    {
        var keyPair = _keyGen.Generate(KeyType.X25519);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        var (keyType, publicKey) = JwkConverter.ExtractPublicKey(jwk);

        keyType.Should().Be(KeyType.X25519);
        publicKey.Should().Equal(keyPair.PublicKey);
    }

    [Fact]
    public void ExtractPublicKey_P256_RoundTrips()
    {
        var keyPair = _keyGen.Generate(KeyType.P256);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        var (keyType, publicKey) = JwkConverter.ExtractPublicKey(jwk);

        keyType.Should().Be(KeyType.P256);
        publicKey.Should().Equal(keyPair.PublicKey);
    }

    [Fact]
    public void ExtractPublicKey_P384_RoundTrips()
    {
        var keyPair = _keyGen.Generate(KeyType.P384);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        var (keyType, publicKey) = JwkConverter.ExtractPublicKey(jwk);

        keyType.Should().Be(KeyType.P384);
        publicKey.Should().Equal(keyPair.PublicKey);
    }

    [Fact]
    public void ExtractPublicKey_P521_RoundTrips()
    {
        var keyPair = _keyGen.Generate(KeyType.P521);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        var (keyType, publicKey) = JwkConverter.ExtractPublicKey(jwk);

        keyType.Should().Be(KeyType.P521);
        publicKey.Should().Equal(keyPair.PublicKey);
    }

    [Fact]
    public void ExtractPublicKey_Secp256k1_RoundTrips()
    {
        var keyPair = _keyGen.Generate(KeyType.Secp256k1);
        var jwk = JwkConverter.ToPublicJwk(keyPair);

        var (keyType, publicKey) = JwkConverter.ExtractPublicKey(jwk);

        keyType.Should().Be(KeyType.Secp256k1);
        publicKey.Should().Equal(keyPair.PublicKey);
    }

    [Fact]
    public void ExtractPublicKey_UnsupportedKty_Throws()
    {
        var jwk = new Microsoft.IdentityModel.Tokens.JsonWebKey { Kty = "RSA" };

        var act = () => JwkConverter.ExtractPublicKey(jwk);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ExtractPublicKey_UnsupportedOkpCrv_Throws()
    {
        var jwk = new Microsoft.IdentityModel.Tokens.JsonWebKey { Kty = "OKP", Crv = "Ed448" };

        var act = () => JwkConverter.ExtractPublicKey(jwk);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ExtractPublicKey_UnsupportedEcCrv_Throws()
    {
        // brainpoolP256r1 is a defined IANA EC curve but not supported by this library.
        var jwk = new Microsoft.IdentityModel.Tokens.JsonWebKey { Kty = "EC", Crv = "brainpoolP256r1" };

        var act = () => JwkConverter.ExtractPublicKey(jwk);
        act.Should().Throw<ArgumentException>();
    }

    // ── EC coordinate width (issues #140, #83) ──
    // ExtractPublicKey checks the decoded length of x, then y, before the on-curve check. A coordinate
    // that is not exactly the curve's coordinate width (RFC 7518 §6.2.1.2-3) is a malformed encoding:
    // ArgumentException(jwk). An empty one is never read as the integer zero, a short one never as a
    // value whose leading zero bytes were omitted, and neither is reported as the invalid-curve
    // CryptographicException.

    [Theory]
    [InlineData(KeyType.P256, "x")]
    [InlineData(KeyType.P256, "y")]
    [InlineData(KeyType.P256, "both")]
    [InlineData(KeyType.P384, "x")]
    [InlineData(KeyType.P384, "y")]
    [InlineData(KeyType.P384, "both")]
    [InlineData(KeyType.P521, "x")]
    [InlineData(KeyType.P521, "y")]
    [InlineData(KeyType.P521, "both")]
    [InlineData(KeyType.Secp256k1, "x")]
    [InlineData(KeyType.Secp256k1, "y")]
    [InlineData(KeyType.Secp256k1, "both")]
    public void ExtractPublicKey_EcEmptyCoordinate_NamesJwk(KeyType keyType, string which)
    {
        using var pair = DeterministicEcPair(keyType);
        var jwk = JwkConverter.ToPublicJwk(pair);
        var (controlType, controlKey) = JwkConverter.ExtractPublicKey(jwk);
        controlType.Should().Be(keyType);
        controlKey.Should().Equal(pair.PublicKey);

        var tampered = new JsonWebKey
        {
            Kty = jwk.Kty,
            Crv = jwk.Crv,
            X = which is "x" or "both" ? "" : jwk.X,
            Y = which is "y" or "both" ? "" : jwk.Y,
        };

        // x is decoded and checked first, so both-empty names 'x'.
        ShouldRefuseAsMalformedEncoding(tampered, which == "y" ? "y" : "x");
    }

    [Theory]
    [InlineData(KeyType.P256, "x")]
    [InlineData(KeyType.P256, "y")]
    [InlineData(KeyType.P384, "x")]
    [InlineData(KeyType.P384, "y")]
    [InlineData(KeyType.P521, "x")]
    [InlineData(KeyType.P521, "y")]
    [InlineData(KeyType.Secp256k1, "x")]
    [InlineData(KeyType.Secp256k1, "y")]
    public void ExtractPublicKey_EcMissingCoordinate_NamesJwk(KeyType keyType, string member)
    {
        using var pair = DeterministicEcPair(keyType);
        var jwk = JwkConverter.ToPublicJwk(pair);
        var tampered = new JsonWebKey
        {
            Kty = jwk.Kty,
            Crv = jwk.Crv,
            X = member == "x" ? null : jwk.X,
            Y = member == "y" ? null : jwk.Y,
        };

        // A missing member is distinct from an empty one: null is "missing", "" is the width check's "0 bytes".
        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(tampered))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk")
            .WithMessage($"*missing the required '{member}' coordinate*");
    }

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    public void ExtractPublicKey_EmptyXWhoseZeroValueIsOnTheCurve_NamesJwk(KeyType keyType)
    {
        // Published curve parameters (FIPS 186-4 App. D.1.2.3-5; SEC 2 §2.4.2, §2.5.1, §2.6.1),
        // with a leading 0 so NumberStyles.HexNumber parses them as non-negative.
        var (crv, pHex, bHex) = keyType switch
        {
            KeyType.P256 => ("P-256",
                "0FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
                "05AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"),
            KeyType.P384 => ("P-384",
                "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
                "0B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF"),
            KeyType.P521 => ("P-521",
                "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
                "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00"),
            _ => throw new ArgumentOutOfRangeException(nameof(keyType)),
        };
        var p = BigInteger.Parse(pHex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        var b = BigInteger.Parse(bHex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        var width = EcCoordinateWidth(keyType);
        p.GetByteCount(isUnsigned: true).Should().Be(width);

        // At x = 0 the curve equation y² = x³ − 3x + b reduces to y² = b. b is a quadratic residue
        // mod p and p ≡ 3 (mod 4), so y = b^((p+1)/4) mod p is a square root of b: (0, y) is a point.
        (p % 4).Should().Be(new BigInteger(3));
        var root = BigInteger.ModPow(b, (p + 1) / 4, p);
        BigInteger.ModPow(root, 2, p).Should().Be(b, "b must be a quadratic residue mod p");
        var y = new byte[width];
        var rootBytes = root.ToByteArray(isUnsigned: true, isBigEndian: true);
        rootBytes.CopyTo(y, width - rootBytes.Length);

        // Control: the full-width zero x passes every check and is accepted as the point with x = 0.
        var zeroX = new JsonWebKey { Kty = "EC", Crv = crv, X = Base64Url.Encode(new byte[width]), Y = Base64Url.Encode(y) };
        var (acceptedType, acceptedKey) = JwkConverter.ExtractPublicKey(zeroX);
        acceptedType.Should().Be(keyType);
        var expected = new byte[1 + width];
        expected[0] = root.IsEven ? (byte)0x02 : (byte)0x03;
        acceptedKey.Should().Equal(expected);

        // The same point with an empty x: only the width check can refuse it, as its value is on the curve.
        var emptyX = new JsonWebKey { Kty = "EC", Crv = crv, X = "", Y = Base64Url.Encode(y) };
        ShouldRefuseAsMalformedEncoding(emptyX, "x");
    }

    [Theory]
    [InlineData(KeyType.P256, "x", (byte)0x00)]
    [InlineData(KeyType.P256, "x", (byte)0x01)]
    [InlineData(KeyType.P256, "y", (byte)0x00)]
    [InlineData(KeyType.P256, "y", (byte)0x01)]
    [InlineData(KeyType.P384, "x", (byte)0x00)]
    [InlineData(KeyType.P384, "x", (byte)0x01)]
    [InlineData(KeyType.P384, "y", (byte)0x00)]
    [InlineData(KeyType.P384, "y", (byte)0x01)]
    [InlineData(KeyType.P521, "x", (byte)0x00)]
    [InlineData(KeyType.P521, "x", (byte)0x01)]
    [InlineData(KeyType.P521, "y", (byte)0x00)]
    [InlineData(KeyType.P521, "y", (byte)0x01)]
    [InlineData(KeyType.Secp256k1, "x", (byte)0x00)]
    [InlineData(KeyType.Secp256k1, "x", (byte)0x01)]
    [InlineData(KeyType.Secp256k1, "y", (byte)0x00)]
    [InlineData(KeyType.Secp256k1, "y", (byte)0x01)]
    public void ExtractPublicKey_EcCoordinateOneByteTooLong_NamesJwk(KeyType keyType, string member, byte lead)
    {
        using var pair = DeterministicEcPair(keyType);
        var jwk = JwkConverter.ToPublicJwk(pair);
        JwkConverter.ExtractPublicKey(jwk).PublicKey.Should().Equal(pair.PublicKey);
        var coordinate = Base64Url.Decode(member == "x" ? jwk.X : jwk.Y);
        coordinate.Length.Should().Be(EcCoordinateWidth(keyType));

        // A zero lead keeps the coordinate's value; a 0x01 lead puts it out of the field's range.
        var tooLong = Base64Url.Encode([lead, .. coordinate]);
        var tampered = new JsonWebKey
        {
            Kty = jwk.Kty,
            Crv = jwk.Crv,
            X = member == "x" ? tooLong : jwk.X,
            Y = member == "y" ? tooLong : jwk.Y,
        };

        ShouldRefuseAsMalformedEncoding(tampered, member);
    }

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    [InlineData(KeyType.Secp256k1)]
    public void ExtractPublicKey_EcShortNonEmptyCoordinate_NamesJwk(KeyType keyType)
    {
        // A one-byte y is refused by the width check, not read as a big-endian value with its leading
        // zero bytes omitted and refused later by the on-curve check (the contract before issue #83).
        using var pair = DeterministicEcPair(keyType);
        var jwk = JwkConverter.ToPublicJwk(pair);
        var tampered = new JsonWebKey { Kty = jwk.Kty, Crv = jwk.Crv, X = jwk.X, Y = Base64Url.Encode([0x01]) };

        ShouldRefuseAsMalformedEncoding(tampered, "y").Message.Should().StartWith(FormattableString.Invariant(
            $"JWK 'y' coordinate is 1 bytes; a {jwk.Crv} coordinate is {EcCoordinateWidth(keyType)} bytes."));
    }

    [Theory]
    [InlineData(KeyType.P256, "x")]
    [InlineData(KeyType.P256, "y")]
    [InlineData(KeyType.P384, "x")]
    [InlineData(KeyType.P384, "y")]
    [InlineData(KeyType.P521, "x")]
    [InlineData(KeyType.P521, "y")]
    [InlineData(KeyType.Secp256k1, "x")]
    [InlineData(KeyType.Secp256k1, "y")]
    public void ExtractPublicKey_EcCoordinateWithItsLeadingZeroByteDropped_NamesJwk(KeyType keyType, string member)
    {
        // Issue #83. A real key whose x (or y) starts with 0x00. Dropping that byte keeps the value, so
        // the point is still on the curve and every check after the width check would accept it: only
        // the exact-width rule can refuse it (L54). Before #83 it was accepted, and a dropped zero in x
        // was padded back.
        using var pair = LeadingZeroCoordinatePair(keyType, member);
        var width = EcCoordinateWidth(keyType);
        var uncompressed = keyType.ToUncompressed(pair.PublicKey);
        uncompressed.Should().HaveCount(1 + 2 * width);
        var x = uncompressed[1..(1 + width)];
        var y = uncompressed[(1 + width)..];
        var coordinate = member == "x" ? x : y;
        coordinate[0].Should().Be(0x00, "the pinned scalar gives a coordinate that starts with a zero byte");

        // Control: the full-width JWK is accepted as the original key.
        var jwk = JwkConverter.ToPublicJwk(pair);
        var (controlType, controlKey) = JwkConverter.ExtractPublicKey(jwk);
        controlType.Should().Be(keyType);
        controlKey.Should().Equal(pair.PublicKey);

        // The same value one byte shorter is still a point on the curve, so the on-curve check passes it.
        var trimmed = coordinate[1..];
        var (checkedX, checkedY) = member == "x" ? (trimmed, y) : (x, trimmed);
        FluentActions.Invoking(() => EcPointValidator.EnsureOnCurve(keyType, checkedX, checkedY))
            .Should().NotThrow("the dropped byte is a leading zero, so the value and the point are unchanged");

        var tampered = new JsonWebKey
        {
            Kty = jwk.Kty,
            Crv = jwk.Crv,
            X = member == "x" ? Base64Url.Encode(trimmed) : jwk.X,
            Y = member == "y" ? Base64Url.Encode(trimmed) : jwk.Y,
        };

        ShouldRefuseAsMalformedEncoding(tampered, member).Message.Should().StartWith(FormattableString.Invariant(
            $"JWK '{member}' coordinate is {width - 1} bytes; a {jwk.Crv} coordinate is {width} bytes."));
    }

    [Theory]
    [InlineData(KeyType.P256, "x")]
    [InlineData(KeyType.P256, "y")]
    [InlineData(KeyType.P384, "x")]
    [InlineData(KeyType.P384, "y")]
    [InlineData(KeyType.P521, "x")]
    [InlineData(KeyType.P521, "y")]
    [InlineData(KeyType.Secp256k1, "x")]
    [InlineData(KeyType.Secp256k1, "y")]
    public void ToPublicJwk_CoordinateWithALeadingZeroByte_EmitsFullWidth(KeyType keyType, string member)
    {
        // Issue #83, export side: with ExtractPublicKey requiring exact width, every JWK this library
        // emits must carry full-width x and y, including a coordinate whose first byte is 0x00, or a
        // key would not round-trip. Covers the compressed key (decompressed by the NIST arithmetic or
        // NBitcoin.Secp256k1), the uncompressed key (sliced), and the KeyPair and private-JWK entry points.
        using var pair = LeadingZeroCoordinatePair(keyType, member);
        var width = EcCoordinateWidth(keyType);
        var uncompressed = keyType.ToUncompressed(pair.PublicKey);
        uncompressed.Should().HaveCount(1 + 2 * width);
        var x = uncompressed[1..(1 + width)];
        var y = uncompressed[(1 + width)..];
        (member == "x" ? x : y)[0].Should().Be(0x00, "the pinned scalar gives a coordinate that starts with a zero byte");

        // Unpadded base64url of the full width: 43 characters for 32 bytes, 64 for 48, 88 for 66.
        var encodedLength = keyType switch { KeyType.P384 => 64, KeyType.P521 => 88, _ => 43 };
        var emitted = new (string From, JsonWebKey Jwk)[]
        {
            ("ToPublicJwk(keyType, compressed)", JwkConverter.ToPublicJwk(keyType, pair.PublicKey)),
            ("ToPublicJwk(keyType, uncompressed)", JwkConverter.ToPublicJwk(keyType, uncompressed)),
            ("JwkConverter.ToPublicJwk(pair)", JwkConverter.ToPublicJwk(pair)),
            ("KeyPair.ToPublicJwk()", pair.ToPublicJwk()),
            ("JwkConverter.ToPrivateJwk(pair)", JwkConverter.ToPrivateJwk(pair)),
            ("KeyPair.ToPrivateJwk()", pair.ToPrivateJwk()),
        };
        foreach (var (from, jwk) in emitted)
        {
            jwk.X.Should().HaveLength(encodedLength, $"{from} emits a full-width x");
            jwk.Y.Should().HaveLength(encodedLength, $"{from} emits a full-width y");
            Base64Url.Decode(jwk.X).Should().Equal(x, $"{from} emits x with its leading zero bytes");
            Base64Url.Decode(jwk.Y).Should().Equal(y, $"{from} emits y with its leading zero bytes");

            var (extractedType, extractedKey) = JwkConverter.ExtractPublicKey(jwk);
            extractedType.Should().Be(keyType, $"the JWK from {from} round-trips");
            extractedKey.Should().Equal(pair.PublicKey, $"the JWK from {from} round-trips to the compressed key");
        }
    }

    // One row per second spelling of a full-width coordinate. Unpadded base64url of 32 bytes is 43
    // characters, so its last character carries 2 unused low bits and standard base64 adds one '='. 48
    // and 66 bytes are 64 and 88 characters: no unused bits, and standard base64 adds no '='. So P-384
    // and P-521 have no unused-bit rows and no standard-padding row, only the one-extra-'=' row.
    public static TheoryData<KeyType, string, string> SecondBase64UrlSpellings()
    {
        var rows = new TheoryData<KeyType, string, string>();
        foreach (var keyType in new[] { KeyType.P256, KeyType.P384, KeyType.P521, KeyType.Secp256k1 })
        {
            var (padding, unusedBits) = Base64Tail(EcCoordinateWidth(keyType));
            foreach (var member in new[] { "x", "y" })
            {
                if (padding > 0)
                    rows.Add(keyType, member, "StandardPadding");
                rows.Add(keyType, member, "OneMorePaddingThanStandard");
                for (var flip = 1; flip < 1 << unusedBits; flip++)
                    rows.Add(keyType, member, UnusedBitsFlipped + flip.ToString(CultureInfo.InvariantCulture));
                rows.Add(keyType, member, "LeadingSpace");
                rows.Add(keyType, member, "TrailingSpace");
                rows.Add(keyType, member, "TrailingNewline");
                rows.Add(keyType, member, "StandardAlphabet");
            }
        }

        return rows;
    }

    [Theory]
    [MemberData(nameof(SecondBase64UrlSpellings))]
    public void ExtractPublicKey_ASecondBase64UrlSpellingOfAFullWidthCoordinate_NamesJwk(
        KeyType keyType, string member, string spelling)
    {
        // Issue #83. NFR-3 ("One accepted encoding") and the README ("Compare decoded values, not
        // spellings") say an EC JWK's x and y are accepted only full width in unpadded base64url whose
        // unused bits are zero, so two EC JWKs ExtractPublicKey accepts for one point carry the same x
        // and y strings. JwkConverter has no rule of its own for that: it rests on NetCid 1.6.0's
        // base64url decoder (DecodeBase64UrlCoordinate calls Multibase.Decode("u" + value)) refusing
        // padding, unused bits that are not zero, whitespace and the standard alphabet. This pins the
        // decoder behaviour that sentence relies on, so a NetCid upgrade or a normalization step that
        // loosens it fails here. Each row decodes, under the lenient reader below, to the canonical
        // bytes, so the point is unchanged and only the decoder can refuse it (L54); a decoder that
        // trimmed '=' and whitespace, mapped '+' and '/', or cleared the unused bits would accept it.
        using var pair = RespellablePair(keyType);
        var width = EcCoordinateWidth(keyType);

        // Control: the full-width canonical JWK is accepted as the original key.
        var jwk = JwkConverter.ToPublicJwk(pair);
        var (controlType, controlKey) = JwkConverter.ExtractPublicKey(jwk);
        controlType.Should().Be(keyType);
        controlKey.Should().Equal(pair.PublicKey);

        var canonical = member == "x" ? jwk.X : jwk.Y;
        var coordinate = Base64Url.Decode(canonical);
        coordinate.Should().HaveCount(width);
        LenientBase64Decode(canonical).Should().Equal(coordinate, "the lenient reader reads the canonical spelling");

        var (padding, unusedBits) = Base64Tail(width);
        var respelled = spelling switch
        {
            "StandardPadding" => canonical + new string('=', padding),
            "OneMorePaddingThanStandard" => canonical + new string('=', padding + 1),
            "LeadingSpace" => " " + canonical,
            "TrailingSpace" => canonical + " ",
            "TrailingNewline" => canonical + "\n",
            "StandardAlphabet" => canonical.Replace('-', '+').Replace('_', '/'),
            _ when spelling.StartsWith(UnusedBitsFlipped, StringComparison.Ordinal) =>
                canonical[..^1] + FlipUnusedBits(canonical[^1],
                    int.Parse(spelling.AsSpan(UnusedBitsFlipped.Length), NumberStyles.None, CultureInfo.InvariantCulture),
                    unusedBits),
            _ => throw new ArgumentOutOfRangeException(nameof(spelling)),
        };

        // The row is a second spelling of the same coordinate, not the canonical one and not another value.
        respelled.Should().NotBe(canonical, "the row must change the string (a coordinate with '-' or '_' is pinned " +
            "for the standard-alphabet row)");
        LenientBase64Decode(respelled).Should().Equal(coordinate, "the row spells the same coordinate");

        var tampered = new JsonWebKey
        {
            Kty = jwk.Kty,
            Crv = jwk.Crv,
            X = member == "x" ? respelled : jwk.X,
            Y = member == "y" ? respelled : jwk.Y,
        };

        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(tampered))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk")
            .WithMessage($"JWK '{member}' coordinate *");
    }

    private const string UnusedBitsFlipped = "UnusedBitsFlipped";

    // The '=' standard base64 adds after a value of this many bytes, and the unused low bits of the
    // last character of its unpadded encoding, two per '=': 1 and 2 for 32 bytes; none for 48 or 66.
    private static (int Padding, int UnusedBits) Base64Tail(int byteCount)
    {
        var padding = (3 - byteCount % 3) % 3;
        return (padding, 2 * padding);
    }

    // The base64url character whose 6-bit value is c's with the given unused low bits flipped. Only bits
    // below 1 << unusedBits may be flipped, so the bytes the character carries are unchanged.
    private static char FlipUnusedBits(char c, int flip, int unusedBits)
    {
        const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        flip.Should().BeInRange(1, (1 << unusedBits) - 1, "only the unused low bits are flipped");
        var value = Alphabet.IndexOf(c, StringComparison.Ordinal);
        value.Should().BeGreaterThanOrEqualTo(0);
        return Alphabet[value ^ flip];
    }

    // A lenient reader, the kind NFR-3's one-spelling sentence rules out: it ignores surrounding
    // whitespace and trailing '=', reads '-' and '_' as '+' and '/', and, as Convert.FromBase64String
    // does, ignores the unused low bits of the last character.
    private static byte[] LenientBase64Decode(string text)
    {
        var digits = text.Trim().TrimEnd('=').Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(digits + new string('=', (4 - digits.Length % 4) % 4));
    }

    [Fact]
    public void ExtractPublicKey_ReadsEachCoordinateOnce()
    {
        // JsonWebKey is mutable and its properties are not virtual, so ExtractPublicKey reads x and y
        // once each and checks and returns those decoded bytes. A second read, even one that means
        // the same thing single-threaded (a width check on the base64url string's length, say), lets
        // a caller that rewrites the JWK during the call make the bytes checked differ from the bytes
        // returned. This reads the compiled code. It is a tripwire for one kind of change, an extra
        // read of a coordinate anywhere in JwkConverter, not a proof that the converter is thread-safe.
        const BindingFlags AllDeclared = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance |
            BindingFlags.Static | BindingFlags.DeclaredOnly;
        var xProperty = typeof(JsonWebKey).GetProperty(nameof(JsonWebKey.X))!;
        var yProperty = typeof(JsonWebKey).GetProperty(nameof(JsonWebKey.Y))!;
        MethodBase[] accessors = [xProperty.GetMethod!, xProperty.SetMethod!, yProperty.GetMethod!, yProperty.SetMethod!];
        var extract = typeof(JwkConverter).GetMethod(nameof(JwkConverter.ExtractPublicKey), [typeof(JsonWebKey)])!;

        // Every method and constructor on JwkConverter and on any nested type, so a lambda or local
        // function the compiler moves into a nested type is read too.
        static IEnumerable<Type> WithNested(Type type) =>
            type.GetNestedTypes(BindingFlags.Public | BindingFlags.NonPublic).SelectMany(WithNested).Prepend(type);
        var uses = WithNested(typeof(JwkConverter))
            .SelectMany(type => type.GetMethods(AllDeclared).Cast<MethodBase>().Concat(type.GetConstructors(AllDeclared)))
            .SelectMany(method => RandomSourceWiringTests.Instructions(method)
                .Select(instruction => instruction.Member)
                .OfType<MethodBase>()
                .Where(member => accessors.Any(accessor => Same(accessor, member)))
                .Select(member => (Method: method, Accessor: member.Name)))
            .ToList();

        // Canary for the reader, and proof that sets are not counted as reads: ToPublicJwk's helpers
        // only set X and Y.
        uses.Where(use => use.Accessor.StartsWith("set_", StringComparison.Ordinal))
            .Select(use => $"{use.Method.Name}.{use.Accessor}")
            .Should().BeEquivalentTo("CreateOkpJwk.set_X", "CreateEcJwk.set_X", "CreateEcJwk.set_Y");

        var reads = uses.Where(use => use.Accessor.StartsWith("get_", StringComparison.Ordinal)).ToList();
        reads.Where(use => !Same(use.Method, extract))
            .Select(use => $"{use.Method.DeclaringType!.Name}.{use.Method.Name}.{use.Accessor}")
            .Should().BeEmpty("only ExtractPublicKey reads a coordinate; another read lets a concurrent writer " +
                "make the bytes checked differ from the bytes returned");
        reads.Where(use => Same(use.Method, extract)).Select(use => use.Accessor)
            .Should().Equal(new[] { "get_X", "get_X", "get_Y" },
                "in IL order, ExtractPublicKey reads x once in the OKP branch, then x and y once each in the EC " +
                "branch; a second read lets a concurrent writer make the bytes checked differ from the bytes returned");

        static bool Same(MemberInfo a, MemberInfo b) => a.Module == b.Module && a.MetadataToken == b.MetadataToken;
    }

    private static int EcCoordinateWidth(KeyType keyType) => keyType switch
    {
        KeyType.P256 or KeyType.Secp256k1 => 32,
        KeyType.P384 => 48,
        KeyType.P521 => 66,
        _ => throw new ArgumentOutOfRangeException(nameof(keyType)),
    };

    // A fixed scalar 1, 2, …, n of the type's private-key length (the coordinate width for these
    // four curves). It is below each group order; P-521's leading byte 0x01 is below its order's 0x01FF….
    private KeyPair DeterministicEcPair(KeyType keyType) =>
        _keyGen.FromPrivateKey(keyType, Enumerable.Range(1, EcCoordinateWidth(keyType)).Select(i => (byte)i).ToArray());

    // The smallest scalar k = 1, 2, 3, … whose public point has an x (or y) that starts with 0x00, found by
    // a search over FromPrivateKey and ToUncompressed and pinned here. The tests that use it assert that
    // the coordinate is full width and starts with 0x00, so a wrong constant fails there, not later. P-521's
    // top byte is 0x00 or 0x01, so its search is short: its generator (k = 1) has an x starting 0x00, and
    // k = 2 has both coordinates starting 0x00.
    private KeyPair LeadingZeroCoordinatePair(KeyType keyType, string member)
    {
        var scalar = (keyType, member) switch
        {
            (KeyType.P256, "x") => 379,
            (KeyType.P256, "y") => 43,
            (KeyType.P384, "x") => 197,
            (KeyType.P384, "y") => 176,
            (KeyType.P521, "x") => 1,
            (KeyType.P521, "y") => 2,
            (KeyType.Secp256k1, "x") => 153,
            (KeyType.Secp256k1, "y") => 122,
            _ => throw new ArgumentOutOfRangeException(nameof(keyType)),
        };
        return SmallScalarPair(keyType, scalar);
    }

    // The smallest scalar k = 1, 2, 3, … whose public x and y both contain '-' or '_' in base64url, found
    // by a search over FromPrivateKey and ToPublicJwk and pinned here, so the standard-alphabet row of
    // ExtractPublicKey_ASecondBase64UrlSpellingOfAFullWidthCoordinate_NamesJwk changes both coordinates.
    // That test asserts each row changes the string, so a wrong constant fails there. (DeterministicEcPair
    // would not do: its P-384 x has neither character.)
    private KeyPair RespellablePair(KeyType keyType) => SmallScalarPair(keyType, keyType switch
    {
        KeyType.P256 => 3,
        KeyType.P384 => 2,
        KeyType.P521 => 1,
        KeyType.Secp256k1 => 1,
        _ => throw new ArgumentOutOfRangeException(nameof(keyType)),
    });

    private KeyPair SmallScalarPair(KeyType keyType, int scalar)
    {
        var privateKey = new byte[EcCoordinateWidth(keyType)];
        BinaryPrimitives.WriteInt32BigEndian(privateKey.AsSpan(privateKey.Length - sizeof(int)), scalar);
        return _keyGen.FromPrivateKey(keyType, privateKey);
    }

    private static ArgumentException ShouldRefuseAsMalformedEncoding(JsonWebKey jwk, string member)
    {
        var refusal = FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk").Which;
        refusal.InnerException.Should().BeNull();
        refusal.Message.Should().Contain($"'{member}'")
            .And.NotContainAny("not on the stated curve", "identity", "infinity", "out of range");
        return refusal;
    }
}
