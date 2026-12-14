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

    // ── EC coordinate width (issue #140) ──
    // ExtractPublicKey checks the decoded length of x, then y, before the on-curve check. An empty
    // coordinate, or one longer than the curve's coordinate width, is a malformed encoding:
    // ArgumentException(jwk), never read as the integer zero and never reported as the
    // invalid-curve CryptographicException.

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
    public void ExtractPublicKey_EcShortNonEmptyCoordinate_ReachesTheOnCurveCheck(KeyType keyType)
    {
        // Pins today's FR-8 contract for a short, non-empty coordinate: it is read as a big-endian
        // value with its leading zero bytes omitted, so a one-byte y reaches the on-curve check and is
        // refused there. Issue #83 will require exact width and make this ArgumentException(jwk).
        using var pair = DeterministicEcPair(keyType);
        var jwk = JwkConverter.ToPublicJwk(pair);
        var tampered = new JsonWebKey { Kty = jwk.Kty, Crv = jwk.Crv, X = jwk.X, Y = Base64Url.Encode([0x01]) };

        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(tampered))
            .Should().ThrowExactly<CryptographicException>().WithMessage("*not on the stated curve*");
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

    private static void ShouldRefuseAsMalformedEncoding(JsonWebKey jwk, string member)
    {
        var refusal = FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk").Which;
        refusal.InnerException.Should().BeNull();
        refusal.Message.Should().Contain($"'{member}'")
            .And.NotContainAny("not on the stated curve", "identity", "infinity", "out of range");
    }
}
