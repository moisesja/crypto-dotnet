using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCrypto;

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

        FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk");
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
}
