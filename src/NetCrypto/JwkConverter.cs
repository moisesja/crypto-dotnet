using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using NetCid;

namespace NetCrypto;

/// <summary>
/// Converts between <see cref="KeyPair"/> and JSON Web Key (JWK) representations.
/// </summary>
public static class JwkConverter
{
    /// <summary>Convert a key type and raw public key bytes to a public-only JWK.</summary>
    /// <remarks>
    /// For the EC key types the point is checked as the exceptions below describe. Ed25519 and
    /// X25519 require 32 bytes. BLS12-381 public key bytes are encoded as given.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="publicKey"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is outside the enum, naming
    /// <paramref name="keyType"/>. For Ed25519 and X25519, a public key whose length is not 32 bytes
    /// names <paramref name="publicKey"/>. For an EC key type, <paramref name="publicKey"/> is not a
    /// compressed (<c>0x02</c>/<c>0x03</c>) or uncompressed (<c>0x04</c>) SEC1 encoding of that
    /// curve's length, or is a compressed secp256k1 point not on the curve, naming
    /// <paramref name="publicKey"/>.</exception>
    /// <exception cref="CryptographicException">For an EC key type, an uncompressed point not on the
    /// curve; or, for P-256, P-384 or P-521, a compressed point whose x is not the x-coordinate of a
    /// point on the curve.</exception>
    public static JsonWebKey ToPublicJwk(KeyType keyType, byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        return keyType switch
        {
            KeyType.Ed25519 or KeyType.X25519 or KeyType.Bls12381G1 or KeyType.Bls12381G2
                => CreateOkpJwk(keyType, publicKey),
            KeyType.P256 => CreateEcJwk("P-256", publicKey),
            KeyType.P384 => CreateEcJwk("P-384", publicKey),
            KeyType.P521 => CreateEcJwk("P-521", publicKey),
            KeyType.Secp256k1 => CreateEcJwk("secp256k1", publicKey),
            _ => throw new ArgumentException($"Unsupported key type: {keyType}", nameof(keyType))
        };
    }

    /// <summary>Convert a KeyPair to a public-only JWK.</summary>
    /// <remarks>
    /// The pair's key type and public key are checked as
    /// <see cref="ToPublicJwk(KeyType, byte[])"/> checks its arguments.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="keyPair"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">The pair's key type is outside the enum, or its public key
    /// is refused as <see cref="ToPublicJwk(KeyType, byte[])"/> refuses one.
    /// <see cref="ArgumentException.ParamName"/> names the component at fault, <c>keyType</c> or
    /// <c>publicKey</c>, rather than the containing <paramref name="keyPair"/> argument, as
    /// <see cref="TransferableKeyMaterial.FromKeyPair"/> does.</exception>
    /// <exception cref="CryptographicException">As for <see cref="ToPublicJwk(KeyType, byte[])"/>.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="keyPair"/> has been disposed. The key
    /// type stays readable after disposal and is checked first, so a disposed pair whose key type is
    /// outside the enum gets the <see cref="ArgumentException"/> naming <c>keyType</c>.</exception>
    public static JsonWebKey ToPublicJwk(KeyPair keyPair)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        var keyType = keyPair.KeyType;
        if (!Enum.IsDefined(keyType))
            throw new ArgumentException($"Unsupported key type: {keyType}", nameof(keyType));
        return ToPublicJwk(keyType, keyPair.PublicKey);
    }

    /// <summary>Convert a KeyPair to a JWK that includes private key material.</summary>
    /// <remarks>
    /// The private key leaves this method as the JWK's base64url <c>d</c> <em>string</em>, which
    /// managed code cannot wipe — only take this egress when a serialized private JWK is genuinely
    /// required. The transient byte copy read from the key pair is zeroized before returning.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="keyPair"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">As for <see cref="ToPublicJwk(KeyPair)"/>, naming
    /// <c>keyType</c> or <c>publicKey</c>.</exception>
    /// <exception cref="CryptographicException">As for <see cref="ToPublicJwk(KeyType, byte[])"/>.</exception>
    /// <exception cref="ObjectDisposedException">As for <see cref="ToPublicJwk(KeyPair)"/>.</exception>
    public static JsonWebKey ToPrivateJwk(KeyPair keyPair)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        var jwk = ToPublicJwk(keyPair);
        var privateKey = keyPair.PrivateKey;
        try
        {
            jwk.D = Multibase.Encode(privateKey, MultibaseEncoding.Base64Url, includePrefix: false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }
        return jwk;
    }

    /// <summary>
    /// Extract the key type and raw public key bytes from a JWK. Inverse of <see cref="ToPublicJwk(KeyType, byte[])"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>On-curve guarantee.</b> For every EC key type (P-256, P-384, P-521, secp256k1) this method
    /// validates that the supplied <c>(x, y)</c> coordinates actually lie on the stated curve — via
    /// <see cref="EcPointValidator.EnsureOnCurve"/> — <em>before</em> returning, throwing
    /// <see cref="CryptographicException"/> for an off-curve, out-of-range, or identity point. This makes
    /// the import boundary the chokepoint for the invalid-curve defense (RFC 7518 §6.2.2; Antipa et al.,
    /// PKC 2003; Jager–Schwenk–Somorovsky, ESORICS 2015), so a consumer that does
    /// <c>ExtractPublicKey → ICryptoProvider.DeriveSharedSecret</c> on an attacker-supplied JWK (e.g. a
    /// JWE <c>epk</c>) inherits the protection by default and need not remember a separate validation call.
    /// </para>
    /// <para>
    /// <b>Ed25519 and X25519 keys</b> (OKP) require a decoded <c>x</c> of exactly 32 bytes.
    /// This is an encoding length check. Any algorithm-specific validation happens when the key is used.
    /// </para>
    /// <para>
    /// <b>BLS12-381 keys</b> (OKP, <c>crv</c> <c>BLS12381G1</c> or <c>BLS12381G2</c>) are validated as
    /// <see cref="IKeyGenerator.FromPublicKey"/> validates them: <c>x</c> must be the canonical
    /// compressed encoding (48 or 96 bytes) of a point in the prime-order subgroup other than the
    /// identity. Anything else is an <see cref="ArgumentException"/>.
    /// </para>
    /// </remarks>
    /// <exception cref="CryptographicException">An EC JWK whose coordinates are off-curve, out of range,
    /// or the point at infinity.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="jwk"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">A coordinate is missing or malformed, the key type or curve is
    /// unsupported, an Ed25519 or X25519 <c>x</c> has the wrong length, or a BLS12-381 <c>x</c> is invalid.
    /// Each names <paramref name="jwk"/>.</exception>
    /// <exception cref="TypeInitializationException">The default BLS validator reached the native
    /// point check and Nethermind.Crypto.Bls could not initialize, for example because blst could not load.</exception>
    public static (KeyType KeyType, byte[] PublicKey) ExtractPublicKey(JsonWebKey jwk)
    {
        ArgumentNullException.ThrowIfNull(jwk);

        if (jwk.Kty == "OKP")
        {
            var keyType = jwk.Crv switch
            {
                "Ed25519" => KeyType.Ed25519,
                "X25519" => KeyType.X25519,
                "BLS12381G1" => KeyType.Bls12381G1,
                "BLS12381G2" => KeyType.Bls12381G2,
                _ => throw new ArgumentException($"Unsupported OKP curve: {jwk.Crv}", nameof(jwk))
            };
            var publicKey = DecodeBase64UrlCoordinate(jwk.X, "x");
            if (keyType is KeyType.Ed25519 or KeyType.X25519 && !keyType.IsValidKeyLength(publicKey.Length))
                throw new ArgumentException($"JWK 'x' for {jwk.Crv} must decode to 32 bytes.", nameof(jwk));

            // The same import rule as FromPublicKey: the identity, a point off the curve or outside
            // the subgroup, and any non-canonical encoding are refused here, not at first use.
            if (keyType is KeyType.Bls12381G1 or KeyType.Bls12381G2
                && BlsPublicKeyValidator.Problem(keyType, publicKey) is { } problem)
                throw new ArgumentException($"JWK 'x' is not a valid {jwk.Crv} public key: {problem}.", nameof(jwk));

            return (keyType, publicKey);
        }

        if (jwk.Kty == "EC")
        {
            var keyType = jwk.Crv switch
            {
                "P-256" => KeyType.P256,
                "P-384" => KeyType.P384,
                "P-521" => KeyType.P521,
                "secp256k1" => KeyType.Secp256k1,
                _ => throw new ArgumentException($"Unsupported EC curve: {jwk.Crv}", nameof(jwk))
            };
            var x = DecodeBase64UrlCoordinate(jwk.X, "x");
            var y = DecodeBase64UrlCoordinate(jwk.Y, "y");

            // Invalid-curve defense (RFC 7518 §6.2.2): reject any (x, y) that is not actually
            // on the stated curve, BEFORE the caller can use these bytes for ECDH. Failing here
            // protects every downstream consumer that does ExtractPublicKey → DeriveSharedSecret.
            EcPointValidator.EnsureOnCurve(keyType, x, y);

            // Reconstruct compressed SEC1 public key: 0x02/0x03 || x. The coordinate must be
            // left-padded to the curve's fixed field width: EnsureOnCurve compares integer
            // *values*, so a base64url-trimmed leading-zero byte passes validation but would
            // otherwise yield a short (e.g. 32- instead of 33-byte) SEC1 point, breaking the
            // ToPublicJwk → ExtractPublicKey round-trip and every downstream length check.
            var coordLen = CoordinateLength(keyType);
            if (x.Length > coordLen)
                throw new ArgumentException(
                    $"JWK 'x' coordinate is {x.Length} bytes; expected at most {coordLen} for {jwk.Crv}.",
                    nameof(jwk));
            var prefix = (y[^1] & 1) == 0 ? (byte)0x02 : (byte)0x03;
            var publicKey = new byte[1 + coordLen];
            publicKey[0] = prefix;
            x.CopyTo(publicKey.AsSpan(1 + coordLen - x.Length));
            return (keyType, publicKey);
        }

        throw new ArgumentException($"Unsupported JWK key type: {jwk.Kty}", nameof(jwk));
    }

    private static int CoordinateLength(KeyType keyType) => keyType switch
    {
        KeyType.P256 or KeyType.Secp256k1 => 32,
        KeyType.P384 => 48,
        KeyType.P521 => 66,
        _ => throw new ArgumentException($"No EC coordinate length for key type: {keyType}", nameof(keyType))
    };

    // Decode a JWK base64url coordinate, normalizing a malformed value to ArgumentException
    // (NetCid.Multibase throws CidFormatException : FormatException, which NFR-3 forbids from a
    // public method given untrusted JWK input).
    private static byte[] DecodeBase64UrlCoordinate(string? value, string member)
    {
        const string ParamName = "jwk";
        if (value is null)
            throw new ArgumentException($"JWK is missing the required '{member}' coordinate.", ParamName);
        try
        {
            return Multibase.Decode("u" + value);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException($"JWK '{member}' coordinate is not valid base64url.", ParamName, ex);
        }
    }

    private static JsonWebKey CreateOkpJwk(KeyType keyType, byte[] publicKey)
    {
        var crv = keyType switch
        {
            KeyType.Ed25519 => "Ed25519",
            KeyType.X25519 => "X25519",
            KeyType.Bls12381G1 => "BLS12381G1",
            KeyType.Bls12381G2 => "BLS12381G2",
            _ => throw new ArgumentException($"Unsupported OKP key type: {keyType}", nameof(keyType))
        };
        if (keyType is KeyType.Ed25519 or KeyType.X25519 && !keyType.IsValidKeyLength(publicKey.Length))
            throw new ArgumentException($"The public key for {crv} must be 32 bytes.", nameof(publicKey));

        return new JsonWebKey
        {
            Kty = "OKP",
            Crv = crv,
            X = Multibase.Encode(publicKey, MultibaseEncoding.Base64Url, includePrefix: false)
        };
    }

    private static JsonWebKey CreateEcJwk(string crv, byte[] publicKey)
    {
        // Fixed coordinate size per curve — reject wrong-length points up front so we never
        // emit a JWK with truncated or fabricated coordinates (NFR-3; mirrors the validation
        // the consuming ExtractPublicKey path already performs).
        var coordLen = crv switch
        {
            "P-256" or "secp256k1" => 32,
            "P-384" => 48,
            "P-521" => 66,
            _ => throw new ArgumentException($"Unsupported curve: {crv}", nameof(crv))
        };

        byte[] x, y;

        if (publicKey.Length == 1 + coordLen && (publicKey[0] == 0x02 || publicKey[0] == 0x03))
        {
            // Compressed SEC1 point — decompress to get x, y coordinates
            (x, y) = DecompressToCoordinates(crv, publicKey);
        }
        else if (publicKey.Length == 1 + 2 * coordLen && publicKey[0] == 0x04)
        {
            // Uncompressed: 0x04 || x || y
            x = publicKey[1..(1 + coordLen)];
            y = publicKey[(1 + coordLen)..];
            // Defense in depth: ensure the supplied point is actually on the curve before
            // emitting it (the compressed branch derives y from the curve, so it is implied there).
            var keyType = crv switch
            {
                "P-256" => KeyType.P256,
                "P-384" => KeyType.P384,
                "P-521" => KeyType.P521,
                _ => KeyType.Secp256k1
            };
            EcPointValidator.EnsureOnCurve(keyType, x, y);
        }
        else
        {
            throw new ArgumentException(
                $"Invalid EC public key for {crv}: expected {1 + coordLen}-byte compressed (0x02/0x03) " +
                $"or {1 + 2 * coordLen}-byte uncompressed (0x04) SEC1 point, got {publicKey.Length} bytes.",
                nameof(publicKey));
        }

        return new JsonWebKey
        {
            Kty = "EC",
            Crv = crv,
            X = Multibase.Encode(x, MultibaseEncoding.Base64Url, includePrefix: false),
            Y = Multibase.Encode(y, MultibaseEncoding.Base64Url, includePrefix: false)
        };
    }

    // publicKey is the public parameter of that name on ToPublicJwk(KeyType, byte[]), or the key
    // pair's public half on ToPublicJwk(KeyPair): the name CreateEcJwk's length check also uses.
    private static (byte[] X, byte[] Y) DecompressToCoordinates(string crv, byte[] publicKey)
    {
        if (crv == "secp256k1")
            return DefaultCryptoProvider.DecompressSecp256k1Point(publicKey, nameof(publicKey));

        var curve = crv switch
        {
            "P-256" => ECCurve.NamedCurves.nistP256,
            "P-384" => ECCurve.NamedCurves.nistP384,
            "P-521" => ECCurve.NamedCurves.nistP521,
            _ => throw new ArgumentException($"Unsupported curve for decompression: {crv}")
        };
        var parameters = DefaultCryptoProvider.DecompressEcPoint(publicKey, curve);
        return (parameters.Q.X!, parameters.Q.Y!);
    }
}
