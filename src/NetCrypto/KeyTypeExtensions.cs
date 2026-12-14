using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using NBitcoin.Secp256k1;
using NetCid;

namespace NetCrypto;

/// <summary>
/// Maps <see cref="KeyType"/> to/from multicodec code values defined in <see cref="Multicodec"/>.
/// </summary>
public static class KeyTypeExtensions
{
    // The raw scalar/seed size each key type stores, matching what IKeyGenerator produces. A value
    // outside the enum has no size: it throws rather than borrowing one from a defined member.
    internal static int PrivateKeyLength(this KeyType keyType) => keyType switch
    {
        KeyType.Ed25519 or KeyType.X25519 => 32,
        KeyType.P256 or KeyType.Secp256k1 => 32,
        KeyType.P384 => 48,
        KeyType.P521 => 66,
        KeyType.Bls12381G1 or KeyType.Bls12381G2 => 32,
        _ => throw new ArgumentException($"Unsupported key type: {keyType}", nameof(keyType)),
    };

    private static readonly Dictionary<KeyType, ulong> CodeByKeyType = new()
    {
        [KeyType.Ed25519] = Multicodec.Ed25519Pub,
        [KeyType.X25519] = Multicodec.X25519Pub,
        [KeyType.P256] = Multicodec.P256Pub,
        [KeyType.P384] = Multicodec.P384Pub,
        [KeyType.P521] = Multicodec.P521Pub,
        [KeyType.Secp256k1] = Multicodec.Secp256k1Pub,
        [KeyType.Bls12381G1] = Multicodec.Bls12381G1Pub,
        [KeyType.Bls12381G2] = Multicodec.Bls12381G2Pub,
    };

    private static readonly Dictionary<ulong, KeyType> KeyTypeByCode =
        CodeByKeyType.ToDictionary(kv => kv.Value, kv => kv.Key);

    /// <summary>Get the multicodec code for a key type.</summary>
    public static ulong GetMulticodec(this KeyType keyType) =>
        CodeByKeyType.TryGetValue(keyType, out var code)
            ? code
            : throw new ArgumentException($"Unsupported key type: {keyType}", nameof(keyType));

    /// <summary>Resolve a multicodec code to a <see cref="KeyType"/>.</summary>
    /// <exception cref="ArgumentException"><paramref name="codec"/> is not the public-key code of a
    /// <see cref="KeyType"/>, naming <paramref name="codec"/>.</exception>
    public static KeyType FromMulticodec(ulong codec) =>
        KeyTypeByCode.TryGetValue(codec, out var keyType)
            ? keyType
            : throw new ArgumentException($"Unknown multicodec: 0x{codec:X}", nameof(codec));

    /// <summary>
    /// Validates that raw key bytes have the expected length for the given key type.
    /// Returns true if valid.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is outside the enum, naming
    /// <paramref name="keyType"/>. Such a value has no expected length, so the method does not
    /// answer <c>false</c> for it.</exception>
    public static bool IsValidKeyLength(this KeyType keyType, int length) => keyType switch
    {
        KeyType.Ed25519 => length == 32,
        KeyType.X25519 => length == 32,
        KeyType.P256 => length == 33,       // compressed SEC1 point
        KeyType.P384 => length == 49,       // compressed SEC1 point
        KeyType.P521 => length == 67,       // compressed SEC1 point (1 + 66, ceil(521/8) = 66)
        KeyType.Secp256k1 => length == 33,  // compressed SEC1 point
        KeyType.Bls12381G1 => length == 48,
        KeyType.Bls12381G2 => length == 96,
        _ => throw new ArgumentException($"Unsupported key type: {keyType}", nameof(keyType)),
    };

    /// <summary>
    /// Converts a recognized uncompressed EC public key to compressed SEC1 format.
    /// </summary>
    /// <remarks>
    /// A recognized uncompressed input has prefix <c>0x04</c> and the curve's required length
    /// (65, 97, or 133 bytes) for P-256, P-384, P-521 or secp256k1. The method validates the point
    /// and returns a new compressed array. For any other input to a key type in the enum,
    /// including compressed input, the SEC1 infinity encoding, and every key of type Ed25519,
    /// X25519, <see cref="KeyType.Bls12381G1"/> or <see cref="KeyType.Bls12381G2"/>, the method
    /// returns the caller's original array without validating it. <paramref name="publicKey"/> is
    /// checked for <c>null</c> before <paramref name="keyType"/> is checked.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="publicKey"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">A recognized uncompressed point is invalid, naming
    /// <paramref name="publicKey"/>; or <paramref name="keyType"/> is outside the enum, naming
    /// <paramref name="keyType"/>.</exception>
    public static byte[] NormalizeToCompressed(this KeyType keyType, byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        return keyType switch
        {
            KeyType.P256 => publicKey.Length == 65 ? NormalizeNistPoint(keyType, publicKey, 32) : publicKey,
            KeyType.P384 => publicKey.Length == 97 ? NormalizeNistPoint(keyType, publicKey, 48) : publicKey,
            KeyType.P521 => publicKey.Length == 133 ? NormalizeNistPoint(keyType, publicKey, 66) : publicKey,
            KeyType.Secp256k1 => publicKey.Length == 65 ? NormalizeSecp256k1Point(publicKey) : publicKey,
            // No SEC1 point encoding to compress: returned as given.
            KeyType.Ed25519 or KeyType.X25519 or KeyType.Bls12381G1 or KeyType.Bls12381G2 => publicKey,
            _ => throw new ArgumentException($"Unsupported key type: {keyType}", nameof(keyType)),
        };
    }

    /// <summary>
    /// Decompresses an EC public key to uncompressed SEC1 format (<c>0x04 ‖ X ‖ Y</c>) — the
    /// inverse of <see cref="NormalizeToCompressed"/>. Compressed input (0x02/0x03 prefix) is
    /// decompressed; already-uncompressed input is validated on-curve and returned as a copy.
    /// Supported for P-256, P-384, P-521, and secp256k1; other key types have no SEC1 point
    /// encoding and are rejected.
    /// </summary>
    /// <param name="keyType">An EC key type (P-256, P-384, P-521, or secp256k1).</param>
    /// <param name="publicKey">Compressed (33/49/67-byte) or uncompressed (65/97/133-byte) SEC1 point.</param>
    /// <returns>The uncompressed SEC1 encoding, 65/97/133 bytes with a 0x04 prefix.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="publicKey"/> is null. Checked
    /// before <paramref name="keyType"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is Ed25519, X25519,
    /// <see cref="KeyType.Bls12381G1"/> or <see cref="KeyType.Bls12381G2"/>, which have no SEC1 point
    /// encoding, or is outside the enum, naming <paramref name="keyType"/>; or
    /// <paramref name="publicKey"/> has an invalid length/prefix or is not a point on the curve,
    /// naming <paramref name="publicKey"/>.</exception>
    public static byte[] ToUncompressed(this KeyType keyType, byte[] publicKey)
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        return keyType switch
        {
            KeyType.P256 => ToUncompressedNist(keyType, publicKey, ECCurve.NamedCurves.nistP256, 32),
            KeyType.P384 => ToUncompressedNist(keyType, publicKey, ECCurve.NamedCurves.nistP384, 48),
            KeyType.P521 => ToUncompressedNist(keyType, publicKey, ECCurve.NamedCurves.nistP521, 66),
            KeyType.Secp256k1 => ToUncompressedSecp256k1(publicKey),
            KeyType.Ed25519 or KeyType.X25519 or KeyType.Bls12381G1 or KeyType.Bls12381G2 => throw new ArgumentException(
                $"Key type {keyType} has no SEC1 point encoding to decompress.", nameof(keyType)),
            _ => throw new ArgumentException($"Unsupported key type: {keyType}", nameof(keyType)),
        };
    }

    /// <summary>
    /// Checks a public key's point or encoding length, depending on the key type.
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item><description>P-256, P-384, P-521 and secp256k1: a SEC1 point on the curve, either
    /// compressed (prefix <c>0x02</c> or <c>0x03</c>; 33, 49 or 67 bytes for P-256, P-384 or
    /// P-521, and 33 for secp256k1) or uncompressed (prefix <c>0x04</c>; 65, 97 or 133 bytes, and
    /// 65 for secp256k1), the grammar <see cref="ToUncompressed"/> accepts. A hybrid encoding
    /// (prefix <c>0x06</c> or <c>0x07</c>) returns <c>false</c> even when it encodes a point on the
    /// curve.</description></item>
    /// <item><description><see cref="KeyType.Bls12381G1"/> (48 bytes) and
    /// <see cref="KeyType.Bls12381G2"/> (96 bytes): the canonical compressed encoding of a point in
    /// the prime-order subgroup other than the identity, as draft-irtf-cfrg-bbs-signatures-10
    /// §4.2.4.6 (<c>octets_to_pubkey</c>) and <c>KeyValidate</c> in draft-irtf-cfrg-bls-signature
    /// require. Any other length returns <c>false</c>.</description></item>
    /// <item><description>Ed25519 and X25519: returns <c>true</c> for a 32-byte encoding and
    /// <c>false</c> for other lengths. This is a length check.</description></item>
    /// </list>
    /// A <c>null</c> key returns <c>false</c> for the EC and BLS12-381 types. For the BLS12-381
    /// types the check runs in the native blst library that Nethermind.Crypto.Bls ships. If that
    /// package cannot initialize — blst is missing or cannot be loaded, or the application has set
    /// its own <c>DllImport</c> resolver for that assembly — the resulting
    /// <see cref="TypeInitializationException"/> is thrown rather than reported as <c>false</c>.
    /// <para>
    /// A <paramref name="keyType"/> outside the enum is a fault in the call, not an answer about
    /// the bytes: it throws <see cref="ArgumentException"/>, never returns <c>false</c>. The key type
    /// is checked before <paramref name="rawKey"/> is read, so this holds for a <c>null</c>
    /// <paramref name="rawKey"/> too.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentNullException">The key type is Ed25519 or X25519 and
    /// <paramref name="rawKey"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is outside the enum, naming
    /// <paramref name="keyType"/>, whatever <paramref name="rawKey"/> is.</exception>
    public static bool IsValidEcPoint(this KeyType keyType, byte[] rawKey)
    {
        // One arm per member, and no catch-all around the switch, so the default's throw for a
        // value outside the enum cannot be reported as "this key is invalid". The catch-alls wrap
        // only the NIST import and the secp256k1 parse, as before.
        switch (keyType)
        {
            case KeyType.Ed25519:
            case KeyType.X25519:
                ArgumentNullException.ThrowIfNull(rawKey);
                return keyType.IsValidKeyLength(rawKey.Length);

            // Outside any catch-all: the BLS check answers for every input. It throws only when
            // Nethermind.Crypto.Bls cannot initialize (blst missing or not loadable, or the host has
            // already set a DllImport resolver for that assembly) — an environment fault that must
            // not be reported as "this key is invalid".
            case KeyType.Bls12381G1:
            case KeyType.Bls12381G2:
                return rawKey is not null && BlsPublicKeyValidator.Problem(keyType, rawKey) is null;

            case KeyType.P256:
                return IsValidNistPoint(rawKey, ECCurve.NamedCurves.nistP256);
            case KeyType.P384:
                return IsValidNistPoint(rawKey, ECCurve.NamedCurves.nistP384);
            case KeyType.P521:
                return IsValidNistPoint(rawKey, ECCurve.NamedCurves.nistP521);

            case KeyType.Secp256k1:
                try
                {
                    return TryParseSecp256k1PublicKey(rawKey, out _);
                }
                catch
                {
                    return false;
                }

            default:
                throw new ArgumentException($"Unsupported key type: {keyType}", nameof(keyType));
        }
    }

    private static byte[] NormalizeNistPoint(KeyType keyType, byte[] publicKey, int coordLen)
    {
        // Validate and compress the same bytes even if the source array is later modified.
        Span<byte> uncompressed = stackalloc byte[1 + 2 * coordLen];
        publicKey.AsSpan().CopyTo(uncompressed);
        if (uncompressed[0] != 0x04)
            return publicKey;

        EnsureValidUncompressedNistPoint(keyType, uncompressed, coordLen);

        var compressed = new byte[coordLen + 1];
        compressed[0] = (uncompressed[^1] & 1) == 0 ? (byte)0x02 : (byte)0x03;
        uncompressed.Slice(1, coordLen).CopyTo(compressed.AsSpan(1));
        return compressed;
    }

    private static byte[] NormalizeSecp256k1Point(byte[] publicKey)
    {
        // Validate and compress the same bytes even if the source array is later modified.
        Span<byte> uncompressed = stackalloc byte[65];
        publicKey.AsSpan().CopyTo(uncompressed);
        if (uncompressed[0] != 0x04)
            return publicKey;

        if (!TryParseSecp256k1PublicKey(uncompressed, out var pubKey))
            throw new ArgumentException("Invalid secp256k1 uncompressed public key.", nameof(publicKey));

        var compressed = new byte[33];
        pubKey.WriteToSpan(compressed: true, compressed, out _);
        return compressed;
    }

    private static void EnsureValidUncompressedNistPoint(KeyType keyType, ReadOnlySpan<byte> publicKey, int coordLen)
    {
        try
        {
            EcPointValidator.EnsureOnCurve(keyType, publicKey.Slice(1, coordLen), publicKey[(1 + coordLen)..]);
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException(
                $"Invalid uncompressed {keyType} public key.",
                nameof(publicKey), ex);
        }
    }

    /// <summary>
    /// The parse step of the secp256k1 gate, which receives the gate's checked copy and is a
    /// parameter so tests can observe which buffer reaches it.
    /// </summary>
    internal delegate bool Secp256k1PublicKeyParser(ReadOnlySpan<byte> encoded, [NotNullWhen(true)] out ECPubKey? pubKey);

    /// <summary>
    /// Applies the gate of
    /// <see cref="TryParseSecp256k1PublicKey(ReadOnlySpan{byte}, Secp256k1PublicKeyParser, out ECPubKey)"/>
    /// and parses the checked copy with NBitcoin, which also checks that the point is on the curve.
    /// </summary>
    internal static bool TryParseSecp256k1PublicKey(
        ReadOnlySpan<byte> publicKey, [NotNullWhen(true)] out ECPubKey? pubKey) =>
        TryParseSecp256k1PublicKey(publicKey, NBitcoinParser, out pubKey);

    /// <summary>
    /// Applies the grammar of the secp256k1 gate, a SEC1 point either compressed (33 bytes, prefix
    /// <c>0x02</c> or <c>0x03</c>) or uncompressed (65 bytes, prefix <c>0x04</c>), and hands a copy
    /// of the key that passes it to <paramref name="parse"/>. This gate exists because NBitcoin's
    /// parser also accepts the SEC1 hybrid encodings (<c>0x06</c> or <c>0x07</c> ‖ X ‖ Y), which
    /// this grammar excludes.
    /// </summary>
    /// <param name="publicKey">The encoded key.</param>
    /// <param name="parse">The parse step, which receives the checked copy. Production code passes
    /// NBitcoin's parser through
    /// <see cref="TryParseSecp256k1PublicKey(ReadOnlySpan{byte}, out ECPubKey)"/>.</param>
    /// <param name="pubKey">When this method returns <see langword="true"/>, the key
    /// <paramref name="parse"/> returned.</param>
    /// <remarks>
    /// The input is copied first, and the copy is both checked and parsed, so the prefix that was
    /// checked is the prefix that is parsed even if the caller's array changes during the call.
    /// </remarks>
    internal static bool TryParseSecp256k1PublicKey(
        ReadOnlySpan<byte> publicKey, Secp256k1PublicKeyParser parse, [NotNullWhen(true)] out ECPubKey? pubKey)
    {
        pubKey = null;
        if (publicKey.Length is not (33 or 65))
            return false;

        Span<byte> copy = stackalloc byte[65];
        copy = copy[..publicKey.Length];
        publicKey.CopyTo(copy);

        var wellFormed = copy.Length == 33 ? copy[0] is 0x02 or 0x03 : copy[0] == 0x04;
        return wellFormed && parse(copy, out pubKey);
    }

    private static readonly Secp256k1PublicKeyParser NBitcoinParser = ParseWithNBitcoin;

    private static bool ParseWithNBitcoin(ReadOnlySpan<byte> encoded, [NotNullWhen(true)] out ECPubKey? pubKey) =>
        ECPubKey.TryCreate(encoded, null, out _, out pubKey);

    private static byte[] ToUncompressedSecp256k1(byte[] publicKey)
    {
        // TryParseSecp256k1PublicKey applies NetCrypto's grammar before NBitcoin's parser, so a
        // malformed buffer or a hybrid encoding gets the contractual ArgumentException (NFR-3), as
        // on the NIST path. Parsing validates that the point is on the curve, and the parsed key
        // is re-encoded canonically.
        if (!TryParseSecp256k1PublicKey(publicKey, out var pubKey))
        {
            throw new ArgumentException("Invalid secp256k1 public key: expected a valid 33-byte " +
                "compressed or 65-byte uncompressed SEC1 point.", nameof(publicKey));
        }

        var uncompressed = new byte[65];
        pubKey.WriteToSpan(compressed: false, uncompressed, out _);
        return uncompressed;
    }

    private static byte[] ToUncompressedNist(KeyType keyType, byte[] publicKey, ECCurve curve, int coordLen)
    {
        // Compressed input: recover Y via the internal decompressor, which validates the
        // resulting point against the curve equation before returning.
        if (publicKey.Length == coordLen + 1 && publicKey[0] is 0x02 or 0x03)
        {
            ECParameters parameters;
            try
            {
                parameters = DefaultCryptoProvider.DecompressEcPoint(publicKey, curve);
            }
            catch (CryptographicException ex)
            {
                // X with no square-root solution (off-curve), or a prefix outside 0x02/0x03 that the
                // decoder read after the caller's array changed during the call. Surface the NFR-3
                // contract type.
                throw new ArgumentException(
                    $"Invalid compressed {keyType} public key: not a compressed SEC1 point on the curve.",
                    nameof(publicKey), ex);
            }

            var uncompressed = new byte[1 + 2 * coordLen];
            uncompressed[0] = 0x04;
            parameters.Q.X!.CopyTo(uncompressed, 1);
            parameters.Q.Y!.CopyTo(uncompressed, 1 + coordLen);
            return uncompressed;
        }

        // The same snapshot is checked and returned for an already-uncompressed input.
        if (publicKey.Length == 1 + 2 * coordLen)
        {
            var uncompressed = (byte[])publicKey.Clone();
            if (uncompressed[0] == 0x04)
            {
                EnsureValidUncompressedNistPoint(keyType, uncompressed, coordLen);
                return uncompressed;
            }
        }

        throw new ArgumentException(
            $"Invalid {keyType} public key: expected a {coordLen + 1}-byte compressed (0x02/0x03) " +
            $"or {1 + 2 * coordLen}-byte uncompressed (0x04) SEC1 point, got {publicKey.Length} bytes.",
            nameof(publicKey));
    }

    private static bool IsValidNistPoint(byte[] rawKey, ECCurve curve)
    {
        try
        {
            // ImportEcPublicKey runs EcPointValidator on the (decompressed) point and throws if it
            // is off-curve, so a successful import is proof the point is valid. Any throw — a
            // malformed encoding, a null key or an off-curve point — is the answer false.
            DefaultCryptoProvider.ImportEcPublicKey(rawKey, curve);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
