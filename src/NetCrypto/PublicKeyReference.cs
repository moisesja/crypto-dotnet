using NetCid;

namespace NetCrypto;

/// <summary>
/// A public-key-only reference (no private key material).
/// Returned by <see cref="IKeyGenerator.FromPublicKey"/>.
/// </summary>
/// <remarks>
/// Only <see cref="IKeyGenerator.FromPublicKey"/> validates the key. A reference built directly
/// with an object initializer holds whatever bytes it was given, for any <see cref="KeyType"/>:
/// to import a key from outside, use <see cref="IKeyGenerator.FromPublicKey"/>.
/// </remarks>
public sealed class PublicKeyReference
{
    private readonly byte[] _publicKey = [];

    /// <summary>The type of the referenced key.</summary>
    public required KeyType KeyType { get; init; }

    /// <summary>
    /// The raw public key bytes. Defensively copied on both set and get: mutating the returned
    /// array (or the array used to initialize the property) never alters this reference.
    /// </summary>
    public required byte[] PublicKey
    {
        get => (byte[])_publicKey.Clone();
        init
        {
            ArgumentNullException.ThrowIfNull(value);
            _publicKey = (byte[])value.Clone();
        }
    }

    /// <summary>
    /// The public key as a Multikey value: base58btc (<c>z</c>) of the key type's multicodec varint
    /// followed by <see cref="PublicKey"/> as held.
    /// </summary>
    /// <remarks>
    /// For a reference from <see cref="IKeyGenerator.FromPublicKey"/>, which holds the form the
    /// multicodec table defines (compressed SEC1 for the EC types),
    /// <see cref="Multikey.TryDecode(string, out ulong, out byte[])"/> (or
    /// <see cref="Multikey.Decode(string)"/>) is the strict inverse: it returns this codec and key,
    /// and refuses any other base, a non-minimal varint, a codec that is not a public key type, a
    /// wrong length and an EC key that is not compressed. It does not check the point: pass the
    /// result to <see cref="IKeyGenerator.FromPublicKey"/>. Do not read keys with
    /// <see cref="Multibase.Decode(string)"/>, which also reads base32, base36 (in either case,
    /// mixed case included) and base64url, so several strings decode to one key. A reference built
    /// with an object initializer is encoded as given; for an uncompressed EC key the result is not
    /// a Multikey value, and <see cref="Multikey.TryDecode(string, out ulong, out byte[])"/> refuses it.
    /// </remarks>
    public string MultibasePublicKey =>
        Multibase.Encode(Multicodec.Prefix(KeyType.GetMulticodec(), _publicKey), MultibaseEncoding.Base58Btc);
}
