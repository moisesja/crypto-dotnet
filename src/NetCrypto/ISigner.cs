namespace NetCrypto;

/// <summary>
/// The signing interface used by all DID method implementations.
/// Abstracts away whether the private key is in-memory or in a secure enclave.
/// </summary>
public interface ISigner
{
    /// <summary>The type of the key backing this signer.</summary>
    KeyType KeyType { get; }

    /// <summary>The public key bytes (always available, even for HSM-backed signers).</summary>
    ReadOnlyMemory<byte> PublicKey { get; }

    /// <summary>
    /// The public key as a Multikey value (e.g., "z6Mkf..."): base58btc (<c>z</c>) of the key
    /// type's multicodec varint followed by <see cref="PublicKey"/>.
    /// </summary>
    /// <remarks>
    /// NetCrypto's signers encode <see cref="PublicKey"/> as held, as
    /// <see cref="KeyPair.MultibasePublicKey"/> and <see cref="StoredKeyInfo.MultibasePublicKey"/>
    /// do. For a key in the form the multicodec table defines (compressed SEC1 for the EC types),
    /// <see cref="NetCid.Multikey.TryDecode(string, out ulong, out byte[])"/> (or
    /// <see cref="NetCid.Multikey.Decode(string)"/>) is the strict inverse: it returns this codec and
    /// key, and refuses any other base, a non-minimal varint, a codec that is not a public key type,
    /// a wrong length and an EC key that is not compressed, so it refuses an uncompressed key. It
    /// does not check the point: pass the result to <see cref="IKeyGenerator.FromPublicKey"/>. Do
    /// not read keys with <see cref="NetCid.Multibase.Decode(string)"/>, which also reads base32,
    /// base36 (in either case, mixed case included) and base64url, so several strings decode to
    /// one key.
    /// </remarks>
    string MultibasePublicKey { get; }

    /// <summary>
    /// Sign data. For HSM-backed signers, this delegates to the secure enclave
    /// without the private key ever leaving the device.
    /// </summary>
    Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default);
}
