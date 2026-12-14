using NetCid;

namespace NetCrypto;

/// <summary>
/// Metadata about a stored key. Never contains private key material.
/// </summary>
public sealed record StoredKeyInfo
{
    private readonly byte[] _publicKey = [];

    /// <summary>The alias under which the key is stored.</summary>
    public required string Alias { get; init; }

    /// <summary>The type of the stored key.</summary>
    public required KeyType KeyType { get; init; }

    /// <summary>
    /// The raw public key bytes. Defensively copied on both set and get: mutating the returned
    /// array (or the array used to initialize the property) never alters this info.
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

    private readonly KeyInstanceId _instanceId;

    /// <summary>
    /// The immutable identity of this key instance: the <see cref="KeyInstanceId"/> the store
    /// minted when it generated or imported the key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Required: every key an <see cref="ICapableKeyStore"/> holds has an instance, and every
    /// request that uses the key names it, so a caller holding this info can detect later alias
    /// rebinding instead of silently signing under a different key. The <c>init</c> accessor
    /// refuses a <c>default</c> id, so neither an object initializer nor a <c>with</c> expression
    /// can install one. (Nullable before 2.0.0, when the alias-only <c>IKeyStore</c> members
    /// produced infos without an instance; issue #118.)
    /// </para>
    /// <para>
    /// An info created without running its initializer can still carry a <c>default</c> id: one
    /// built by reflection or <c>Activator.CreateInstance</c>, or by a serializer that ignores
    /// <c>required</c> members. Code that accepts an info from outside, as
    /// <see cref="KeyInstanceSigner"/>'s constructor does, checks the id itself.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">The id is <c>default</c> (its <see cref="KeyInstanceId.Value"/> is <c>null</c>).</exception>
    public required KeyInstanceId InstanceId
    {
        get => _instanceId;
        init
        {
            KeyStoreIdentifier.Require(value.Value, nameof(InstanceId), $"{nameof(StoredKeyInfo)}.{nameof(InstanceId)}");
            _instanceId = value;
        }
    }

    /// <summary>
    /// The public key as a Multikey value: base58btc (<c>z</c>) of the key type's multicodec varint
    /// followed by <see cref="PublicKey"/> as held.
    /// </summary>
    /// <remarks>
    /// For a compressed EC key, or any key of the other types in the length the multicodec table
    /// defines, <see cref="Multikey.TryDecode(string, out ulong, out byte[])"/> (or
    /// <see cref="Multikey.Decode(string)"/>) is the strict inverse: it returns this codec and key,
    /// and refuses any other base, a non-minimal varint, a codec that is not a public key type and a
    /// wrong length. It does not check the point: pass the result to
    /// <see cref="IKeyGenerator.FromPublicKey"/>. Do not read keys with
    /// <see cref="Multibase.Decode(string)"/>, which also reads base32, base36 (in either case,
    /// mixed case included) and base64url, so several strings decode to one key. An uncompressed EC
    /// key, which a store may hold (see <see cref="KeyInstanceSigner"/>), is encoded as given: the
    /// result is not the compressed-key multikey the multicodec table defines, not an interoperable
    /// Multikey or did:key value, and <see cref="Multikey.TryDecode(string, out ulong, out byte[])"/>
    /// refuses it.
    /// </remarks>
    public string MultibasePublicKey =>
        Multibase.Encode(Multicodec.Prefix(KeyType.GetMulticodec(), _publicKey), MultibaseEncoding.Base58Btc);

    /// <summary>
    /// Value equality over <see cref="Alias"/>, <see cref="KeyType"/>,
    /// <see cref="InstanceId"/>, and the <see cref="PublicKey"/> <i>content</i>. The
    /// record-synthesized comparison would compare the key array by reference, making
    /// value-identical infos unequal in sets and dictionaries.
    /// </summary>
    public bool Equals(StoredKeyInfo? other) =>
        other is not null
        && Alias == other.Alias
        && KeyType == other.KeyType
        && _instanceId == other._instanceId
        && _publicKey.AsSpan().SequenceEqual(other._publicKey);

    /// <summary>Hash code consistent with the content-based <see cref="Equals(StoredKeyInfo)"/>.</summary>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Alias);
        hash.Add(KeyType);
        hash.Add(_instanceId);
        hash.AddBytes(_publicKey);
        return hash.ToHashCode();
    }
}
