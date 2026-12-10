using System.Security.Cryptography;
using NetCid;

namespace NetCrypto;

/// <summary>
/// A signer bound to one key instance in an <see cref="ICapableKeyStore"/> and to one
/// <see cref="KeyStoreOperation.Sign"/> algorithm. The private key never leaves the store.
/// </summary>
/// <remarks>
/// <para>
/// Every call is a request-based call against the instance this signer was created for:
/// <see cref="SignAsync"/> sends a <see cref="KeySignRequest"/> and
/// <see cref="SignDigestAsync"/> a <see cref="KeySignDigestRequest"/>, each naming the
/// <see cref="KeyInstanceId"/>. Once the alias is deleted and re-created, the store refuses the
/// stale instance with <see cref="KeyNotFoundException"/>, so the signer fails instead of signing
/// with the new key.
/// </para>
/// <para>
/// The signer treats its store as untrusted: the store may be a third-party adapter over a KMS or
/// HSM. It keeps its own snapshot of the public key, taken at construction, and checks every
/// signature against that snapshot before returning it, never against anything the store reports
/// later. <see cref="SignAsync"/> verifies the store's signature with the algorithm's encoding
/// through a private <see cref="DefaultCryptoProvider"/>, never through the store.
/// <see cref="SignDigestAsync"/> checks the 64-byte length, the recovery id 0–3, low-S, and
/// recovery to the snapshot. Both copy the caller's input twice before calling the store, one copy
/// to check against and one for the store (NFR-6.3), and copy the store's signature before
/// verifying it. A result that fails, including a <c>null</c> task in place of one, is a
/// <see cref="CryptographicException"/>.
/// </para>
/// <para>
/// Because it verifies, it accepts only the <see cref="KeyStoreOperation.Sign"/> identifiers in
/// <see cref="KeyStoreAlgorithms"/>, each for its own key type. A store with identifiers of its
/// own supplies its own <see cref="ISigner"/> for them.
/// </para>
/// <para>
/// The signer adds no cancellation or disposal check of its own: the token is passed to the store
/// unchanged, so the store's order applies, including a disposed store reported ahead of a
/// cancelled token. The store's exceptions pass through unchanged, including
/// <see cref="KeyNotFoundException"/> for a stale instance, <see cref="KeyStoreException"/>,
/// <see cref="ObjectDisposedException"/> and <see cref="OperationCanceledException"/>. The one
/// exception is an <see cref="ArgumentException"/> the store reports against its
/// <c>request</c> parameter from <see cref="SignAsync"/>, which is re-raised naming <c>data</c>.
/// Signatures are deterministic exactly when the store's are. The recoverable digest signatures of
/// <see cref="CapableInMemoryKeyStore"/> are (RFC 6979 nonces).
/// </para>
/// </remarks>
public sealed class KeyInstanceSigner : ISigner, IRecoverableDigestSigner
{
    // Deliberately not the store, nor anything it was configured with: a store that forged a
    // signature would happily verify it too.
    private static readonly DefaultCryptoProvider VerificationProvider = new();

    // SignAsync's parameter, named from the async continuation that re-raises the store's fault.
    private const string DataParameterName = "data";

    private readonly ICapableKeyStore _store;
    private readonly string _alias;
    private readonly KeyInstanceId _instanceId;
    private readonly KeyStoreAlgorithmSpec _spec;
    private readonly byte[] _publicKey;

    /// <summary>
    /// Creates a signer for the key instance <paramref name="info"/> describes, signing through
    /// <paramref name="store"/> with <paramref name="algorithm"/>.
    /// </summary>
    /// <remarks>
    /// Public so that a third-party <see cref="ICapableKeyStore"/> can return this signer from its
    /// own <see cref="ICapableKeyStore.CreateSignerAsync(string, KeyInstanceId, KeyStoreAlgorithmId, CancellationToken)"/>.
    /// The constructor checks shape only and does not call the store. It snapshots the store,
    /// alias, instance id, algorithm, key type and public key, so changing
    /// <paramref name="info"/>'s arrays later changes nothing here. An info that does not describe
    /// a key in <paramref name="store"/> fails closed: every call fails the store's instance check
    /// or this signer's verification.
    /// </remarks>
    /// <param name="store">The store that holds the key.</param>
    /// <param name="info">
    /// The key instance: its alias, a non-null <see cref="StoredKeyInfo.InstanceId"/>, a defined
    /// key type, and a public key of a length valid for that type.
    /// </param>
    /// <param name="algorithm">
    /// A <see cref="KeyStoreOperation.Sign"/> identifier from <see cref="KeyStoreAlgorithms"/>
    /// whose key type is <paramref name="info"/>'s.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="store"/> or <paramref name="info"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="info"/> has no instance id, a malformed instance id or alias (a <c>null</c>
    /// alias is an <see cref="ArgumentNullException"/> naming <paramref name="info"/>), an undefined
    /// key type, or a public key whose length is not valid for its key type; or
    /// <paramref name="algorithm"/> is malformed, or is not a
    /// <see cref="KeyStoreOperation.Sign"/> identifier in <see cref="KeyStoreAlgorithms"/> for
    /// <paramref name="info"/>'s key type.
    /// </exception>
    public KeyInstanceSigner(ICapableKeyStore store, StoredKeyInfo info, KeyStoreAlgorithmId algorithm)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(info);

        if (info.InstanceId is not { } instanceId)
            throw new ArgumentException(
                $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.InstanceId)} must be set: the signer is bound to a key instance.",
                nameof(info));
        KeyStoreIdentifier.Require(instanceId.Value, nameof(info), $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.InstanceId)}");
        KeyStoreIdentifier.RequireAlias(info.Alias, int.MaxValue, nameof(info), $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.Alias)}");

        var keyType = info.KeyType;
        if (!Enum.IsDefined(keyType))
            throw new ArgumentException(
                $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.KeyType)} {(int)keyType} is not a defined {nameof(NetCrypto.KeyType)}.",
                nameof(info));

        // The getter returns a fresh copy; read it once and keep that copy.
        var publicKey = info.PublicKey;
        if (!keyType.IsValidKeyLength(publicKey.Length))
            throw new ArgumentException(
                $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.PublicKey)} is {publicKey.Length} bytes, " +
                $"which is not a valid {keyType} public key length.",
                nameof(info));

        // A malformed id, default(KeyStoreAlgorithmId) included, is in no table entry, so the
        // lookup refuses it too; a separate shape check here could never fire first.
        if (!KeyStoreAlgorithmTable.TryResolve(algorithm.Value, out var spec)
            || spec.Operation != KeyStoreOperation.Sign
            || spec.KeyType != keyType)
            throw new ArgumentException(
                $"Algorithm '{algorithm.Value}' is not a {nameof(KeyStoreOperation.Sign)} algorithm for {keyType} keys. " +
                $"The signer verifies every signature it returns, so it accepts only the {nameof(KeyStoreOperation.Sign)} " +
                $"identifiers in {nameof(KeyStoreAlgorithms)} that match the key type.",
                nameof(algorithm));

        _store = store;
        _alias = info.Alias;
        _instanceId = instanceId;
        _spec = spec;
        _publicKey = publicKey;
        KeyType = keyType;
    }

    /// <inheritdoc />
    public KeyType KeyType { get; }

    /// <inheritdoc />
    /// <remarks>A new copy on every read, so writing to it cannot change this signer's identity.</remarks>
    public ReadOnlyMemory<byte> PublicKey => (byte[])_publicKey.Clone();

    /// <inheritdoc />
    public string MultibasePublicKey =>
        Multibase.Encode(Multicodec.Prefix(KeyType.GetMulticodec(), _publicKey), MultibaseEncoding.Base58Btc);

    /// <summary>
    /// Signs <paramref name="data"/> through the store with this signer's algorithm and key
    /// instance, and verifies the result before returning it.
    /// </summary>
    /// <remarks>
    /// The signer makes no check of <paramref name="data"/> itself; the store applies its own,
    /// such as its advertised <see cref="KeyStoreCapability.MaxInputBytes"/>. The store's
    /// signature is copied and verified under this signer's public key with the algorithm's
    /// encoding, through a private <see cref="DefaultCryptoProvider"/>.
    /// </remarks>
    /// <param name="data">The exact bytes to sign.</param>
    /// <param name="ct">Passed to the store unchanged.</param>
    /// <returns>The verified copy of the signature, in the algorithm's encoding.</returns>
    /// <exception cref="ArgumentException">
    /// The store rejected the request with an <see cref="ArgumentException"/> naming
    /// <c>request</c>, for example because <paramref name="data"/> exceeds its bound. It is
    /// re-raised naming <paramref name="data"/>, with the store's exception as the inner exception.
    /// </exception>
    /// <exception cref="KeyNotFoundException">The store no longer holds this key instance under the alias.</exception>
    /// <exception cref="CryptographicException">
    /// The store returned a <c>null</c> task, a <c>null</c> or empty signature, one the verifier
    /// cannot process, or one that does not verify under this signer's public key.
    /// </exception>
    public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
    {
        // Two copies (NFR-6.3): one this signer verifies against, one the store may do anything with.
        var verificationData = data.ToArray();
        var storeData = (byte[])verificationData.Clone();
        return SignAndVerifyAsync(verificationData, storeData, ct);
    }

    /// <summary>
    /// Signs a caller-supplied 32-byte digest as-is through the store, and checks the recoverable
    /// signature before returning it.
    /// </summary>
    /// <remarks>
    /// The digest length and the key type are checked before the store is called. The store's
    /// signature is copied and checked against this signer's own copy of the digest: 64 bytes,
    /// recovery id 0–3, low-S, and recovery to this signer's public key. The store's exceptions
    /// pass through unchanged.
    /// </remarks>
    /// <param name="digest32">The 32-byte digest to sign.</param>
    /// <param name="ct">Passed to the store unchanged.</param>
    /// <returns>The checked copy of the signature and its raw recovery id.</returns>
    /// <exception cref="ArgumentException"><paramref name="digest32"/> is not 32 bytes.</exception>
    /// <exception cref="NotSupportedException">This signer's key is not secp256k1.</exception>
    /// <exception cref="KeyNotFoundException">The store no longer holds this key instance under the alias.</exception>
    /// <exception cref="CryptographicException">
    /// The store returned a <c>null</c> task, or a signature that is malformed, not low-S, or does
    /// not recover to this signer's public key.
    /// </exception>
    public Task<RecoverableSignature> SignDigestAsync(ReadOnlyMemory<byte> digest32, CancellationToken ct = default)
    {
        if (digest32.Length != 32)
            throw new ArgumentException($"Digest must be 32 bytes, got {digest32.Length}.", nameof(digest32));
        if (KeyType != KeyType.Secp256k1)
            throw new NotSupportedException(
                $"Recoverable digest signing requires a secp256k1 key; this signer holds {KeyType}.");

        var verificationDigest = digest32.ToArray();
        var storeDigest = (byte[])verificationDigest.Clone();
        return SignDigestAndCheckAsync(verificationDigest, storeDigest, ct);
    }

    private async Task<byte[]> SignAndVerifyAsync(byte[] verificationData, byte[] storeData, CancellationToken ct)
    {
        byte[] signature;
        try
        {
            var pending = _store.SignAsync(new KeySignRequest(_alias, _instanceId, _spec.Algorithm, storeData), ct)
                ?? throw new CryptographicException("The key store returned no task for the signing request.");
            signature = await pending.ConfigureAwait(false);
        }
        catch (ArgumentException ex) when (ex.ParamName == "request")
        {
            // The signer built every other field of the request from validated state, so the
            // caller's data is the part the store refused.
            throw new ArgumentException(
                "The store rejected the signing request built from data, for example because the data " +
                "exceeds its advertised maximum input size.", DataParameterName, ex);
        }

        if (signature is null || signature.Length == 0)
            throw new CryptographicException("The key store returned an empty signature.");

        // The store may keep the array it returned. Verify and return a copy it cannot reach.
        var copy = (byte[])signature.Clone();

        bool verified;
        try
        {
            verified = VerificationProvider.Verify(_spec.KeyType, _publicKey, verificationData, copy, _spec.Format);
        }
        catch (Exception ex)
        {
            throw new CryptographicException(
                "The key store returned a signature that could not be checked against this signer's public key.", ex);
        }

        if (!verified)
            throw new CryptographicException(
                "The key store returned a signature that does not verify under this signer's public key; " +
                "the store may have signed with a different key.");

        return copy;
    }

    private async Task<RecoverableSignature> SignDigestAndCheckAsync(
        byte[] verificationDigest, byte[] storeDigest, CancellationToken ct)
    {
        var pending = _store.SignDigestAsync(new KeySignDigestRequest(_alias, _instanceId, storeDigest), ct)
            ?? throw new CryptographicException("The key store returned no task for the digest-signing request.");
        var produced = await pending.ConfigureAwait(false);
        return RecoverableSignatureCheck.CopyAndCheck(verificationDigest, _publicKey, produced);
    }
}
