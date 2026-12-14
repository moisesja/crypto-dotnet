using System.Security.Cryptography;
using NetCid;

namespace NetCrypto;

/// <summary>
/// A signer bound to one key instance in an <see cref="ICapableKeyStore"/> and to one advertised
/// <see cref="KeyStoreOperation.Sign"/> capability. The private key never leaves the store.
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
/// to check against and one for the store (NFR-6.3). Both check the length of the store's
/// signature before they copy it: on <see cref="SignAsync"/> the exact length the algorithm fixes,
/// or for a DER algorithm an upper bound, and on <see cref="SignDigestAsync"/> 64 bytes. They then
/// check the copy. A result that fails, including a <c>null</c> task in place of one, is a
/// <see cref="CryptographicException"/>.
/// </para>
/// <para>
/// <b>Which exception a refused signature reaches the caller as.</b> Two checks can refuse a
/// signature, and the caller sees a different type for each. A store that checks its own output,
/// as FR-7b rule 11 requires and <see cref="CapableInMemoryKeyStore"/> does, refuses a result its
/// producer made with <see cref="KeyStoreException"/> and <see cref="KeyStoreError.Unavailable"/>;
/// that passes through this signer unchanged. For a recoverable signature
/// <see cref="CapableInMemoryKeyStore"/>'s exception carries the
/// <see cref="CryptographicException"/> from its check as the inner exception; for an ordinary
/// signature that simply does not verify it carries none. A result the store returned and this
/// signer's own check refuses is a <see cref="CryptographicException"/>. A caller that wants to
/// treat every refused signature alike catches both.
/// </para>
/// <para>
/// Because it verifies, it accepts only the <see cref="KeyStoreOperation.Sign"/> identifiers in
/// <see cref="KeyStoreAlgorithms"/>, each for its own key type. A store with identifiers of its
/// own supplies its own <see cref="ISigner"/> for them. On the ordinary path a valid high-S
/// secp256k1 signature verifies, as it does through <see cref="DefaultCryptoProvider"/> for
/// RFC 8812 interoperability, so the signer returns it as the store produced it; a caller that
/// needs low-S on that path enforces it. Recoverable signatures are always low-S.
/// </para>
/// <para>
/// The signer returns whatever valid signature the store produced, so its signatures are
/// deterministic exactly when the store's are. A store that randomizes its nonces, as an HSM or
/// KMS may, gives different valid bytes for the same input. The recoverable digest signatures of
/// <see cref="CapableInMemoryKeyStore"/> are deterministic (RFC 6979 nonces).
/// </para>
/// <para>
/// The signer checks its own arguments first: the digest length and key type on
/// <see cref="SignDigestAsync"/>, and on <see cref="SignAsync"/> the data length against the
/// capability's <see cref="KeyStoreCapability.MaxInputBytes"/>, before it copies anything. It adds
/// no cancellation or disposal check of its own: the token is passed to the store unchanged. From
/// a <see cref="CapableInMemoryKeyStore"/> the store's order applies, so a disposed store is
/// reported ahead of a cancelled token. From any other store, a disposal the store reports is a
/// <see cref="KeyStoreException"/> with <see cref="KeyStoreError.Unavailable"/>, because the
/// signer cannot confirm it; in that case neither an <see cref="ObjectDisposedException"/> nor an
/// <see cref="OperationCanceledException"/> reaches the caller, even when the caller's token is
/// cancelled.
/// </para>
/// <para>
/// <b>What the store throws</b> (FR-7b rule 10), synchronously or through its task, is
/// classified by where it came from, as <see cref="CapableInMemoryKeyStore"/> classifies what its
/// providers throw:
/// </para>
/// <list type="bullet">
/// <item><description>
/// <see cref="KeyNotFoundException"/> and <see cref="KeyStoreException"/> are the store's
/// documented signals and pass through as the same instance, including a
/// <see cref="KeyStoreException.RetryAfter"/>. The first is how a stale instance is refused.
/// </description></item>
/// <item><description>
/// <see cref="OperationCanceledException"/>, including <see cref="TaskCanceledException"/>,
/// passes through only when the caller's token is cancelled, whatever token the exception
/// carries. It must be the exception the store throws: one wrapped in an
/// <see cref="AggregateException"/>, as <see cref="Task.Wait()"/> and
/// <see cref="Task{TResult}.Result"/> wrap it, is reported as below.
/// </description></item>
/// <item><description>
/// <see cref="ObjectDisposedException"/> passes through only when the signer can see that the
/// store is disposed, which it can for a <see cref="CapableInMemoryKeyStore"/> only: when that
/// store or its backend is disposed. From any other store, including one that wraps a disposed
/// <see cref="CapableInMemoryKeyStore"/>, it is reported as below.
/// </description></item>
/// <item><description>
/// Anything else, including an <see cref="ArgumentException"/> of any subtype, an
/// <see cref="InvalidOperationException"/>, an <see cref="AggregateException"/> (never unwrapped,
/// whatever it holds: a cancellation or one of the store's signals inside one does not pass), and a
/// cancellation or disposal that did not pass, is a
/// <see cref="KeyStoreException"/> with <see cref="KeyStoreError.Unavailable"/>, the store's
/// exception as its <see cref="Exception.InnerException"/>, and a <c>null</c>
/// <see cref="KeyStoreException.RetryAfter"/>. Every part of a request the caller supplies has
/// passed the signer's own checks before the store is called, so an argument fault from the store
/// is about what the signer was built with, or a store that misreports, never about a parameter
/// of the call.
/// </description></item>
/// </list>
/// <para>
/// The signer's own exceptions are not classified: its argument faults are thrown before the store
/// is called, and its <see cref="CryptographicException"/> for a <c>null</c> task or a signature
/// that fails its checks is thrown after the store's call returns.
/// </para>
/// </remarks>
public sealed class KeyInstanceSigner : ISigner, IRecoverableDigestSigner
{
    // Deliberately not the store, nor anything it was configured with: a store that forged a
    // signature would happily verify it too.
    private static readonly DefaultCryptoProvider VerificationProvider = new();

    private readonly ICapableKeyStore _store;
    private readonly string _alias;
    private readonly KeyInstanceId _instanceId;
    private readonly KeyStoreAlgorithmSpec _spec;
    private readonly SignatureLength _signatureLength;
    private readonly int _maxInputBytes;
    private readonly byte[] _publicKey;

    /// <summary>
    /// Creates a signer for the key instance <paramref name="info"/> describes, signing through
    /// <paramref name="store"/> under <paramref name="capability"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Public so that a third-party <see cref="ICapableKeyStore"/> can return this signer from its
    /// own <see cref="ICapableKeyStore.CreateSignerAsync(string, KeyInstanceId, KeyStoreAlgorithmId, CancellationToken)"/>.
    /// The constructor does not call the store. It snapshots the store, alias, instance id,
    /// algorithm, input bound, key type and public key, so changing <paramref name="info"/>'s
    /// arrays later changes nothing here. Pass the capability the store advertises for the key's
    /// type and the algorithm, so the signer enforces the same
    /// <see cref="KeyStoreCapability.MaxInputBytes"/> before it copies the caller's data. A signer
    /// whose info does not describe a key the store holds never returns a signature that does not
    /// verify under that info's public key.
    /// </para>
    /// <para>
    /// The public key must be one the signer can verify against. For P-256, P-384, P-521 and
    /// secp256k1 it must be a valid SEC1 point on the curve, compressed (<c>0x02</c>/<c>0x03</c>)
    /// or uncompressed (<c>0x04</c>); a hybrid encoding is refused. The signer keeps the form it
    /// is given, so <see cref="PublicKey"/> and <see cref="MultibasePublicKey"/> match the info.
    /// <see cref="MultibasePublicKey"/> encodes the bytes as given, as
    /// <see cref="StoredKeyInfo.MultibasePublicKey"/> does for the same info, so for an
    /// uncompressed key it is not the compressed-key multikey the multicodec table defines, and
    /// not an interoperable Multikey or did:key value.
    /// An Ed25519 public key must be 32 bytes, and a BLS12-381 G1 or G2 public key 48 or 96 bytes;
    /// for those the length is all the constructor checks.
    /// </para>
    /// </remarks>
    /// <param name="store">The store that holds the key.</param>
    /// <param name="info">
    /// The key instance: its alias, a non-default <see cref="StoredKeyInfo.InstanceId"/>, a defined
    /// key type, and a public key valid for that type (see the remarks).
    /// </param>
    /// <param name="capability">
    /// The <see cref="KeyStoreOperation.Sign"/> capability the store advertises for
    /// <paramref name="info"/>'s key type, whose algorithm is one of the
    /// <see cref="KeyStoreOperation.Sign"/> identifiers in <see cref="KeyStoreAlgorithms"/> for
    /// that key type. Its <see cref="KeyStoreCapability.MaxInputBytes"/> bounds
    /// <see cref="SignAsync"/>'s data.
    /// </param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="store"/>, <paramref name="info"/> or <paramref name="capability"/> is <c>null</c>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="info"/> has a <c>default</c> or malformed instance id or alias (a <c>null</c>
    /// alias is an <see cref="ArgumentNullException"/> naming <paramref name="info"/>), an undefined
    /// key type, or a public key that is not valid for its key type: for an EC key type, not a
    /// compressed or uncompressed SEC1 point on the curve; for Ed25519 or BLS12-381, a length the
    /// type does not allow. Or <paramref name="capability"/> is not a
    /// <see cref="KeyStoreOperation.Sign"/> capability for <paramref name="info"/>'s key type whose
    /// algorithm is one of the <see cref="KeyStoreOperation.Sign"/> identifiers in
    /// <see cref="KeyStoreAlgorithms"/> for that key type.
    /// </exception>
    public KeyInstanceSigner(ICapableKeyStore store, StoredKeyInfo info, KeyStoreCapability capability)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(info);
        ArgumentNullException.ThrowIfNull(capability);

        // StoredKeyInfo refuses a default id on init; re-checked here because an info is caller input.
        var instanceId = info.InstanceId;
        KeyStoreIdentifier.Require(instanceId.Value, nameof(info), $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.InstanceId)}");
        KeyStoreIdentifier.RequireAlias(info.Alias, int.MaxValue, nameof(info), $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.Alias)}");

        var keyType = info.KeyType;
        if (!Enum.IsDefined(keyType))
            throw new ArgumentException(
                $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.KeyType)} {(int)keyType} is not a defined {nameof(NetCrypto.KeyType)}.",
                nameof(info));

        // The getter returns a fresh copy; read it once and keep that copy, in the form given.
        var publicKey = info.PublicKey;
        RequireVerifiablePublicKey(keyType, publicKey, nameof(info));

        // KeyStoreCapability validates its own shape on construction and on init, so a Sign
        // capability always carries a well-formed algorithm id and a positive bound. What it
        // cannot know is whether the id is one this signer can verify, for this key type.
        if (capability.Operation != KeyStoreOperation.Sign
            || capability.KeyType != keyType
            || capability.Algorithm is not { } algorithm
            || !KeyStoreAlgorithmTable.TryResolve(algorithm.Value, out var spec)
            || spec.Operation != KeyStoreOperation.Sign
            || spec.KeyType != keyType)
            throw new ArgumentException(
                $"The capability ({capability.KeyType}, {capability.Operation}, '{capability.Algorithm?.Value}') is not a " +
                $"{nameof(KeyStoreOperation.Sign)} capability for {keyType} keys. The signer verifies every signature it " +
                $"returns, so it accepts only the {nameof(KeyStoreOperation.Sign)} identifiers in {nameof(KeyStoreAlgorithms)} " +
                "that match the key type.",
                nameof(capability));

        _store = store;
        _alias = info.Alias;
        _instanceId = instanceId;
        _spec = spec;
        _signatureLength = KeyStoreAlgorithmTable.SignatureLengthOf(spec);
        _maxInputBytes = capability.MaxInputBytes;
        _publicKey = publicKey;
        KeyType = keyType;
    }

    /// <inheritdoc />
    public KeyType KeyType { get; }

    /// <inheritdoc />
    /// <remarks>A new copy on every read, so writing to it cannot change this signer's identity.</remarks>
    public ReadOnlyMemory<byte> PublicKey => (byte[])_publicKey.Clone();

    /// <inheritdoc />
    /// <remarks>
    /// The multicodec-prefixed bytes of <see cref="PublicKey"/>, in the form the constructor was
    /// given, as <see cref="StoredKeyInfo.MultibasePublicKey"/> encodes them for the same info. For
    /// an uncompressed EC key that is not the compressed-key multikey the multicodec table defines,
    /// so it is not an interoperable Multikey or did:key value, and
    /// <see cref="Multikey.TryDecode(string, out ulong, out byte[])"/> refuses it. Decode any other
    /// key as <see cref="StoredKeyInfo.MultibasePublicKey"/> describes.
    /// </remarks>
    public string MultibasePublicKey =>
        Multibase.Encode(Multicodec.Prefix(KeyType.GetMulticodec(), _publicKey), MultibaseEncoding.Base58Btc);

    /// <summary>
    /// Signs <paramref name="data"/> through the store with this signer's algorithm and key
    /// instance, and verifies the result before returning it.
    /// </summary>
    /// <remarks>
    /// <paramref name="data"/> longer than the capability's
    /// <see cref="KeyStoreCapability.MaxInputBytes"/> is refused before anything is copied or the
    /// store is called. Otherwise the data is copied twice. The store's signature must have the
    /// length the algorithm fixes or, for a DER algorithm, no more than its upper bound (72, 104 and
    /// 141 bytes for P-256, P-384 and P-521), checked before it is copied. The copy is verified
    /// under this signer's public key with the algorithm's encoding, through a private
    /// <see cref="DefaultCryptoProvider"/>. See the class remarks for how the store's exceptions
    /// are reported.
    /// </remarks>
    /// <param name="data">The exact bytes to sign.</param>
    /// <param name="ct">Passed to the store unchanged.</param>
    /// <returns>The verified copy of the signature, in the algorithm's encoding.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="data"/> is longer than the capability's
    /// <see cref="KeyStoreCapability.MaxInputBytes"/>.
    /// </exception>
    /// <exception cref="KeyNotFoundException">
    /// The store threw it: it no longer holds this key instance under the alias.
    /// </exception>
    /// <exception cref="KeyStoreException">
    /// The store threw it, and it passes through as the same instance; or the store threw anything
    /// else the class remarks do not let through, reported as
    /// <see cref="KeyStoreError.Unavailable"/> with the store's exception inside.
    /// </exception>
    /// <exception cref="OperationCanceledException">
    /// The store threw it and <paramref name="ct"/> is cancelled.
    /// </exception>
    /// <exception cref="ObjectDisposedException">
    /// The store threw it, and the store is a <see cref="CapableInMemoryKeyStore"/> that is
    /// disposed or whose backend is disposed.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// This signer's own check refused what the store returned: a <c>null</c> task; a <c>null</c>
    /// or empty signature; one of a length the algorithm does not allow; one the verifier cannot
    /// process; or one that does not verify under this signer's public key, which for
    /// <see cref="KeyStoreAlgorithms.Es256Der"/>, <see cref="KeyStoreAlgorithms.Es384Der"/> and
    /// <see cref="KeyStoreAlgorithms.Es512Der"/> includes a signature that is not the canonical DER
    /// encoding of its <c>(r, s)</c> (see
    /// <see cref="ICryptoProvider.Verify(KeyType, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>).
    /// A signature the store itself refuses reaches the caller as the store's
    /// <see cref="KeyStoreException"/> instead (see the class remarks).
    /// </exception>
    public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
    {
        // The store's own advertised bound, checked here so an oversized input costs no copy.
        if (data.Length > _maxInputBytes)
            throw new ArgumentException(
                $"The data is {data.Length} bytes, exceeding the {_maxInputBytes}-byte maximum of this signer's " +
                $"'{_spec.Algorithm.Value}' capability.", nameof(data));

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
    /// signature is checked against this signer's own copy of the digest: 64 bytes, checked before
    /// it is copied, then on the copy the recovery id 0–3, low-S, and recovery to this signer's
    /// public key. Any signature that passes is returned, so the bytes are the same for a repeated
    /// digest exactly when the store signs deterministically. See the class remarks for how the
    /// store's exceptions are reported.
    /// </remarks>
    /// <param name="digest32">The 32-byte digest to sign.</param>
    /// <param name="ct">Passed to the store unchanged.</param>
    /// <returns>The checked copy of the signature and its raw recovery id.</returns>
    /// <exception cref="ArgumentException"><paramref name="digest32"/> is not 32 bytes.</exception>
    /// <exception cref="NotSupportedException">This signer's key is not secp256k1.</exception>
    /// <exception cref="KeyNotFoundException">
    /// The store threw it: it no longer holds this key instance under the alias.
    /// </exception>
    /// <exception cref="KeyStoreException">
    /// The store threw it, and it passes through as the same instance; or the store threw anything
    /// else the class remarks do not let through, reported as
    /// <see cref="KeyStoreError.Unavailable"/> with the store's exception inside.
    /// </exception>
    /// <exception cref="OperationCanceledException">
    /// The store threw it and <paramref name="ct"/> is cancelled.
    /// </exception>
    /// <exception cref="ObjectDisposedException">
    /// The store threw it, and the store is a <see cref="CapableInMemoryKeyStore"/> that is
    /// disposed or whose backend is disposed.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// This signer's own check refused what the store returned: a <c>null</c> task, or a signature
    /// that is malformed, not low-S, or does not recover to this signer's public key. A signature
    /// the store itself refuses reaches the caller as the store's <see cref="KeyStoreException"/>
    /// with <see cref="KeyStoreError.Unavailable"/> instead; from
    /// <see cref="CapableInMemoryKeyStore"/> its inner exception is the
    /// <see cref="CryptographicException"/> from the store's check.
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
        var signature = await CallStoreAsync(
                static (store, request, token) => store.SignAsync(request, token),
                new KeySignRequest(_alias, _instanceId, _spec.Algorithm, storeData),
                "signing request",
                ct)
            .ConfigureAwait(false);

        if (signature is null || signature.Length == 0)
            throw new CryptographicException("The key store returned an empty signature.");

        // Before the copy, so a store that returns an oversized array costs no copy of it.
        if (!_signatureLength.Admits(signature.Length))
            throw new CryptographicException(
                $"The key store returned a {signature.Length}-byte signature; '{_spec.Algorithm.Value}' signatures are " +
                $"{(_signatureLength.Exact ? "exactly" : "at most")} {_signatureLength.Bound} bytes.");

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

        // The DER cause is named for the three DER identifiers only: for any other identifier it
        // would name an encoding the algorithm does not use.
        if (!verified)
            throw new CryptographicException(
                "The key store returned a signature that does not verify under this signer's public key; " +
                (KeyStoreAlgorithmTable.IsNistDerSignature(_spec)
                    ? "the store may have signed with a different key or returned a non-canonical DER encoding."
                    : "the store may have signed with a different key."));

        return copy;
    }

    private async Task<RecoverableSignature> SignDigestAndCheckAsync(
        byte[] verificationDigest, byte[] storeDigest, CancellationToken ct)
    {
        var produced = await CallStoreAsync(
                static (store, request, token) => store.SignDigestAsync(request, token),
                new KeySignDigestRequest(_alias, _instanceId, storeDigest),
                "digest-signing request",
                ct)
            .ConfigureAwait(false);

        return RecoverableSignatureCheck.CopyAndCheck(verificationDigest, _publicKey, produced);
    }

    /// <summary>
    /// Calls the store and classifies what it throws, whether it throws from the call itself or
    /// through the task it returns (see the class remarks). Only the store's call and the await of
    /// its task are inside the classified regions; a <c>null</c> task is detected between them and
    /// reported as this signer's own <see cref="CryptographicException"/>.
    /// </summary>
    private async Task<TResult> CallStoreAsync<TRequest, TResult>(
        Func<ICapableKeyStore, TRequest, CancellationToken, Task<TResult>> call,
        TRequest request,
        string what,
        CancellationToken ct)
    {
        Task<TResult>? pending;
        try
        {
            pending = call(_store, request, ct);
        }
        catch (Exception ex) when (!PassesThrough(ex, ct))
        {
            throw StoreFailed(ex, what);
        }

        if (pending is null)
            throw new CryptographicException($"The key store returned no task for the {what}.");

        try
        {
            return await pending.ConfigureAwait(false);
        }
        catch (Exception ex) when (!PassesThrough(ex, ct))
        {
            throw StoreFailed(ex, what);
        }
    }

    /// <summary>
    /// Whether an exception the store threw passes through unchanged. Evaluated in an exception
    /// filter, so the token and the store's disposal are read when the exception is caught.
    /// </summary>
    private bool PassesThrough(Exception ex, CancellationToken ct) => ex switch
    {
        // The store's documented signals: the instance is gone (the rebinding outcome), and the
        // portable taxonomy, with its retry hint.
        KeyNotFoundException or KeyStoreException => true,

        // "Cancellation never lies": honored only when the caller actually cancelled.
        OperationCanceledException => ct.IsCancellationRequested,

        // A disposal this signer can confirm. It cannot see inside any other store, so a disposal
        // another store reports is a claim it cannot check.
        ObjectDisposedException => _store is CapableInMemoryKeyStore { IsDisposed: true },

        _ => false,
    };

    private static KeyStoreException StoreFailed(Exception ex, string what) => new(
        KeyStoreError.Unavailable,
        $"The key store failed the {what} this signer made, with an exception outside its documented " +
        "signals. The store's exception is the inner exception.",
        ex);

    /// <summary>
    /// Refuses a public key this signer could not verify against. For the EC key types that is a
    /// value that is not a SEC1 point on the curve, in either form; for Ed25519 and BLS12-381 it is
    /// a length the type does not allow.
    /// </summary>
    private static void RequireVerifiablePublicKey(KeyType keyType, byte[] publicKey, string paramName)
    {
        switch (keyType)
        {
            case KeyType.P256:
            case KeyType.P384:
            case KeyType.P521:
            case KeyType.Secp256k1:
                try
                {
                    // Validation only. The signer keeps the form it was given, the form the store
                    // advertises, so its public key and multibase match the store's info.
                    _ = keyType.ToUncompressed(publicKey);
                }
                catch (ArgumentException ex)
                {
                    throw new ArgumentException(
                        $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.PublicKey)} ({publicKey.Length} bytes) is not a valid " +
                        $"{keyType} public key: expected a compressed or uncompressed SEC1 point on the curve.",
                        paramName, ex);
                }

                return;

            case KeyType.Ed25519:
            case KeyType.X25519:
            case KeyType.Bls12381G1:
            case KeyType.Bls12381G2:
                if (!keyType.IsValidKeyLength(publicKey.Length))
                    throw new ArgumentException(
                        $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.PublicKey)} is {publicKey.Length} bytes, " +
                        $"which is not a valid {keyType} public key length.",
                        paramName);
                return;

            // The constructor refuses a value outside the enum before this runs; this arm is for a
            // member appended to the enum without an arm here.
            default:
                throw new ArgumentException($"Unsupported key type: {keyType}", paramName);
        }
    }
}
