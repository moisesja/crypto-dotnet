namespace NetCrypto;

/// <summary>
/// NetCrypto's key-store contract: a store that can describe itself, scope itself, identify its
/// key instances, make its mutations safely retryable, and name the algorithm and encoding of
/// every operation — what a production custody backend (cloud KMS, HSM, encrypted software
/// keystore) needs in order to sit behind one interface without its consumer inventing a
/// parallel signer surface downstream.
/// </summary>
/// <remarks>
/// <para>
/// Every operation that touches a key names it by alias <em>and</em> by
/// <see cref="KeyInstanceId"/>, except <see cref="GetInfoAsync(string, CancellationToken)"/> and
/// <see cref="ListKeysAsync(CancellationToken)"/>, which are how a caller learns the instance an
/// alias currently holds. A caller opts into nothing: this is the only key-store interface.
/// </para>
/// <para>
/// 2.0.0 removed the alias-only <c>IKeyStore</c> interface this one used to extend (issue #118),
/// together with <c>InMemoryKeyStore</c> and <c>KeyStoreSigner</c>. Its alias-only info lookup
/// moved here as <see cref="GetInfoAsync(string, CancellationToken)"/>; every other member has a
/// request-based replacement. 2.0.0 also added
/// <see cref="SignDigestAsync(KeySignDigestRequest, CancellationToken)"/>,
/// <see cref="CreateSignerAsync(string, KeyInstanceId, KeyStoreAlgorithmId, CancellationToken)"/>
/// and <see cref="ListKeysAsync(CancellationToken)"/> (issue #117). None of these has a default
/// implementation, so an implementation written against 1.x must add the three #117 members. Its
/// <c>GetInfoAsync(alias)</c>, written for <c>IKeyStore</c>, now implements this interface's (an
/// explicit <c>IKeyStore.GetInfoAsync</c> implementation must be rewritten), and its other
/// alias-only members belong to no interface any more.
/// </para>
/// <para>
/// It adds no export operation anywhere. Discovery, info, and mutation results expose
/// public material and metadata only — the defining property of a key store is preserved.
/// No KDF and no protocol semantics enter either:
/// <see cref="DeriveSharedSecretAsync(KeyAgreementRequest, CancellationToken)"/>
/// returns raw Z, and BBS keeps its draft-pinned meaning.
/// </para>
/// <para><b>The contract, beyond the shape:</b></para>
/// <list type="number">
/// <item><description>
/// <b>Discovery honesty is bidirectional.</b> Every advertised
/// <see cref="KeyStoreCapability"/> genuinely works; every unadvertised combination fails with
/// <see cref="KeyStoreError.Unsupported"/> <em>before</em> key creation, signing, or agreement
/// — never a silent downgrade of algorithm, curve, hash, or encoding.
/// </description></item>
/// <item><description>
/// <b>Algorithm ids bind the observable encoding.</b> A request signs the exact supplied bytes
/// under exactly the requested advertised algorithm; a mismatch between the request's algorithm
/// and the addressed key fails before backend work.
/// </description></item>
/// <item><description>
/// <b>Instance identity is immutable and never reused.</b> Generate and import mint a fresh
/// <see cref="KeyInstanceId"/>; delete makes it permanently unusable; re-creating the alias
/// yields a different one, so a stale reference fails instead of silently signing under a
/// different key.
/// </description></item>
/// <item><description>
/// <b>Namespace scoping is least-privilege.</b> An instance sees only its
/// <see cref="NamespaceId"/>, through every member.
/// </description></item>
/// <item><description>
/// <b>Mutations are durably idempotent.</b> Identity is
/// <c>(<see cref="NamespaceId"/>, <see cref="KeyMutationKind"/>, <see cref="KeyOperationId"/>)</c>.
/// Same id and same request replays the original result; same id and a different request is
/// <see cref="KeyStoreError.IdempotencyConflict"/>.
/// </description></item>
/// <item><description>
/// <b>Cancellation never lies.</b> Before irreversible acceptance, cancellation has no effect
/// on state and surfaces as <see cref="OperationCanceledException"/>. After acceptance begins,
/// the call returns success, definite failure, or <see cref="KeyStoreError.OutcomeUnknown"/> —
/// never cancellation as an implied rollback.
/// </description></item>
/// <item><description>
/// <b>Import transfers ownership exactly once</b>, through
/// <see cref="TransferableKeyMaterial"/>, and only where advertised.
/// </description></item>
/// <item><description>
/// <b>Bounds are finite.</b> Every sign, digest-sign, BBS, and agreement capability carries a
/// positive finite <see cref="KeyStoreCapability.MaxInputBytes"/>; oversize input fails before
/// backend work. For <see cref="KeyStoreOperation.SignDigest"/> the bound is the digest's fixed
/// 32 bytes, and a digest of any other length is an argument fault.
/// </description></item>
/// <item><description>
/// <b>Produced output speaks for the advertised key.</b> Before a signature from a
/// request-based member reaches the caller, the store checks it against the public key it
/// advertises for the addressed key instance, through a verifier independent of whatever
/// produced it. That covers the recoverable output of
/// <see cref="SignDigestAsync(KeySignDigestRequest, CancellationToken)"/> too: its shape, low-S,
/// and recovery to that public key. Failure is <see cref="KeyStoreError.Unavailable"/>.
/// </description></item>
/// <item><description>
/// <b>Errors are portable.</b> Routed operations surface <see cref="KeyStoreException"/>; no
/// vendor SDK exception type leaks. Argument faults remain parameter-named
/// <see cref="ArgumentException"/>s.
/// </description></item>
/// </list>
/// </remarks>
public interface ICapableKeyStore : IKeyStoreCapabilityProvider
{
    /// <summary>
    /// The least-privilege scope this instance operates within. Every operation is confined to
    /// it, and it participates
    /// in mutation identity so the same <see cref="KeyOperationId"/> cannot collide across
    /// namespaces on one backend.
    /// </summary>
    KeyStoreNamespaceId NamespaceId { get; }

    /// <summary>Creates a new key inside the store, idempotently.</summary>
    /// <param name="request">The generation request, carrying its idempotency key.</param>
    /// <param name="ct">A token to cancel the operation before acceptance.</param>
    /// <returns>
    /// The created key's public metadata in <see cref="KeyMutationResult.Info"/>, including its
    /// instance id (<c>Info.InstanceId</c>), with <see cref="KeyMutationResult.Replayed"/>
    /// indicating whether this call did the work or matched an earlier one.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// The request's operation id or alias is empty, over-long, or contains control characters,
    /// or its key type is not a defined <see cref="KeyType"/>. <see cref="KeyGenerateRequest"/>
    /// refuses an undefined key type itself, on construction, in an object initializer and in a
    /// <c>with</c> expression; the store checks again, naming <paramref name="request"/>, for a
    /// request built without that accessor.
    /// </exception>
    /// <exception cref="KeyStoreException">
    /// The store does not advertise generation for this key type
    /// (<see cref="KeyStoreError.Unsupported"/>), the operation id was used for a different
    /// request (<see cref="KeyStoreError.IdempotencyConflict"/>), or the backend failed.
    /// </exception>
    Task<KeyMutationResult> GenerateAsync(KeyGenerateRequest request, CancellationToken ct = default);

    /// <summary>
    /// Transfers externally-generated key material into the store, idempotently and one way.
    /// </summary>
    /// <remarks>
    /// The material is read exactly once, at acceptance, after which the caller's
    /// <see cref="TransferableKeyMaterial"/> is permanently unreadable. A failure before
    /// acceptance leaves it usable for one retry. A recognized replay never reads the secret at
    /// all.
    /// </remarks>
    /// <param name="request">The import request, carrying its idempotency key and the material.</param>
    /// <param name="ct">A token to cancel the operation before acceptance.</param>
    /// <returns>
    /// The imported key's public metadata in <see cref="KeyMutationResult.Info"/>, including its
    /// instance id (<c>Info.InstanceId</c>).
    /// </returns>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="request"/> or its <see cref="KeyImportRequest.Material"/> is <c>null</c>.
    /// </exception>
    /// <exception cref="ArgumentException">The request's operation id or alias is invalid.</exception>
    /// <exception cref="ObjectDisposedException">The material has already been consumed or disposed.</exception>
    /// <exception cref="KeyStoreException">
    /// The store does not advertise import for this key type
    /// (<see cref="KeyStoreError.Unsupported"/>), the operation id was used for a different
    /// request (<see cref="KeyStoreError.IdempotencyConflict"/>), or the backend failed.
    /// </exception>
    Task<KeyMutationResult> ImportAsync(KeyImportRequest request, CancellationToken ct = default);

    /// <summary>Destroys a specific key instance, idempotently.</summary>
    /// <param name="request">The delete request, carrying its idempotency key and the target instance.</param>
    /// <param name="ct">A token to cancel the operation before acceptance.</param>
    /// <returns>
    /// Whether a key was destroyed, and whether this call matched an earlier delete. Nothing
    /// matching the alias and instance id is <see cref="KeyDeleteResult.Deleted"/> <c>false</c>,
    /// not an exception.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">The request's operation id, alias, or instance id is invalid.</exception>
    /// <exception cref="KeyStoreException">
    /// The operation id was used for a different request
    /// (<see cref="KeyStoreError.IdempotencyConflict"/>), or the backend failed.
    /// </exception>
    Task<KeyDeleteResult> DeleteAsync(KeyDeleteRequest request, CancellationToken ct = default);

    /// <summary>
    /// Reads the durable receipt for a mutation — how an ambiguous call is reconciled without
    /// re-issuing it.
    /// </summary>
    /// <remarks>
    /// Side-effect-free. Receipts survive restart and are visible from every node serving the
    /// namespace, for at least 24 hours and never less than the configured retry horizon.
    /// </remarks>
    /// <param name="kind">Which kind of mutation to look up.</param>
    /// <param name="operationId">The idempotency key the mutation was issued under.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>
    /// The receipt, or <c>null</c> only when the backend can definitively prove no acceptance
    /// was retained. A <c>null</c> that merely means "I cannot tell" is a contract violation —
    /// that case is <see cref="KeyStoreError.Unavailable"/>.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="operationId"/> is invalid, or <paramref name="kind"/> is not a defined
    /// <see cref="KeyMutationKind"/>.
    /// </exception>
    /// <exception cref="KeyStoreException">The backend failed.</exception>
    Task<KeyMutationOutcome?> GetMutationOutcomeAsync(
        KeyMutationKind kind, KeyOperationId operationId, CancellationToken ct = default);

    // RS0026 (two public overloads with optional parameters): the instance-checked overload below
    // also defaults its token. Overload resolution is unambiguous — GetInfoAsync(alias) and
    // GetInfoAsync(alias, default) bind to this one, as the target-typing remark on the other
    // overload explains. This is the change RS0026 warns about: in 1.x this interface declared
    // only the instance-checked overload, so GetInfoAsync(alias, default) through it bound there
    // and threw ArgumentException(instanceId); recompiled against 2.0.0 it binds here. Accepted
    // for the 2.0.0 major and documented in the CHANGELOG; through CapableInMemoryKeyStore, which
    // declared both overloads since 1.6.0, the binding is unchanged (issue #118).
#pragma warning disable RS0026
    /// <summary>
    /// Gets public metadata for whatever key instance an alias currently holds, including its
    /// <see cref="StoredKeyInfo.InstanceId"/>: the alias-only lookup through which a caller first
    /// learns the instance to name in every other request.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A returned info always carries the <see cref="KeyInstanceId"/> the store minted when it
    /// generated or imported that key, the same id
    /// <see cref="GetInfoAsync(string, KeyInstanceId, CancellationToken)"/> and
    /// <see cref="ListKeysAsync(CancellationToken)"/> report for it. Because the lookup names no
    /// instance, it cannot tell a caller that the alias was deleted and re-created since it last
    /// looked: compare the returned id with the one you hold, or use the instance-checked overload.
    /// </para>
    /// <para>
    /// <c>GetInfoAsync(alias, default)</c> binds here, not to the instance-checked overload: with
    /// <c>default</c> taken as the token, this overload needs no default argument filled in, and
    /// C# prefers it. Before 2.0.0 this interface did not declare this overload, so the same call
    /// through it bound to the instance-checked one and threw <see cref="ArgumentException"/>.
    /// Write <c>GetInfoAsync(alias)</c> for discovery and
    /// <c>GetInfoAsync(alias, instanceId: id)</c> for the identity check.
    /// </para>
    /// </remarks>
    /// <param name="alias">The alias to look up, within this instance's namespace.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>
    /// The metadata of the key the alias holds, with its instance id (never <c>default</c>); or <c>null</c> when
    /// the alias holds no key in this namespace.
    /// </returns>
    /// <exception cref="ArgumentException"><paramref name="alias"/> is invalid.</exception>
    /// <exception cref="KeyStoreException">The backend failed.</exception>
    Task<StoredKeyInfo?> GetInfoAsync(string alias, CancellationToken ct = default);
#pragma warning restore RS0026

    /// <summary>
    /// Gets public metadata for a specific key instance, so a caller can confirm the alias
    /// still holds the key it thinks it does.
    /// </summary>
    /// <remarks>
    /// Pass a <see cref="KeyInstanceId"/> value, not a bare <c>default</c> literal:
    /// <c>GetInfoAsync(alias, default)</c> is target-typed to the alias-only
    /// <see cref="GetInfoAsync(string, CancellationToken)"/> overload — which is the right
    /// reading of "no instance supplied", but is the alias-only lookup, without the instance
    /// check. Any expression actually typed as <see cref="KeyInstanceId"/> binds here and is
    /// validated.
    /// </remarks>
    /// <param name="alias">The alias to look up, within this instance's namespace.</param>
    /// <param name="instanceId">The key instance the caller expects the alias to hold.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>
    /// The metadata, or <c>null</c> when the alias does not exist <em>or</em> holds a different
    /// key instance. For a query, the nullable return is the failure channel; the operations
    /// that would otherwise sign under the wrong key throw instead.
    /// </returns>
    /// <exception cref="ArgumentException"><paramref name="alias"/> or <paramref name="instanceId"/> is invalid.</exception>
    /// <exception cref="KeyStoreException">The backend failed.</exception>
    Task<StoredKeyInfo?> GetInfoAsync(string alias, KeyInstanceId instanceId, CancellationToken ct = default);

    /// <summary>
    /// Lists every key in this instance's namespace, each with its alias, key type, public key,
    /// and <see cref="KeyInstanceId"/>: the request-based replacement for the removed alias-only
    /// <c>IKeyStore.ListAsync</c>, and the way a caller discovers every instance id the namespace
    /// holds.
    /// </summary>
    /// <remarks>
    /// Every returned <see cref="StoredKeyInfo.InstanceId"/> is the id the store
    /// minted when it generated or imported that key. Keys in other namespaces are never
    /// listed. The order is unspecified by this interface. Paging is out of scope: the result is
    /// unbounded.
    /// </remarks>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>
    /// The public metadata of every key in the namespace; empty when the namespace holds none.
    /// </returns>
    /// <exception cref="KeyStoreException">The backend failed.</exception>
    Task<IReadOnlyList<StoredKeyInfo>> ListKeysAsync(CancellationToken ct = default);

    /// <summary>
    /// Signs the exact supplied bytes with a stored key, under an explicitly named advertised
    /// algorithm and encoding.
    /// </summary>
    /// <param name="request">The signing request.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>The signature, in the encoding the request's algorithm identifier names.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// The request's alias, instance id, or algorithm id is invalid, or
    /// <see cref="KeySignRequest.Data"/> exceeds the advertised
    /// <see cref="KeyStoreCapability.MaxInputBytes"/>.
    /// </exception>
    /// <exception cref="KeyNotFoundException">
    /// The alias holds no key in this namespace, or holds a different key instance than the
    /// request names.
    /// </exception>
    /// <exception cref="KeyStoreException">
    /// The algorithm is not advertised or does not match the key
    /// (<see cref="KeyStoreError.Unsupported"/>), or the backend failed.
    /// </exception>
    Task<byte[]> SignAsync(KeySignRequest request, CancellationToken ct = default);

    /// <summary>
    /// Signs a caller-supplied 32-byte digest as-is with a stored secp256k1 key, producing a
    /// recoverable signature: the request-based replacement for the removed alias-only
    /// <c>IKeyStore.SignDigestAsync</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No hashing is applied: the digest is signed exactly as supplied, so for EVM flows the
    /// caller computes the Keccak-256 digest. The result is a 64-byte low-S <c>R‖S</c> and the
    /// raw recovery id 0–3; EVM <c>v</c>-encoding is the wallet layer's job.
    /// </para>
    /// <para>
    /// Before returning, a store checks the result through a verifier independent of whatever
    /// produced it: the signature is 64 bytes, the recovery id is 0–3, <c>S</c> is at most
    /// <c>n/2</c>, and the signature recovers to the public key the store advertises for the
    /// addressed instance (FR-7b rule 11). A result that fails is
    /// <see cref="KeyStoreError.Unavailable"/>, never returned.
    /// </para>
    /// <para>
    /// A key that is not secp256k1, or a store that does not advertise
    /// <see cref="KeyStoreOperation.SignDigest"/> for the key's type, is refused with
    /// <see cref="KeyStoreError.Unsupported"/> before anything is signed.
    /// </para>
    /// <para>
    /// The contract is a valid signature, not identical bytes: signing the same digest again may
    /// give a different valid signature, because a store backed by an HSM or KMS may choose a
    /// random nonce on every call. To validate a result, check that the signature is 64 bytes, its
    /// recovery id is 0–3 and its <c>S</c> is at most <c>n/2</c> (recovery alone also accepts the
    /// high-S twin), then recover the public key from it over the digest you asked to have signed,
    /// in the SEC1 form of the instance's public key (compressed when it is 33 bytes), and compare
    /// the two byte for byte. A recovery that throws means the result is invalid. Recovery
    /// cannot tell a retry from a second signing of the same digest, since both recover to the same
    /// key, so to recognize or deduplicate an operation use your application's own request id,
    /// never the signature bytes or the recovered key. <see cref="CapableInMemoryKeyStore"/> uses
    /// RFC 6979 nonces through <see cref="Secp256k1Recoverable.Sign"/>, so its signatures are
    /// deterministic.
    /// </para>
    /// </remarks>
    /// <param name="request">The digest-signing request.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>
    /// A valid recoverable signature: the 64-byte compact <c>R‖S</c>, low-S normalized
    /// (<c>S ≤ n/2</c>), and the raw recovery id 0–3, which together recover to the public key the
    /// store advertises for the instance, over <see cref="KeySignDigestRequest.Digest32"/>.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// The request's alias or instance id is invalid, or
    /// <see cref="KeySignDigestRequest.Digest32"/> is not exactly 32 bytes.
    /// </exception>
    /// <exception cref="KeyNotFoundException">
    /// The alias holds no key in this namespace, or holds a different key instance than the
    /// request names.
    /// </exception>
    /// <exception cref="KeyStoreException">
    /// The key is not secp256k1, or the store does not advertise digest signing for its type
    /// (<see cref="KeyStoreError.Unsupported"/>); or the backend failed, including a produced
    /// signature that fails the check above (<see cref="KeyStoreError.Unavailable"/>).
    /// </exception>
    Task<RecoverableSignature> SignDigestAsync(KeySignDigestRequest request, CancellationToken ct = default);

    /// <summary>
    /// Creates a signer bound to one key instance and one advertised
    /// <see cref="KeyStoreOperation.Sign"/> algorithm: the request-based replacement for the
    /// removed alias-only <c>IKeyStore.CreateSignerAsync</c> and its <c>KeyStoreSigner</c>.
    /// </summary>
    /// <remarks>
    /// Every signing call the returned signer makes is a request-based call against the instance
    /// named here, so once the alias is deleted and re-created the signer fails with
    /// <see cref="KeyNotFoundException"/> instead of signing with the new key.
    /// <see cref="KeyInstanceSigner"/> is the signer a store can return; its constructor is
    /// public for that reason.
    /// </remarks>
    /// <param name="alias">The alias of the key, within this instance's namespace.</param>
    /// <param name="instanceId">The key instance the signer is bound to.</param>
    /// <param name="algorithm">
    /// The advertised <see cref="KeyStoreOperation.Sign"/> algorithm the signer signs with, which
    /// also fixes the encoding of every signature it returns.
    /// </param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>A signer for the instance.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="alias"/>, <paramref name="instanceId"/>, or <paramref name="algorithm"/>
    /// is malformed.
    /// </exception>
    /// <exception cref="KeyNotFoundException">
    /// The alias holds no key in this namespace, or holds a different key instance.
    /// </exception>
    /// <exception cref="KeyStoreException">
    /// The algorithm is not an advertised <see cref="KeyStoreOperation.Sign"/> algorithm, or does
    /// not match the key (<see cref="KeyStoreError.Unsupported"/>), or the backend failed.
    /// </exception>
    Task<ISigner> CreateSignerAsync(
        string alias, KeyInstanceId instanceId, KeyStoreAlgorithmId algorithm, CancellationToken ct = default);

    /// <summary>
    /// Produces a BBS multi-message signature with a stored BLS12-381 G2 key — the
    /// by-reference counterpart to <see cref="IBbsCryptoProvider.Sign"/>, which takes a raw
    /// private scalar and therefore excludes exactly the keys a custody store exists to hold.
    /// </summary>
    /// <remarks>
    /// An empty <see cref="KeyBbsSignRequest.Messages"/> list is valid input, exactly as it is
    /// for <see cref="IBbsCryptoProvider.Sign"/>: the signature then covers
    /// <see cref="KeyBbsSignRequest.Header"/> alone. A store that advertises
    /// <see cref="KeyStoreOperation.BbsSign"/> must accept it rather than report an argument
    /// fault.
    /// </remarks>
    /// <param name="request">The BBS signing request.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>The BBS signature.</returns>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="request"/> or its <see cref="KeyBbsSignRequest.Messages"/> is <c>null</c>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// The request's alias, instance id, or algorithm id is invalid; the message list reports a
    /// negative <c>Count</c> or one above the store's message-count bound (its <c>Count</c> is
    /// untrusted, and a byte bound cannot limit a count of zero-byte messages); or the total
    /// message and header size exceeds the advertised
    /// <see cref="KeyStoreCapability.MaxInputBytes"/>. An empty message list is not a fault.
    /// </exception>
    /// <exception cref="KeyNotFoundException">
    /// The alias holds no key in this namespace, or holds a different key instance.
    /// </exception>
    /// <exception cref="KeyStoreException">
    /// BBS is not advertised for this key (<see cref="KeyStoreError.Unsupported"/>) — including
    /// when the platform has no BBS implementation — or the backend failed.
    /// </exception>
    Task<byte[]> SignBbsAsync(KeyBbsSignRequest request, CancellationToken ct = default);

    /// <summary>Validate a holder commitment and blind-sign it using an advertised issuer key.</summary>
    /// <param name="request">The key reference, algorithm, issuer inputs and holder commitment.</param>
    /// <param name="ct">A token to cancel before the signing key is read.</param>
    /// <returns>The 80-byte blind signature.</returns>
    /// <exception cref="ArgumentException">The request or its commitment proof is invalid.</exception>
    /// <exception cref="KeyStoreException">The operation is unsupported or the backend failed.</exception>
    Task<byte[]> SignBbsBlindAsync(KeyBbsBlindSignRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        throw new KeyStoreException(KeyStoreError.Unsupported, "This store does not support blind BBS signing.");
    }

    /// <summary>Validate a pseudonym commitment and issue a signature using an advertised issuer key.</summary>
    /// <param name="request">The key reference, profile, issuer inputs and holder commitment.</param>
    /// <param name="ct">A token to cancel before the signing key is read.</param>
    /// <returns>The 80-byte signature. Send the supplied issuer entropy with it to the holder.</returns>
    /// <exception cref="ArgumentException">The request, commitment or issuer entropy is invalid.</exception>
    /// <exception cref="KeyStoreException">The operation is unsupported or the backend failed.</exception>
    Task<byte[]> SignBbsPseudonymAsync(KeyBbsPseudonymSignRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        throw new KeyStoreException(KeyStoreError.Unsupported, "This store does not support BBS pseudonym signing.");
    }

    /// <summary>
    /// Performs ECDH against a stored key-agreement key under an explicitly named advertised
    /// algorithm, returning the raw shared secret Z.
    /// </summary>
    /// <remarks>
    /// No KDF is applied — apply a NIST SP 800-56A-conformant one before using the result as
    /// keying material, exactly as with <see cref="ICryptoProvider.DeriveSharedSecret"/>.
    /// </remarks>
    /// <param name="request">The key-agreement request.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>The raw shared secret Z.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// The request's alias, instance id, or algorithm id is invalid, the peer public key
    /// exceeds the advertised <see cref="KeyStoreCapability.MaxInputBytes"/>, or the peer public
    /// key is malformed for the curve.
    /// </exception>
    /// <exception cref="KeyNotFoundException">
    /// The alias holds no key in this namespace, or holds a different key instance.
    /// </exception>
    /// <exception cref="KeyStoreException">
    /// The algorithm is not advertised or does not match the key
    /// (<see cref="KeyStoreError.Unsupported"/>), or the backend failed.
    /// </exception>
    Task<byte[]> DeriveSharedSecretAsync(KeyAgreementRequest request, CancellationToken ct = default);
}
