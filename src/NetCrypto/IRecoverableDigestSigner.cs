namespace NetCrypto;

/// <summary>
/// Signs a caller-supplied 32-byte digest with a recoverable ECDSA signature, without the
/// private key necessarily being extractable — the recoverable counterpart to
/// <see cref="ISigner"/>, abstracting over <see cref="Secp256k1Recoverable.Sign"/> so that
/// HSM/key-store-held keys can produce EVM signatures too. The digest is signed as-is: no
/// hashing is applied by the implementation. In this library the capability is secp256k1-only
/// (Ed25519 and BLS signatures have no recovery-id concept).
/// </summary>
/// <remarks>
/// <para>
/// <b>Boundary (PRD FR-12 ruling):</b> implementations return the <i>raw</i> recovery id
/// (0–3) only. EVM <c>v</c>-encoding — legacy <c>27 + recid</c> or EIP-155
/// <c>35 + recid + 2·chainId</c> — and the Keccak-256 digest computation itself are the
/// wallet layer's responsibility and are deliberately absent from this library.
/// </para>
/// <para>
/// <b>Validity, not identical bytes.</b> The contract is a <em>valid</em> recoverable
/// signature: a 64-byte <c>R‖S</c> with <c>S ≤ n/2</c> and a raw recovery id 0–3 that recovers,
/// over the given digest, to <see cref="PublicKey"/>. All three implementations in this library
/// check that recovery before they return a signature: <see cref="KeyStoreSigner"/> and
/// <see cref="KeyInstanceSigner"/> against their snapshot of the public key, and
/// <see cref="KeyPairSigner"/> against its <see cref="KeyPair"/>'s public half, so a pair
/// assembled from mismatched halves gets a <see cref="System.Security.Cryptography.CryptographicException"/>.
/// The contract does not promise the same bytes when the same digest is signed again: an
/// implementation backed by an HSM or KMS may choose a random nonce on every call.
/// To validate a result, check that the signature is 64 bytes, its recovery id is 0–3 and its
/// <c>S</c> is at most <c>n/2</c> (recovery alone also accepts the high-S twin, see
/// <see cref="Secp256k1Recoverable.RecoverPublicKey"/>), then recover the public key from it over
/// the digest you asked to have signed, in the SEC1 form of the key you expect (compressed when it
/// is 33 bytes; that method's default is uncompressed), and compare the two byte for byte. A
/// recovery that throws means the result is invalid. Recovery cannot tell a retry from a second signing of
/// the same digest, since both recover to the same key, so to recognize or deduplicate an operation
/// use your application's own request id, never the signature bytes or the recovered key. In this library <see cref="KeyPairSigner"/>
/// is deterministic (RFC 6979 nonces, through <see cref="Secp256k1Recoverable.Sign"/>).
/// <see cref="KeyInstanceSigner"/> and <see cref="KeyStoreSigner"/> return what their store
/// produced, so they are deterministic exactly when the store is, as
/// <see cref="CapableInMemoryKeyStore"/> and <see cref="InMemoryKeyStore"/> are.
/// </para>
/// </remarks>
public interface IRecoverableDigestSigner
{
    /// <summary>The type of the key backing this signer.</summary>
    KeyType KeyType { get; }

    /// <summary>The public key bytes (always available, even for HSM-backed signers).</summary>
    ReadOnlyMemory<byte> PublicKey { get; }

    /// <summary>
    /// Signs a caller-supplied 32-byte digest as-is (no internal hashing; for EVM flows the
    /// caller computes the Keccak-256 digest). For HSM-backed signers, this delegates to the
    /// secure enclave without the private key ever leaving the device. The digest content is
    /// opaque to the signer — no semantic validation is performed (an all-zero digest is a
    /// valid ECDSA input); only its length is checked.
    /// </summary>
    /// <param name="digest32">The 32-byte digest to sign (e.g. a Keccak-256 hash computed by the caller).</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>
    /// A valid recoverable signature: the 64-byte compact <c>R‖S</c>, low-S normalized
    /// (<c>S ≤ n/2</c>), and the raw recovery id 0–3, which together recover to
    /// <see cref="PublicKey"/> over <paramref name="digest32"/>; the library's implementations
    /// check that recovery before returning. Signing the same digest again may give different
    /// bytes; see the remarks on <see cref="IRecoverableDigestSigner"/> for how to validate a
    /// result and how to recognize a repeated operation.
    /// </returns>
    /// <exception cref="ArgumentException"><paramref name="digest32"/> is not 32 bytes.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Among other
    /// implementation-specific causes: the implementation produced, or was handed, a signature
    /// that is not a valid result as defined above. The library's three implementations throw it
    /// rather than return such a signature.</exception>
    /// <exception cref="NotSupportedException">The backing key's type does not support
    /// recoverable ECDSA (non-secp256k1 in this library).</exception>
    Task<RecoverableSignature> SignDigestAsync(ReadOnlyMemory<byte> digest32, CancellationToken ct = default);
}
