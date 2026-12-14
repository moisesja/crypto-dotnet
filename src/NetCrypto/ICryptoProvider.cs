using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// Low-level cryptographic operations. Application code should use <see cref="ISigner"/> instead.
/// </summary>
/// <remarks>
/// The in-memory stores and <see cref="KeyPairSigner"/> give an injected provider a call-scoped
/// private-key copy for signing or key agreement. They wipe that copy when the call exits.
/// Providers are trusted with the contents of the key during the operation. Provider instances
/// used by concurrent callers must support overlapping calls. In particular, ordinary signing
/// calls through <see cref="KeyPairSigner"/> can overlap even when they share one key pair.
/// </remarks>
public interface ICryptoProvider
{
    /// <summary>
    /// Sign data with the algorithm bound to <paramref name="keyType"/>. NIST-curve ECDSA
    /// (P-256, P-384, P-521) signatures are returned in DER form for back-compat. Callers
    /// that need IEEE P1363 (JOSE / COSE / WebAuthn) should use the
    /// <see cref="Sign(KeyType, ReadOnlySpan{byte}, ReadOnlySpan{byte}, EcdsaSignatureFormat)"/>
    /// overload.
    /// </summary>
    /// <exception cref="DllNotFoundException">The default BLS implementation cannot load blst
    /// when importing the 32-byte private key for signing.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> cannot sign:
    /// <see cref="KeyType.X25519"/>, or a value outside the enum. <see cref="DefaultCryptoProvider"/>
    /// names <paramref name="keyType"/>, and names <paramref name="privateKey"/> for a private key
    /// that is not valid for the key type.</exception>
    byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data);

    /// <summary>
    /// Verify a signature: DER for NIST-curve ECDSA (P-256, P-384, P-521), and the
    /// algorithm-native format for the other key types, which for secp256k1 is 64-byte compact
    /// <c>R‖S</c>. Use the <see cref="Verify(KeyType, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte}, EcdsaSignatureFormat)"/>
    /// overload to verify NIST-curve IEEE P1363 signatures.
    /// </summary>
    /// <remarks>
    /// <para>
    /// BLS verification requires compressed encodings. A G1 public key is 48 bytes with a
    /// 96-byte G2 signature. A G2 public key is 96 bytes with a 48-byte G1 signature.
    /// Either overload returns <c>false</c> for an uncompressed key or signature.
    /// </para>
    /// <para>
    /// <b>DER is strict.</b> For P-256, P-384 and P-521 a DER signature is accepted only as the
    /// DER encoding of <c>SEQUENCE { INTEGER r, INTEGER s }</c> with <c>r</c> and <c>s</c>
    /// positive, so each <c>(r, s)</c> has exactly one accepted spelling. This method returns
    /// <c>false</c>, and does not throw, for a missing or an extra leading zero byte on <c>r</c> or
    /// <c>s</c> (without its zero byte, a value whose first byte is <c>0x80</c> or more is
    /// negative), a negative or zero value, a length not in its shortest form, any element other
    /// than the two <c>INTEGER</c>s, and any byte after the <c>SEQUENCE</c>.
    /// <see cref="DefaultCryptoProvider"/> applies this rule before the platform verifier runs, so
    /// the answer is the same on every operating system (issue #83).
    /// </para>
    /// <para>
    /// <b>ECDSA signatures are still not unique per message.</b> For every ECDSA key type here
    /// (P-256/384/521 and secp256k1), both <c>(R, S)</c> and <c>(R, n-S)</c> are valid signatures
    /// over the same key and message, and this method accepts both: strict DER fixes how a pair is
    /// written, not which pair. Never treat accepted signature bytes as a unique identifier:
    /// keying a replay cache, deduplication set, or idempotency check on them is defeated by
    /// re-submitting the other signature. Bind replay protection to the message (a nonce, JTI, or
    /// digest), not to the signature.
    /// </para>
    /// <para>
    /// secp256k1 uses fixed-width 64-byte compact <c>R‖S</c> and signing emits low-S, but
    /// verification accepts high-S too, for RFC 8812 ES256K interoperability (issue #23). Neither
    /// RFC 8812 nor FIPS 186-5 imposes a low-S rule; it is a Bitcoin/BIP-62 convention. Protocols
    /// that genuinely require BIP-62/EIP-2 canonical signatures must enforce <c>S ≤ n/2</c>
    /// themselves at their own boundary — as <see cref="KeyInstanceSigner"/> does for recoverable output.
    /// </para>
    /// <para>
    /// <b>secp256k1 public keys.</b> <see cref="DefaultCryptoProvider"/> decodes a secp256k1 key
    /// only in the SEC1 grammar <see cref="KeyTypeExtensions.ToUncompressed"/> accepts: compressed
    /// (33 bytes, prefix <c>0x02</c> or <c>0x03</c>) or uncompressed (65 bytes, prefix <c>0x04</c>).
    /// It returns <c>false</c> for a hybrid encoding (prefix <c>0x06</c> or <c>0x07</c>), even of
    /// the signing key's own point (issue #83).
    /// </para>
    /// </remarks>
    /// <exception cref="TypeInitializationException">The default BLS implementation cannot
    /// initialize its native point decoder, for example because blst is missing. A wrong length
    /// or a clear compression bit on either input returns <c>false</c> before that decoder runs.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> cannot verify:
    /// <see cref="KeyType.X25519"/>, or a value outside the enum. Or, for Ed25519, P-256, P-384 or
    /// P-521, <paramref name="publicKey"/> has a length or SEC1 prefix the key type does not allow.
    /// <see cref="DefaultCryptoProvider"/> names the parameter at fault. It returns <c>false</c> for a
    /// secp256k1 or BLS12-381 public key it cannot decode, and for a NIST point of the right length
    /// that is not on the curve.</exception>
    bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);

    /// <summary>
    /// Sign data with an explicit NIST-curve ECDSA signature format. The other key types
    /// (Ed25519, secp256k1, BLS12-381) ignore <paramref name="format"/> and return their
    /// algorithm-native wire format — secp256k1 already returns 64-byte compact (R‖S),
    /// which matches <see cref="EcdsaSignatureFormat.IeeeP1363"/>.
    /// </summary>
    /// <exception cref="DllNotFoundException">The default BLS implementation cannot load blst
    /// when importing the 32-byte private key for signing.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> cannot sign:
    /// <see cref="KeyType.X25519"/>, or a value outside the enum. Or <paramref name="format"/> is not
    /// a defined <see cref="EcdsaSignatureFormat"/>. <see cref="DefaultCryptoProvider"/> names the
    /// parameter at fault, <paramref name="format"/> whenever it is one of them, and names
    /// <paramref name="privateKey"/> for a private key that is not valid for the key type.</exception>
    byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format);

    /// <summary>
    /// Verify a NIST-curve ECDSA signature in the specified format. A DER signature passed
    /// with <see cref="EcdsaSignatureFormat.IeeeP1363"/> (or vice versa) returns
    /// <c>false</c> — not an exception. The other key types (Ed25519, secp256k1, BLS12-381) ignore
    /// <paramref name="format"/>.
    /// </summary>
    /// <remarks>
    /// For secp256k1, <paramref name="format"/> is ignored and the signature is always fixed-width
    /// compact <c>R‖S</c>. For P-256, P-384 and P-521, <see cref="EcdsaSignatureFormat.Der"/> is
    /// strict exactly as on the other overload — one accepted encoding per <c>(r, s)</c>, and
    /// <c>false</c> for any other spelling — and <see cref="EcdsaSignatureFormat.IeeeP1363"/> takes
    /// exactly twice the field length (64, 96 or 132 bytes). As with the other overload, every
    /// ECDSA key type accepts both <c>(R, S)</c> and <c>(R, n-S)</c> over the same key and message,
    /// so signature bytes are still not a unique identifier — see
    /// <see cref="Verify(KeyType, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
    /// for what that means for replay caches and canonicality-sensitive protocols.
    /// </remarks>
    /// <exception cref="TypeInitializationException">The default BLS implementation cannot
    /// initialize its native point decoder, for example because blst is missing. A wrong length
    /// or a clear compression bit on either input returns <c>false</c> before that decoder runs.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> cannot verify:
    /// <see cref="KeyType.X25519"/>, or a value outside the enum. Or <paramref name="format"/> is not
    /// a defined <see cref="EcdsaSignatureFormat"/>. Or <paramref name="publicKey"/> is refused as by
    /// the other overload. <see cref="DefaultCryptoProvider"/> names the parameter at fault,
    /// <paramref name="format"/> whenever it is one of them.</exception>
    bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, EcdsaSignatureFormat format);

    /// <summary>
    /// Performs X25519 key agreement and returns an HKDF-SHA256-derived 32-byte key. Convenience wrapper
    /// for the common DIDComm/did:peer use case. Prefer <see cref="DeriveSharedSecret"/> when the caller
    /// needs to apply its own KDF (Concat KDF, HKDF with custom info, KMAC, etc.) or when working with
    /// the NIST P-curves.
    /// </summary>
    byte[] KeyAgreement(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey);

    /// <summary>
    /// Compute the raw ECDH shared secret "Z" between a local private key and a remote public key
    /// on the same curve. No KDF, no truncation, no normalization is applied. Callers are responsible
    /// for applying their own key-derivation function (Concat KDF, HKDF, KMAC, etc.) to the returned
    /// bytes before using them as keying material.
    /// </summary>
    /// <param name="keyType">
    /// One of: <see cref="KeyType.X25519"/>, <see cref="KeyType.P256"/>, <see cref="KeyType.P384"/>.
    /// (P-521 added in issue #61.) Other key types throw <see cref="ArgumentException"/>.
    /// </param>
    /// <param name="privateKey">Raw private key bytes for <paramref name="keyType"/>.</param>
    /// <param name="publicKey">Remote public key in the canonical encoding for <paramref name="keyType"/>:
    /// raw 32 bytes for X25519; SEC1 compressed (0x02/0x03 || X) or uncompressed (0x04 || X || Y) for NIST curves.</param>
    /// <returns>The raw ECDH shared secret "Z": 32 bytes for X25519 and P-256; 48 bytes for P-384 (X-coordinate of the shared point).</returns>
    /// <exception cref="ArgumentException">If <paramref name="keyType"/> is not an ECDH-capable curve.</exception>
    /// <exception cref="CryptographicException">If key agreement fails (e.g. invalid point, mismatched curve).</exception>
    /// <remarks>
    /// This is a low-level primitive. Apply a NIST SP 800-56A-conformant KDF (Concat KDF, HKDF, KMAC)
    /// before using the output as keying material. See RFC 7518 §4.6 for the JOSE ECDH-ES binding.
    /// </remarks>
    byte[] DeriveSharedSecret(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey);
}

/// <summary>
/// BBS signature operations (multi-message, selective disclosure, ZKPs).
/// Separated from <see cref="ICryptoProvider"/> because BBS operates over an ordered
/// set of messages rather than a single byte span.
/// </summary>
/// <remarks>
/// <para>
/// <b>Empty shapes are valid input.</b> draft-irtf-cfrg-bbs-signatures-10 makes both the message
/// list and the disclosed-index list optional, defaulting to empty. Every implementation of this
/// interface must therefore accept an empty message list in <see cref="Sign"/> and
/// <see cref="Verify"/> (a signature over the <c>header</c> alone), and an empty revealed set in
/// <see cref="DeriveProof"/> and <see cref="VerifyProof"/>, over zero or more signed messages (a
/// proof that discloses no message). An empty list is not a list holding one empty message: the
/// two are signed differently and do not verify as each other.
/// </para>
/// <para>
/// The W3C <c>bbs-2023</c> cryptosuite needs both: it signs only the non-mandatory statements
/// as messages and binds the mandatory ones through the header, so a credential whose every
/// statement is mandatory signs no message, and a holder who shows only the mandatory group
/// reveals none.
/// </para>
/// </remarks>
public interface IBbsCryptoProvider
{
    /// <summary>The BBS ciphersuite this provider instance operates with.</summary>
    BbsCiphersuite Ciphersuite { get; }

    /// <summary>
    /// Whether the BBS implementation is usable on the current platform. A capability
    /// probe — never throws. When <c>false</c> (the native library could not be loaded),
    /// the signature and proof operations throw <see cref="BbsUnavailableException"/>.
    /// </summary>
    bool IsAvailable { get; }

    /// <summary>
    /// Sign an ordered set of messages using a BLS12-381 G2 private key.
    /// </summary>
    /// <param name="privateKey">32-byte BLS12-381 secret scalar, borrowed for the duration of this
    /// call. Providers must treat it as read-only. <see cref="CapableInMemoryKeyStore"/> supplies
    /// a temporary copy and wipes it as the call finishes.</param>
    /// <param name="messages">
    /// The ordered set of messages to sign. May be empty: the signature then covers
    /// <paramref name="header"/> alone. With no messages and an empty header the signature
    /// carries no application data at all — it shows only that this key signed the empty
    /// statement.
    /// </param>
    /// <param name="header">
    /// Optional BBS signature <c>header</c> (draft-irtf-cfrg-bbs-signatures). Fixed by the
    /// signer at sign time and bound into the signature: <see cref="Verify"/> and any derived
    /// proof only succeed when the same <paramref name="header"/> is supplied. Application data
    /// committed here cannot be dropped or altered by the holder — e.g. the W3C <c>bbs-2023</c>
    /// cryptosuite binds its mandatory-disclosure group into the header. Distinct from the
    /// <c>presentationHeader</c> on <see cref="DeriveProof"/>/<see cref="VerifyProof"/>, which the
    /// holder chooses at derive time. Defaults to empty (no header bound).
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="messages"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="privateKey"/> has the wrong length, or <paramref name="messages"/>
    /// reports a negative count, contains a <see langword="null"/> element, or exceeds the
    /// maximum supported encoded byte array length.
    /// </exception>
    /// <exception cref="BbsUnavailableException">The native BBS library failed to load.</exception>
    /// <exception cref="CryptographicException">Public key derivation or signing failed.</exception>
    byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages,
        ReadOnlySpan<byte> header = default);

    /// <summary>
    /// Verify a BBS signature against the full set of messages.
    /// </summary>
    /// <remarks>
    /// On receipt, the holder must call this method with the independently trusted issuer key,
    /// the full ordered signed messages and the signature header. Reject a signature that fails
    /// verification before storing or using it. The
    /// <see href="https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-signatures-15.html#section-3.6.3">BBS Signature Scheme draft-15 (§3.6.3)</see>
    /// requires receipt verification for unlinkability and recommends reverifying before every
    /// presentation when the holder does not trust credential storage.
    /// </remarks>
    /// <param name="publicKey">96-byte BLS12-381 G2 public key of the signer.</param>
    /// <param name="signature">The 80-byte BBS signature to verify.</param>
    /// <param name="messages">
    /// The full ordered set of messages that was signed; empty for a signature made over no
    /// messages.
    /// </param>
    /// <param name="header">
    /// The same BBS signature <c>header</c> that was supplied to <see cref="Sign"/>. Verification
    /// fails (returns <c>false</c>) if it differs from the header bound at sign time. Defaults to
    /// empty.
    /// </param>
    /// <returns>
    /// <c>true</c> for a valid signature, otherwise <c>false</c>, including a signature of the
    /// wrong length or with a zero scalar.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="messages"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="publicKey"/> has the wrong length, or <paramref name="messages"/>
    /// reports a negative count, contains a <see langword="null"/> element, or exceeds the
    /// maximum supported encoded byte array length.
    /// </exception>
    /// <exception cref="BbsUnavailableException">The native BBS library failed to load.</exception>
    bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages,
        ReadOnlySpan<byte> header = default);

    /// <summary>
    /// Derive a zero-knowledge proof that selectively discloses only the messages
    /// at the specified indices, without revealing the original signature.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The holder must call <see cref="Verify"/> on receipt of the issuer's signature, using
    /// the independently trusted issuer <paramref name="publicKey"/>, the full ordered
    /// <paramref name="messages"/> and the signed <paramref name="header"/>. Reject a signature
    /// that fails verification before storing or using it. Reverify before presenting when the
    /// holder does not trust credential storage, as recommended by the BBS draft.
    /// </para>
    /// <para>
    /// This method generates a proof without verifying <paramref name="signature"/>. Given a
    /// decodable signature and otherwise valid derivation inputs, a mismatch with the supplied
    /// key, messages or header still produces a proof. <see cref="VerifyProof"/> rejects it
    /// for those inputs.
    /// With nothing revealed, no disclosed message exposes the mismatch.
    /// </para>
    /// <para>
    /// <see cref="DefaultBbsCryptoProvider"/> rejects signatures whose <c>A</c> is the identity
    /// point of G1 or whose scalar <c>e</c> is zero, and rejects the identity public key
    /// (draft-irtf-cfrg-bbs-signatures-10 §4.2.4.3 and §4.2.4.6). These are decode failures
    /// and no proof is returned.
    /// </para>
    /// <para>
    /// For <see cref="BbsCiphersuite.Bls12381Sha256"/> the proof is 272 bytes plus 32 bytes for
    /// each message that is not revealed, so it is largest when
    /// <paramref name="revealedIndices"/> is empty.
    /// </para>
    /// </remarks>
    /// <param name="publicKey">96-byte BLS12-381 G2 public key of the signer.</param>
    /// <param name="signature">The 80-byte BBS signature over <paramref name="messages"/>.</param>
    /// <param name="messages">The full ordered set of signed messages; empty if none were signed.</param>
    /// <param name="revealedIndices">
    /// Indices of the messages to disclose, in strictly ascending order and in range
    /// (draft-10 §3.5.3). May be empty over zero or more messages. See <see cref="VerifyProof"/>
    /// for the guarantees of a proof that discloses no message.
    /// </param>
    /// <param name="presentationHeader">
    /// The BBS presentation header (<c>ph</c>) — chosen by the holder at derive time, typically the
    /// verifier's challenge/nonce so a captured proof cannot be replayed. Bound into the proof and
    /// must be supplied unchanged to <see cref="VerifyProof"/>. Distinct from
    /// <paramref name="header"/>.
    /// </param>
    /// <param name="header">
    /// The same BBS signature <c>header</c> that was bound at <see cref="Sign"/> time. It is
    /// committed by the derived proof, so <see cref="VerifyProof"/> fails unless the same value is
    /// supplied there. Defaults to empty.
    /// </param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="signature"/>, <paramref name="messages"/>, or
    /// <paramref name="revealedIndices"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="publicKey"/> or <paramref name="signature"/> has the wrong length.
    /// <paramref name="messages"/> contains a <see langword="null"/> element. Either list reports
    /// a negative count or exceeds the maximum supported encoded byte array length; an index list
    /// that exceeds it is reported before any message is read. An index in
    /// <paramref name="revealedIndices"/> repeats or follows a greater index.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// An index in <paramref name="revealedIndices"/> falls outside <paramref name="messages"/>.
    /// </exception>
    /// <exception cref="BbsUnavailableException">
    /// The native BBS library failed to load.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Native proof generation failed, for example because the key or signature could not be decoded.
    /// </exception>
    byte[] DeriveProof(
        ReadOnlySpan<byte> publicKey,
        byte[] signature,
        IReadOnlyList<byte[]> messages,
        IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader,
        ReadOnlySpan<byte> header = default);

    /// <summary>
    /// Verify a derived proof against the revealed messages.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>What a proof that reveals nothing shows.</b> With <paramref name="revealedMessages"/>
    /// and <paramref name="revealedIndices"/> both empty, <c>true</c> means the prover knew a
    /// valid signature under <paramref name="publicKey"/> over <paramref name="header"/> and
    /// some list of messages, and made the proof for <paramref name="presentationHeader"/>.
    /// </para>
    /// <para>
    /// It does not show what any of those messages are: the header is then the only signed
    /// content this call checks, and with an empty header too, <c>true</c> means only that this
    /// key signed some list of that many messages. It does not show who is presenting the proof
    /// — BBS proofs carry no holder binding, and a captured proof is replayable unless
    /// <paramref name="presentationHeader"/> is a value the verifier chose. Whether a disclosure
    /// that reveals nothing is acceptable is the caller's decision; this method does not refuse
    /// one.
    /// </para>
    /// <para>
    /// The number of signed messages is not hidden. For
    /// <see cref="BbsCiphersuite.Bls12381Sha256"/> a proof is 272 bytes plus 32 bytes for each
    /// message that is not revealed, so its length gives the count of hidden messages.
    /// </para>
    /// <para>
    /// <b>Rejected encodings.</b> A proof whose <c>Abar</c>, <c>Bbar</c> or <c>D</c> is the
    /// identity point of G1 does not verify, nor does any proof under the identity public key
    /// (draft-irtf-cfrg-bbs-signatures-10 §4.2.4.5 and §4.2.4.6). With <c>Abar</c> and
    /// <c>Bbar</c> both the identity, the pairing check holds for every key and the rest of a
    /// proof can be solved from the public key alone; <see cref="DefaultBbsCryptoProvider"/>
    /// before 1.8.0 accepted such forgeries (issue #51).
    /// </para>
    /// <para>
    /// <b>The sender of a proof chooses how much work this call does.</b> Verification costs one
    /// generator and one scalar multiplication for each message the proof covers: the revealed
    /// ones, plus the hidden ones its length implies. An implementation that verifies proofs from
    /// untrusted senders should bound that count. <see cref="DefaultBbsCryptoProvider"/> returns
    /// <c>false</c>, without calling the native library, for a proof that covers more than
    /// <see cref="DefaultBbsCryptoProvider.MaxProofMessageCount"/> messages (4096 by default;
    /// issue #56). It validates the revealed messages first. While reading the indices, it returns
    /// <c>false</c> for the first index out of order or repeated. If an otherwise ascending index
    /// makes the encoding too long, it throws <see cref="ArgumentException"/> naming
    /// <paramref name="revealedIndices"/>. Once both lists pass validation, unequal counts return
    /// <c>false</c> before either list is encoded.
    /// </para>
    /// </remarks>
    /// <param name="publicKey">96-byte BLS12-381 G2 public key of the signer.</param>
    /// <param name="proof">
    /// The proof bytes produced by <see cref="DeriveProof"/>. For
    /// <see cref="BbsCiphersuite.Bls12381Sha256"/> a proof of any length other than 272 bytes plus a
    /// whole number of 32-byte scalars does not verify (draft-irtf-cfrg-bbs-signatures-10 §4.2.4.5),
    /// including a valid proof with bytes appended.
    /// </param>
    /// <param name="revealedMessages">
    /// Only the disclosed messages, in the same order as <paramref name="revealedIndices"/> — that
    /// is, in ascending order of index; empty for a proof that discloses none.
    /// </param>
    /// <param name="revealedIndices">
    /// The indices the proof discloses, in strictly ascending order, each matching the message at
    /// the same position in <paramref name="revealedMessages"/>; empty for a proof that discloses
    /// none. draft-10 §3.5.4 takes them in ascending order, and a proof presented with its
    /// indices in any other order, or with an index repeated, does not verify.
    /// </param>
    /// <param name="presentationHeader">
    /// The BBS presentation header (<c>ph</c>) that was supplied to <see cref="DeriveProof"/>.
    /// Verification fails if it differs.
    /// </param>
    /// <param name="header">
    /// The BBS signature <c>header</c> bound at <see cref="Sign"/>/<see cref="DeriveProof"/> time.
    /// Verification fails if it differs from the header committed by the proof. Defaults to empty.
    /// </param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="proof"/>, <paramref name="revealedMessages"/>, or
    /// <paramref name="revealedIndices"/> is <see langword="null"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="publicKey"/> has the wrong length, or <paramref name="revealedMessages"/>
    /// contains a <see langword="null"/> element. Either list reports a negative count or exceeds
    /// the maximum supported encoded byte array length.
    /// </exception>
    /// <exception cref="BbsUnavailableException">The native BBS library failed to load.</exception>
    bool VerifyProof(
        ReadOnlySpan<byte> publicKey,
        byte[] proof,
        IReadOnlyList<byte[]> revealedMessages,
        IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader,
        ReadOnlySpan<byte> header = default);
}
