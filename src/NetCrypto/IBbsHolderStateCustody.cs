namespace NetCrypto;

/// <summary>Durable custody of Blind BBS draft-05 holder-binding state, by reference.</summary>
/// <remarks>
/// <para>
/// The caller keeps two reference strings: the holder-binding secret's, once per wallet, and each issuance's,
/// next to the credential it produced. The secrets stay in the <see cref="IBbsHolderStateStore"/> the
/// application supplied. Handles returned here are ordinary <see cref="IBbsHolderBindingCommitment"/> instances,
/// so <see cref="IBbsHolderBindingProvider.VerifyHolderBindingSignature"/> and
/// <see cref="IBbsHolderBindingProvider.DeriveHolderBindingProof"/> accept them as they are. They are built-in
/// handles: use them with <see cref="DefaultBbsCryptoProvider"/> or the holder-binding service
/// <c>AddNetCrypto()</c> registers over it.
/// </para>
/// <para>
/// <b>Association.</b> Each issuance belongs to the holder secret it was created under. Opening it needs both
/// references. Opening it with another secret's reference throws <see cref="KeyNotFoundException"/>. Another
/// issuance of the same secret opens, but the issuer's signature for this credential does not verify with it,
/// and a proof derived from it does not verify.
/// </para>
/// <para>
/// <b>Disposal and deletion.</b> Disposing a handle wipes its in-memory copies of the secrets. It does not touch
/// the store. Deleting removes the persisted record, and a handle opened earlier keeps working until it is
/// disposed: deletion is not revocation. After the secret is deleted, no issuance can be created or opened under
/// it, because both operations read the secret's record on every call. Issuance records are not deleted with it:
/// delete each by its own reference. Delete operations need no native BBS library.
/// </para>
/// <para>
/// <b>Errors.</b> A malformed or <c>default</c> reference is an <see cref="ArgumentException"/> naming the
/// parameter. A record that is missing, or that belongs to other state, is <see cref="KeyNotFoundException"/>.
/// A record that fails NetCrypto's checks is <see cref="KeyStoreException"/> with
/// <see cref="KeyStoreError.Unavailable"/>. Store faults are classified as <see cref="IBbsHolderStateStore"/>
/// describes. Creating and opening without the native holder-binding library throw
/// <see cref="BbsUnavailableException"/>, and a native generation failure on create is
/// <see cref="System.Security.Cryptography.CryptographicException"/>.
/// </para>
/// </remarks>
public interface IBbsHolderBindingCustody
{
    /// <summary>Whether the native library provides holder binding, so that create and open can succeed.</summary>
    bool IsHolderBindingAvailable { get; }

    /// <summary>Generates a holder-binding secret and stores it.</summary>
    /// <param name="ct">A token to cancel the operation before the store accepts the record.</param>
    /// <returns>The new secret's reference.</returns>
    /// <exception cref="BbsUnavailableException">The native holder-binding library is unavailable.</exception>
    /// <exception cref="KeyStoreException">The store failed.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Native generation failed.</exception>
    Task<BbsHolderBindingSecretReference> CreateHolderBindingSecretAsync(CancellationToken ct = default);

    /// <summary>Creates and stores a fresh issuance commitment for a stored holder-binding secret.</summary>
    /// <param name="secret">The holder-binding secret to commit to.</param>
    /// <param name="ct">A token to cancel the operation before the store accepts the record.</param>
    /// <returns>A live handle. Send its <see cref="IBbsHolderBindingCommitment.CommitmentWithProof"/> to the
    /// issuer, and store its <see cref="IBbsStoredHolderBindingCommitment.Reference"/> with the credential.</returns>
    /// <exception cref="ArgumentException"><paramref name="secret"/> is <c>default</c>.</exception>
    /// <exception cref="KeyNotFoundException">The store holds no secret under <paramref name="secret"/>.</exception>
    /// <exception cref="BbsUnavailableException">The native holder-binding library is unavailable.</exception>
    /// <exception cref="KeyStoreException">The record failed NetCrypto's checks, or the store failed.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Native generation failed.</exception>
    Task<IBbsStoredHolderBindingCommitment> CreateHolderBindingCommitmentAsync(
        BbsHolderBindingSecretReference secret, CancellationToken ct = default);

    /// <summary>Reopens one issuance's state, for receipt verification or presentation after a restart.</summary>
    /// <remarks>
    /// The checks on read cover each record's shape, identity and scalar ranges. They do not prove that the stored
    /// secret, blinding factor and commitment belong together, and proof generation does not check the signature.
    /// So verify the stored credential with <see cref="IBbsHolderBindingProvider.VerifyHolderBindingSignature"/>
    /// on the reopened handle before deriving from it, as on receipt. <see cref="IBbsHolderBindingCommitment.CommitmentWithProof"/>
    /// returns the stored public commitment as stored.
    /// </remarks>
    /// <param name="secret">The holder-binding secret the issuance was created under.</param>
    /// <param name="issuance">The issuance to reopen.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>A live handle for the issuance.</returns>
    /// <exception cref="ArgumentException">A reference is <c>default</c>.</exception>
    /// <exception cref="KeyNotFoundException">Either record is missing, or the issuance belongs to another
    /// secret.</exception>
    /// <exception cref="BbsUnavailableException">The native holder-binding library is unavailable.</exception>
    /// <exception cref="KeyStoreException">A record failed NetCrypto's checks, or the store failed.</exception>
    Task<IBbsStoredHolderBindingCommitment> OpenHolderBindingCommitmentAsync(
        BbsHolderBindingSecretReference secret, BbsHolderBindingIssuanceReference issuance, CancellationToken ct = default);

    /// <summary>Deletes one issuance's stored state, so it can no longer be opened. Handles already in memory are
    /// unaffected and can still present until disposed: deletion does not revoke the credential.</summary>
    /// <param name="issuance">The issuance to delete.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>Whether the store held a record under the reference.</returns>
    /// <exception cref="ArgumentException"><paramref name="issuance"/> is <c>default</c>.</exception>
    /// <exception cref="KeyStoreException">The store failed.</exception>
    Task<bool> DeleteHolderBindingCommitmentAsync(BbsHolderBindingIssuanceReference issuance, CancellationToken ct = default);

    /// <summary>Deletes a stored holder-binding secret. No issuance can then be created or opened under it. Handles
    /// already in memory are unaffected.</summary>
    /// <param name="secret">The secret to delete.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>Whether the store held a record under the reference.</returns>
    /// <exception cref="ArgumentException"><paramref name="secret"/> is <c>default</c>.</exception>
    /// <exception cref="KeyStoreException">The store failed.</exception>
    Task<bool> DeleteHolderBindingSecretAsync(BbsHolderBindingSecretReference secret, CancellationToken ct = default);
}

/// <summary>Durable custody of BBS per-verifier pseudonym state, in addition to holder-binding state.</summary>
/// <remarks>
/// <para>
/// NetCrypto stores the prover's nym secret and each issuance's commitment state. It does not store the finalized
/// credential. After a restart, reopen the issuance and call
/// <see cref="IBbsPseudonymProvider.VerifyAndFinalizePseudonym"/> again with the issuer's public key, the
/// signature, the issuer entropy, the messages and the header, which the caller kept with the credential.
/// Opening checks the records but not the issuer's signature: that call verifies it, so use the credential only
/// if it returns one. Finalizing is deterministic, so the credential presents the same pseudonym for the same
/// verifier context as before the restart.
/// </para>
/// <para>
/// The issuance belongs to its nym secret and, for <see cref="BbsPseudonymProfile.HolderBindingPseudonym"/>, to
/// its holder-binding secret. Reopening needs exactly those references: a wrong secret, a holder-binding
/// reference for the plain profile, or none for the holder-binding profile is
/// <see cref="KeyNotFoundException"/>. Disposal, deletion and errors follow <see cref="IBbsHolderBindingCustody"/>.
/// </para>
/// </remarks>
public interface IBbsPseudonymCustody : IBbsHolderBindingCustody
{
    /// <summary>Whether the native library provides pseudonyms, so that their create and open can succeed.</summary>
    bool IsPseudonymAvailable { get; }

    /// <summary>Generates a prover nym secret and stores it.</summary>
    /// <param name="ct">A token to cancel the operation before the store accepts the record.</param>
    /// <returns>The new secret's reference.</returns>
    /// <exception cref="BbsUnavailableException">The native pseudonym library is unavailable.</exception>
    /// <exception cref="KeyStoreException">The store failed.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Native generation failed.</exception>
    Task<BbsPseudonymSecretReference> CreatePseudonymSecretAsync(CancellationToken ct = default);

    /// <summary>Creates and stores a fresh pseudonym issuance commitment.</summary>
    /// <param name="secret">The prover nym secret to commit to.</param>
    /// <param name="holderBinding">A stored holder-binding secret to bind as well, or <c>null</c> for the plain
    /// pseudonym profile.</param>
    /// <param name="ct">A token to cancel the operation before the store accepts the record.</param>
    /// <returns>A live handle. Its <see cref="IBbsPseudonymCommitment.Profile"/> follows
    /// <paramref name="holderBinding"/>.</returns>
    /// <exception cref="ArgumentException">A reference is <c>default</c>.</exception>
    /// <exception cref="KeyNotFoundException">The store holds no record under a supplied reference.</exception>
    /// <exception cref="BbsUnavailableException">The native pseudonym library is unavailable.</exception>
    /// <exception cref="KeyStoreException">A record failed NetCrypto's checks, or the store failed.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Native generation failed.</exception>
    Task<IBbsStoredPseudonymCommitment> CreatePseudonymCommitmentAsync(BbsPseudonymSecretReference secret,
        BbsHolderBindingSecretReference? holderBinding = null, CancellationToken ct = default);

    /// <summary>Reopens one pseudonym issuance's state after a restart.</summary>
    /// <remarks>
    /// The checks on read cover each record's shape, identity and scalar ranges. They do not prove that the stored
    /// secrets, blinding factor and commitment belong together, and opening does not verify the issuer's signature.
    /// Pass the handle to <see cref="IBbsPseudonymProvider.VerifyAndFinalizePseudonym"/> and use the credential only
    /// if the call returns one: <c>null</c> means the signature does not verify with this state and the data
    /// supplied. That check covers the secrets and the blinding factor, not the commitment:
    /// <see cref="IBbsPseudonymCommitment.CommitmentWithProof"/> returns the stored public commitment as stored.
    /// For <see cref="BbsPseudonymProfile.HolderBindingPseudonym"/>, keep this handle undisposed until you have
    /// derived every presentation from that credential, which uses the holder-binding secret copy the handle owns.
    /// </remarks>
    /// <param name="secret">The prover nym secret the issuance was created under.</param>
    /// <param name="issuance">The issuance to reopen.</param>
    /// <param name="holderBinding">The holder-binding secret the issuance was created under, or <c>null</c> for
    /// the plain pseudonym profile.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>A live handle to pass to <see cref="IBbsPseudonymProvider.VerifyAndFinalizePseudonym"/>.</returns>
    /// <exception cref="ArgumentException">A reference is <c>default</c>.</exception>
    /// <exception cref="KeyNotFoundException">A record is missing, or the issuance belongs to other
    /// secrets.</exception>
    /// <exception cref="BbsUnavailableException">The native pseudonym library is unavailable.</exception>
    /// <exception cref="KeyStoreException">A record failed NetCrypto's checks, or the store failed.</exception>
    Task<IBbsStoredPseudonymCommitment> OpenPseudonymCommitmentAsync(BbsPseudonymSecretReference secret,
        BbsPseudonymIssuanceReference issuance, BbsHolderBindingSecretReference? holderBinding = null,
        CancellationToken ct = default);

    /// <summary>Deletes one pseudonym issuance's stored state, so it can no longer be opened. Handles and finalized
    /// credentials already in memory are unaffected: deletion does not revoke the credential.</summary>
    /// <param name="issuance">The issuance to delete.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>Whether the store held a record under the reference.</returns>
    /// <exception cref="ArgumentException"><paramref name="issuance"/> is <c>default</c>.</exception>
    /// <exception cref="KeyStoreException">The store failed.</exception>
    Task<bool> DeletePseudonymCommitmentAsync(BbsPseudonymIssuanceReference issuance, CancellationToken ct = default);

    /// <summary>Deletes a stored prover nym secret. No issuance can then be created or opened under it. Handles and
    /// finalized credentials already in memory are unaffected.</summary>
    /// <param name="secret">The secret to delete.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>Whether the store held a record under the reference.</returns>
    /// <exception cref="ArgumentException"><paramref name="secret"/> is <c>default</c>.</exception>
    /// <exception cref="KeyStoreException">The store failed.</exception>
    Task<bool> DeletePseudonymSecretAsync(BbsPseudonymSecretReference secret, CancellationToken ct = default);
}

/// <summary>A live holder-binding issuance handle that also names its stored state.</summary>
/// <remarks>Disposing it wipes the copies of the blinding factor and the holder-binding secret it owns.</remarks>
public interface IBbsStoredHolderBindingCommitment : IBbsHolderBindingCommitment
{
    /// <summary>The holder-binding secret this issuance belongs to.</summary>
    BbsHolderBindingSecretReference Secret { get; }

    /// <summary>This issuance's reference. Store it with the credential.</summary>
    BbsHolderBindingIssuanceReference Reference { get; }
}

/// <summary>A live pseudonym issuance handle that also names its stored state.</summary>
/// <remarks>
/// Disposing it wipes the copies of the blinding factor and the secrets it owns. A
/// <see cref="BbsPseudonymProfile.HolderBindingPseudonym"/> credential finalized from it uses the holder-binding
/// secret copy this handle owns, so keep the handle live while you derive presentations from that credential.
/// </remarks>
public interface IBbsStoredPseudonymCommitment : IBbsPseudonymCommitment
{
    /// <summary>The prover nym secret this issuance belongs to.</summary>
    BbsPseudonymSecretReference Secret { get; }

    /// <summary>The holder-binding secret this issuance belongs to, or <c>null</c> for the plain profile.</summary>
    BbsHolderBindingSecretReference? HolderBinding { get; }

    /// <summary>This issuance's reference. Store it with the credential.</summary>
    BbsPseudonymIssuanceReference Reference { get; }
}
