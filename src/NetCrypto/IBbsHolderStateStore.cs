namespace NetCrypto;

/// <summary>
/// Persistence for Blind BBS holder state, supplied by the application or by an external key store.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="BbsHolderStateCustody"/> is the only caller. It decides every id, writes every record and reads
/// each one back. A store keeps records by id and treats their bytes as opaque. It never interprets, merges or
/// rewrites them.
/// </para>
/// <para>
/// <b>Records contain secrets in plaintext.</b> A holder-binding secret, a pseudonym secret and each issuance's
/// blinding factor are stored as they are. Protecting them at rest is the store's job, for example in an OS
/// keychain, under DPAPI, in an encrypted database, or as a secret wrapped by a KMS key. A store can also encrypt
/// each record before it writes it and decrypt it on read; NetCrypto needs only the same bytes back.
/// </para>
/// <para><b>The contract:</b></para>
/// <list type="bullet">
/// <item><description>Ids are ASCII strings of 36 characters drawn from lowercase letters, digits and <c>-</c>,
/// safe to use as file names and URL path segments. Compare them ordinally.</description></item>
/// <item><description><see cref="CreateAsync"/> never overwrites. NetCrypto mints a new random id for every
/// record, so an existing id means a fault; report it by throwing.</description></item>
/// <item><description><see cref="ReadAsync"/> returns exactly the bytes that were created under the id, or
/// <c>null</c> once the record has been deleted or never existed.</description></item>
/// <item><description><see cref="DeleteAsync"/> destroys the record. Wipe the bytes where the medium allows
/// it.</description></item>
/// <item><description>Buffer ownership: copy the <c>record</c> passed to <see cref="CreateAsync"/> before the
/// returned task completes, because NetCrypto wipes its buffer afterwards. NetCrypto reads nothing from that
/// buffer once it has handed it over, so a store that writes to it, for example to seal it in place, changes
/// nothing NetCrypto holds. The array <see cref="ReadAsync"/> returns belongs to NetCrypto from then on.
/// NetCrypto copies it and wipes it as soon as the read completes. Return a fresh array each time, and
/// preferably a pinned one (<c>GC.AllocateArray&lt;byte&gt;(length, pinned: true)</c>), so the garbage
/// collector cannot leave copies of it behind before then.</description></item>
/// <item><description>Faults: throw. <see cref="BbsHolderStateCustody"/> passes a <see cref="KeyStoreException"/>
/// through unchanged, and an <see cref="OperationCanceledException"/> when the caller's token is cancelled. It
/// reports anything else as <see cref="KeyStoreException"/> with <see cref="KeyStoreError.Unavailable"/> and
/// the store's exception as the inner exception.</description></item>
/// </list>
/// <para>
/// A create that fails ambiguously may leave a record under an id the caller never received. Each record
/// begins with the ASCII bytes <c>NCHB</c>, so a store that needs to reclaim such records can find them.
/// </para>
/// </remarks>
public interface IBbsHolderStateStore
{
    /// <summary>Stores a new record under an id that is not yet in use.</summary>
    /// <param name="id">The record id NetCrypto minted.</param>
    /// <param name="record">The record bytes. Copy them before the returned task completes.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>A task that completes once the record is durable.</returns>
    Task CreateAsync(string id, ReadOnlyMemory<byte> record, CancellationToken ct = default);

    /// <summary>Reads the record stored under an id.</summary>
    /// <param name="id">The record id.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>A fresh array that NetCrypto then owns and wipes, or <c>null</c> when no record exists.</returns>
    Task<byte[]?> ReadAsync(string id, CancellationToken ct = default);

    /// <summary>Deletes and destroys the record stored under an id.</summary>
    /// <param name="id">The record id.</param>
    /// <param name="ct">A token to cancel the operation.</param>
    /// <returns>Whether a record existed and was deleted.</returns>
    Task<bool> DeleteAsync(string id, CancellationToken ct = default);
}
