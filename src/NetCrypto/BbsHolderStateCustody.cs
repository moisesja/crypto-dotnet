using System.Security.Cryptography;
using NetCrypto.Native;

namespace NetCrypto;

/// <summary>
/// The built-in durable custody of Blind BBS holder-binding and pseudonym state, over an application-supplied
/// <see cref="IBbsHolderStateStore"/>.
/// </summary>
/// <remarks>
/// <para>
/// The service keeps no state of its own and is safe to share across threads when the store is. It never disposes
/// the store. It generates every secret and blinding factor natively, writes each record directly into a pinned
/// buffer, and wipes that buffer once the store's call completes. A new handle is built from that buffer before
/// the store sees it, so a store that writes to the buffer, for example to seal it in place, cannot change the
/// handle. Each array the store returns is copied into a pinned buffer the service owns and wiped at once; the
/// service checks and uses only its copy, and wipes that on every path.
/// </para>
/// <para>
/// Each member checks, in order: its arguments, native availability (create and open only), the cancellation
/// token, and then the store. Once the store has accepted a new record, the member returns the new reference or
/// handle and does not report cancellation.
/// </para>
/// <para>
/// Every record read back is checked before use (NFR-6): its exact length, the <c>NCHB</c> magic, version 1, the
/// kind the reference names, the id the reference names, the secrets it says it belongs to, and that each scalar
/// the native decoders read as a scalar is canonical and nonzero. A record that fails a check is
/// <see cref="KeyStoreException"/> with <see cref="KeyStoreError.Unavailable"/>.
/// </para>
/// </remarks>
public sealed class BbsHolderStateCustody : IBbsPseudonymCustody
{
    private readonly IBbsHolderStateStore _store;

    /// <summary>Creates a custody service over a persistence backend.</summary>
    /// <param name="store">The backend that keeps the records. The service does not take ownership of it.</param>
    /// <exception cref="ArgumentNullException"><paramref name="store"/> is <c>null</c>.</exception>
    public BbsHolderStateCustody(IBbsHolderStateStore store)
    {
        ArgumentNullException.ThrowIfNull(store);
        _store = store;
    }

    /// <summary>
    /// Test hook: called with each new issuance handle the moment it exists, before the store sees its record.
    /// The library never sets it. Without it a test cannot see that a handle the store refused was wiped.
    /// </summary>
    internal Action<IDisposable>? HandleCreated { get; init; }

    /// <inheritdoc />
    public bool IsHolderBindingAvailable => DefaultBbsCryptoProvider.HolderBindingSupported;

    /// <inheritdoc />
    public bool IsPseudonymAvailable => DefaultBbsCryptoProvider.PseudonymSupported;

    /// <inheritdoc />
    public async Task<BbsHolderBindingSecretReference> CreateHolderBindingSecretAsync(CancellationToken ct = default)
    {
        DefaultBbsCryptoProvider.EnsureHolderBindingAvailable();
        ct.ThrowIfCancellationRequested();
        var record = BbsHolderStateRecord.NewSecret(BbsStateReference.HolderBindingSecret, out var id);
        try
        {
            if (ZkryptiumNative.bbs_holder_binding_secret_gen(BbsHolderStateRecord.Secret(record)) != 0)
                throw new CryptographicException("BBS holder secret generation failed.");
            await CreateAsync(id, record, ct).ConfigureAwait(false);
            return new BbsHolderBindingSecretReference(id);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(record);
        }
    }

    /// <inheritdoc />
    public async Task<IBbsStoredHolderBindingCommitment> CreateHolderBindingCommitmentAsync(
        BbsHolderBindingSecretReference secret, CancellationToken ct = default)
    {
        BbsStateReference.HolderBindingSecret.Require(secret.Value, nameof(secret));
        DefaultBbsCryptoProvider.EnsureHolderBindingAvailable();
        ct.ThrowIfCancellationRequested();

        var secretRecord = await ReadAsync(secret.Value, ct).ConfigureAwait(false);
        try
        {
            BbsHolderStateRecord.ReadSecret(secretRecord, BbsStateReference.HolderBindingSecret, secret.Value);
            var record = BbsHolderStateRecord.NewHolderBindingIssuance(secret.Value, out var id);
            try
            {
                if (ZkryptiumNative.bbs_holder_binding_commit(BbsHolderStateRecord.Secret(secretRecord),
                        BbsHolderStateRecord.HolderBindingCommitment(record), BbsHolderStateRecord.HolderBindingBlind(record)) != 0)
                    throw new CryptographicException("BBS holder commitment generation failed.");
                // Built before the store sees the record, which it may change (NFR-6.3).
                var handle = StoredBbsHolderBindingCommitment.Create(secret, new BbsHolderBindingIssuanceReference(id),
                    BbsHolderStateRecord.Secret(secretRecord), BbsHolderStateRecord.HolderBindingCommitment(record),
                    BbsHolderStateRecord.HolderBindingBlind(record));
                return await CommitAsync(id, record, handle, ct).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(record);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretRecord);
        }
    }

    /// <inheritdoc />
    public async Task<IBbsStoredHolderBindingCommitment> OpenHolderBindingCommitmentAsync(
        BbsHolderBindingSecretReference secret, BbsHolderBindingIssuanceReference issuance, CancellationToken ct = default)
    {
        BbsStateReference.HolderBindingSecret.Require(secret.Value, nameof(secret));
        BbsStateReference.HolderBindingIssuance.Require(issuance.Value, nameof(issuance));
        DefaultBbsCryptoProvider.EnsureHolderBindingAvailable();
        ct.ThrowIfCancellationRequested();

        var secretRecord = await ReadAsync(secret.Value, ct).ConfigureAwait(false);
        try
        {
            var issuanceRecord = await ReadAsync(issuance.Value, ct).ConfigureAwait(false);
            try
            {
                BbsHolderStateRecord.ReadSecret(secretRecord, BbsStateReference.HolderBindingSecret, secret.Value);
                BbsHolderStateRecord.ReadHolderBindingIssuance(issuanceRecord, issuance.Value);
                if (!BbsHolderStateRecord.HolderBindingIssuanceBelongsTo(issuanceRecord, secret.Value))
                    throw NotAssociated();
                return StoredBbsHolderBindingCommitment.Create(secret, issuance, BbsHolderStateRecord.Secret(secretRecord),
                    BbsHolderStateRecord.HolderBindingCommitment(issuanceRecord),
                    BbsHolderStateRecord.HolderBindingBlind(issuanceRecord));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(issuanceRecord);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretRecord);
        }
    }

    /// <inheritdoc />
    public Task<bool> DeleteHolderBindingCommitmentAsync(BbsHolderBindingIssuanceReference issuance,
        CancellationToken ct = default) =>
        DeleteAsync(BbsStateReference.HolderBindingIssuance, issuance.Value, nameof(issuance), ct);

    /// <inheritdoc />
    public Task<bool> DeleteHolderBindingSecretAsync(BbsHolderBindingSecretReference secret, CancellationToken ct = default) =>
        DeleteAsync(BbsStateReference.HolderBindingSecret, secret.Value, nameof(secret), ct);

    /// <inheritdoc />
    public async Task<BbsPseudonymSecretReference> CreatePseudonymSecretAsync(CancellationToken ct = default)
    {
        DefaultBbsCryptoProvider.EnsurePseudonymAvailable();
        ct.ThrowIfCancellationRequested();
        var record = BbsHolderStateRecord.NewSecret(BbsStateReference.PseudonymSecret, out var id);
        try
        {
            // The native generator never returns zero, which the draft reserves for its default value.
            if (ZkryptiumNative.bbs_nym_secret_gen(BbsHolderStateRecord.Secret(record)) != 0)
                throw new CryptographicException("BBS pseudonym scalar generation failed.");
            await CreateAsync(id, record, ct).ConfigureAwait(false);
            return new BbsPseudonymSecretReference(id);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(record);
        }
    }

    /// <inheritdoc />
    public async Task<IBbsStoredPseudonymCommitment> CreatePseudonymCommitmentAsync(BbsPseudonymSecretReference secret,
        BbsHolderBindingSecretReference? holderBinding = null, CancellationToken ct = default)
    {
        BbsStateReference.PseudonymSecret.Require(secret.Value, nameof(secret));
        if (holderBinding is { } holderReference)
            BbsStateReference.HolderBindingSecret.Require(holderReference.Value, nameof(holderBinding));
        DefaultBbsCryptoProvider.EnsurePseudonymAvailable();
        ct.ThrowIfCancellationRequested();

        var nymRecord = await ReadAsync(secret.Value, ct).ConfigureAwait(false);
        try
        {
            var holderRecord = holderBinding is { } holder ? await ReadAsync(holder.Value, ct).ConfigureAwait(false) : null;
            try
            {
                BbsHolderStateRecord.ReadSecret(nymRecord, BbsStateReference.PseudonymSecret, secret.Value);
                if (holderRecord is not null)
                    BbsHolderStateRecord.ReadSecret(holderRecord, BbsStateReference.HolderBindingSecret, holderBinding!.Value.Value);
                var record = BbsHolderStateRecord.NewPseudonymIssuance(secret.Value, holderBinding?.Value, out var id,
                    out var layout);
                try
                {
                    var commitment = BbsHolderStateRecord.PseudonymCommitment(record, layout);
                    if (ZkryptiumNative.bbs_nym_commit((byte)layout.Profile, BbsHolderStateRecord.Secret(nymRecord),
                            holderRecord is null ? ReadOnlySpan<byte>.Empty : BbsHolderStateRecord.Secret(holderRecord),
                            commitment, (nuint)commitment.Length, BbsHolderStateRecord.PseudonymBlind(record, layout)) != 0)
                        throw new CryptographicException("BBS pseudonym commitment generation failed.");
                    var handle = StoredBbsPseudonymCommitment.Create(secret, holderBinding, new BbsPseudonymIssuanceReference(id),
                        BbsHolderStateRecord.Secret(nymRecord),
                        holderRecord is null ? ReadOnlySpan<byte>.Empty : BbsHolderStateRecord.Secret(holderRecord),
                        BbsHolderStateRecord.PseudonymCommitment(record, layout), BbsHolderStateRecord.PseudonymBlind(record, layout));
                    return await CommitAsync(id, record, handle, ct).ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(record);
                }
            }
            finally
            {
                if (holderRecord is not null)
                    CryptographicOperations.ZeroMemory(holderRecord);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nymRecord);
        }
    }

    /// <inheritdoc />
    public async Task<IBbsStoredPseudonymCommitment> OpenPseudonymCommitmentAsync(BbsPseudonymSecretReference secret,
        BbsPseudonymIssuanceReference issuance, BbsHolderBindingSecretReference? holderBinding = null,
        CancellationToken ct = default)
    {
        BbsStateReference.PseudonymSecret.Require(secret.Value, nameof(secret));
        BbsStateReference.PseudonymIssuance.Require(issuance.Value, nameof(issuance));
        if (holderBinding is { } holderReference)
            BbsStateReference.HolderBindingSecret.Require(holderReference.Value, nameof(holderBinding));
        DefaultBbsCryptoProvider.EnsurePseudonymAvailable();
        ct.ThrowIfCancellationRequested();

        var nymRecord = await ReadAsync(secret.Value, ct).ConfigureAwait(false);
        try
        {
            var issuanceRecord = await ReadAsync(issuance.Value, ct).ConfigureAwait(false);
            try
            {
                BbsHolderStateRecord.ReadSecret(nymRecord, BbsStateReference.PseudonymSecret, secret.Value);
                var layout = BbsHolderStateRecord.ReadPseudonymIssuance(issuanceRecord, issuance.Value);
                var bindsHolder = layout.Profile == BbsPseudonymProfile.HolderBindingPseudonym;
                if (!BbsHolderStateRecord.PseudonymIssuanceBelongsTo(issuanceRecord, secret.Value) ||
                    bindsHolder != holderBinding.HasValue ||
                    (bindsHolder && !BbsHolderStateRecord.PseudonymIssuanceBindsHolder(issuanceRecord, layout, holderBinding!.Value.Value)))
                    throw NotAssociated();

                var holderRecord = holderBinding is { } holder ? await ReadAsync(holder.Value, ct).ConfigureAwait(false) : null;
                try
                {
                    if (holderRecord is not null)
                        BbsHolderStateRecord.ReadSecret(holderRecord, BbsStateReference.HolderBindingSecret, holderBinding!.Value.Value);
                    return StoredBbsPseudonymCommitment.Create(secret, holderBinding, issuance,
                        BbsHolderStateRecord.Secret(nymRecord),
                        holderRecord is null ? ReadOnlySpan<byte>.Empty : BbsHolderStateRecord.Secret(holderRecord),
                        BbsHolderStateRecord.PseudonymCommitment(issuanceRecord, layout),
                        BbsHolderStateRecord.PseudonymBlind(issuanceRecord, layout));
                }
                finally
                {
                    if (holderRecord is not null)
                        CryptographicOperations.ZeroMemory(holderRecord);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(issuanceRecord);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nymRecord);
        }
    }

    /// <inheritdoc />
    public Task<bool> DeletePseudonymCommitmentAsync(BbsPseudonymIssuanceReference issuance, CancellationToken ct = default) =>
        DeleteAsync(BbsStateReference.PseudonymIssuance, issuance.Value, nameof(issuance), ct);

    /// <inheritdoc />
    public Task<bool> DeletePseudonymSecretAsync(BbsPseudonymSecretReference secret, CancellationToken ct = default) =>
        DeleteAsync(BbsStateReference.PseudonymSecret, secret.Value, nameof(secret), ct);

    private async Task<bool> DeleteAsync(BbsStateReference kind, string? id, string paramName, CancellationToken ct)
    {
        kind.Require(id, paramName);
        ct.ThrowIfCancellationRequested();
        try
        {
            return await _store.DeleteAsync(id!, ct).ConfigureAwait(false);
        }
        catch (Exception error) when (!PassesThrough(error, ct))
        {
            throw StoreFailed(error);
        }
    }

    // Stores a new issuance record and returns its handle, or disposes the handle if the store refuses.
    private async Task<T> CommitAsync<T>(string id, byte[] record, T handle, CancellationToken ct) where T : IDisposable
    {
        try
        {
            HandleCreated?.Invoke(handle);
            await CreateAsync(id, record, ct).ConfigureAwait(false);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private async Task CreateAsync(string id, byte[] record, CancellationToken ct)
    {
        try
        {
            await _store.CreateAsync(id, record, ct).ConfigureAwait(false);
        }
        catch (Exception error) when (!PassesThrough(error, ct))
        {
            throw StoreFailed(error);
        }
    }

    // Copies the store's array into a buffer custody owns and wipes the store's array at once, so nothing the
    // store does to its array later, including during the next store call, reaches what custody checks and uses.
    private async Task<byte[]> ReadAsync(string id, CancellationToken ct)
    {
        byte[]? returned;
        try
        {
            returned = await _store.ReadAsync(id, ct).ConfigureAwait(false);
        }
        catch (Exception error) when (!PassesThrough(error, ct))
        {
            throw StoreFailed(error);
        }
        if (returned is null)
            throw new KeyNotFoundException("The holder-state store holds no record under the reference.");
        try
        {
            return BbsHolderStateRecord.Own(returned);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(returned);
        }
    }

    private static bool PassesThrough(Exception error, CancellationToken ct) =>
        error is KeyStoreException || (error is OperationCanceledException && ct.IsCancellationRequested);

    private static KeyStoreException StoreFailed(Exception error) =>
        new(KeyStoreError.Unavailable, "The holder-state store failed.", error);

    private static KeyNotFoundException NotAssociated() =>
        new("The issuance state does not belong to the supplied secrets.");
}
