namespace NetCrypto;

/// <summary>
/// Exposes a disposable pseudonym-custody registration as <see cref="IBbsHolderBindingCustody"/> without owning it,
/// so the container disposes the registration once, by its own lifetime.
/// </summary>
internal sealed class BbsHolderBindingCustodyView(IBbsHolderBindingCustody custody) : IBbsHolderBindingCustody
{
    public bool IsHolderBindingAvailable => custody.IsHolderBindingAvailable;

    public Task<BbsHolderBindingSecretReference> CreateHolderBindingSecretAsync(CancellationToken ct = default) =>
        custody.CreateHolderBindingSecretAsync(ct);

    public Task<IBbsStoredHolderBindingCommitment> CreateHolderBindingCommitmentAsync(
        BbsHolderBindingSecretReference secret, CancellationToken ct = default) =>
        custody.CreateHolderBindingCommitmentAsync(secret, ct);

    public Task<IBbsStoredHolderBindingCommitment> OpenHolderBindingCommitmentAsync(
        BbsHolderBindingSecretReference secret, BbsHolderBindingIssuanceReference issuance, CancellationToken ct = default) =>
        custody.OpenHolderBindingCommitmentAsync(secret, issuance, ct);

    public Task<bool> DeleteHolderBindingCommitmentAsync(BbsHolderBindingIssuanceReference issuance,
        CancellationToken ct = default) =>
        custody.DeleteHolderBindingCommitmentAsync(issuance, ct);

    public Task<bool> DeleteHolderBindingSecretAsync(BbsHolderBindingSecretReference secret, CancellationToken ct = default) =>
        custody.DeleteHolderBindingSecretAsync(secret, ct);
}
