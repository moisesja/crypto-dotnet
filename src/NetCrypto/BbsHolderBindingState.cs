using System.Security.Cryptography;

namespace NetCrypto;

internal sealed class BbsSecretBuffer : IDisposable
{
    private readonly object _gate = new();
    private readonly byte[] _secret;
    private bool _disposed;

    internal BbsSecretBuffer(ReadOnlySpan<byte> secret)
    {
        _secret = GC.AllocateArray<byte>(secret.Length, pinned: true);
        secret.CopyTo(_secret);
    }

    internal void CopyTo(Span<byte> destination, object owner)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, owner);
            _secret.AsSpan().CopyTo(destination);
        }
    }

    public void Dispose()
    {
        using (UninterruptibleLock.Enter(_gate))
        {
            if (_disposed)
                return;
            _disposed = true;
            CryptographicOperations.ZeroMemory(_secret);
        }
    }
}

internal sealed class BbsHolderBindingSecret(ReadOnlySpan<byte> secret) : IBbsHolderBindingSecret
{
    private readonly BbsSecretBuffer _secret = new(secret);

    internal void CopyTo(Span<byte> destination) => _secret.CopyTo(destination, this);

    public void Dispose() => _secret.Dispose();
}

// A stored commitment owns its holder secret copy; a provider-made one shares the caller's secret handle.
internal class BbsHolderBindingCommitment(
    BbsHolderBindingSecret secret, byte[] commitment, ReadOnlySpan<byte> blind, bool ownsSecret = false)
    : IBbsHolderBindingCommitment
{
    private readonly BbsSecretBuffer _blind = new(blind);

    // The public commitment remains shareable after the private state is disposed.
    public byte[] CommitmentWithProof => (byte[])commitment.Clone();

    internal BbsHolderBindingSecret HolderSecret => secret;

    internal void CopyTo(Span<byte> holderSecret, Span<byte> blindFactor)
    {
        secret.CopyTo(holderSecret);
        _blind.CopyTo(blindFactor, this);
    }

    public void Dispose()
    {
        _blind.Dispose();
        if (ownsSecret)
            secret.Dispose();
    }
}

internal sealed class StoredBbsHolderBindingCommitment : BbsHolderBindingCommitment, IBbsStoredHolderBindingCommitment
{
    private StoredBbsHolderBindingCommitment(BbsHolderBindingSecretReference secretReference,
        BbsHolderBindingIssuanceReference reference, BbsHolderBindingSecret ownedSecret, byte[] commitment,
        ReadOnlySpan<byte> blind)
        : base(ownedSecret, commitment, blind, ownsSecret: true)
    {
        Secret = secretReference;
        Reference = reference;
    }

    public BbsHolderBindingSecretReference Secret { get; }

    public BbsHolderBindingIssuanceReference Reference { get; }

    /// <summary>Copies the private state into a new handle, wiping the secret copy if construction fails.</summary>
    internal static StoredBbsHolderBindingCommitment Create(BbsHolderBindingSecretReference secretReference,
        BbsHolderBindingIssuanceReference reference, ReadOnlySpan<byte> holderSecret, ReadOnlySpan<byte> commitment,
        ReadOnlySpan<byte> blind)
    {
        var owned = new BbsHolderBindingSecret(holderSecret);
        try
        {
            return new StoredBbsHolderBindingCommitment(secretReference, reference, owned, commitment.ToArray(), blind);
        }
        catch
        {
            owned.Dispose();
            throw;
        }
    }
}
