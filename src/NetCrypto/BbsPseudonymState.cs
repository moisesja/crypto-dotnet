namespace NetCrypto;

internal sealed class BbsPseudonymSecret(ReadOnlySpan<byte> value) : IBbsPseudonymSecret
{
    private readonly BbsSecretBuffer _value = new(value);

    internal void CopyTo(Span<byte> destination) => _value.CopyTo(destination, this);

    public void Dispose() => _value.Dispose();
}

// A stored commitment owns its secret copies; a provider-made one shares the caller's secret handles.
internal class BbsPseudonymCommitment(
    BbsPseudonymSecret secret, BbsHolderBindingSecret? holder, byte[] commitment, ReadOnlySpan<byte> blind,
    bool ownsSecrets = false)
    : IBbsPseudonymCommitment
{
    private readonly BbsSecretBuffer _blind = new(blind);

    internal BbsHolderBindingSecret? Holder { get; } = holder;

    public BbsPseudonymProfile Profile => Holder is null
        ? BbsPseudonymProfile.Pseudonym
        : BbsPseudonymProfile.HolderBindingPseudonym;

    public byte[] CommitmentWithProof => (byte[])commitment.Clone();

    internal void CopyTo(Span<byte> proverNym, Span<byte> blindFactor, Span<byte> holderSecret)
    {
        secret.CopyTo(proverNym);
        _blind.CopyTo(blindFactor, this);
        Holder?.CopyTo(holderSecret);
    }

    public void Dispose()
    {
        _blind.Dispose();
        if (!ownsSecrets)
            return;
        secret.Dispose();
        Holder?.Dispose();
    }
}

internal sealed class StoredBbsPseudonymCommitment : BbsPseudonymCommitment, IBbsStoredPseudonymCommitment
{
    private StoredBbsPseudonymCommitment(BbsPseudonymSecretReference secretReference,
        BbsHolderBindingSecretReference? holderReference, BbsPseudonymIssuanceReference reference,
        BbsPseudonymSecret ownedSecret, BbsHolderBindingSecret? ownedHolder, byte[] commitment, ReadOnlySpan<byte> blind)
        : base(ownedSecret, ownedHolder, commitment, blind, ownsSecrets: true)
    {
        Secret = secretReference;
        HolderBinding = holderReference;
        Reference = reference;
    }

    public BbsPseudonymSecretReference Secret { get; }

    public BbsHolderBindingSecretReference? HolderBinding { get; }

    public BbsPseudonymIssuanceReference Reference { get; }

    /// <summary>Copies the private state into a new handle, wiping every secret copy if construction fails.</summary>
    internal static StoredBbsPseudonymCommitment Create(BbsPseudonymSecretReference secretReference,
        BbsHolderBindingSecretReference? holderReference, BbsPseudonymIssuanceReference reference,
        ReadOnlySpan<byte> nymSecret, ReadOnlySpan<byte> holderSecret, ReadOnlySpan<byte> commitment,
        ReadOnlySpan<byte> blind)
    {
        BbsPseudonymSecret? ownedSecret = null;
        BbsHolderBindingSecret? ownedHolder = null;
        try
        {
            ownedSecret = new BbsPseudonymSecret(nymSecret);
            if (holderReference is not null)
                ownedHolder = new BbsHolderBindingSecret(holderSecret);
            return new StoredBbsPseudonymCommitment(secretReference, holderReference, reference, ownedSecret,
                ownedHolder, commitment.ToArray(), blind);
        }
        catch
        {
            ownedSecret?.Dispose();
            ownedHolder?.Dispose();
            throw;
        }
    }
}

internal sealed class BbsPseudonymCredential(
    BbsPseudonymProfile profile, BbsHolderBindingSecret? holder, byte[] publicKey, byte[] signature,
    byte[] header, byte[] encodedMessages, int messageCount, ReadOnlySpan<byte> finalizedMaterial)
    : IBbsPseudonymCredential
{
    private readonly BbsSecretBuffer _material = new(finalizedMaterial);

    public BbsPseudonymProfile Profile { get; } = profile;
    internal byte[] PublicKey { get; } = publicKey;
    internal byte[] Signature { get; } = signature;
    internal byte[] Header { get; } = header;
    internal byte[] EncodedMessages { get; } = encodedMessages;
    internal int MessageCount { get; } = messageCount;

    internal void CopyTo(Span<byte> finalizedMaterial, Span<byte> holderSecret)
    {
        _material.CopyTo(finalizedMaterial, this);
        holder?.CopyTo(holderSecret);
    }

    public void Dispose() => _material.Dispose();
}
