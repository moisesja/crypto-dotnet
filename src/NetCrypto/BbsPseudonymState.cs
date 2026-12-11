namespace NetCrypto;

internal sealed class BbsPseudonymSecret(ReadOnlySpan<byte> value) : IBbsPseudonymSecret
{
    private readonly BbsSecretBuffer _value = new(value);

    internal void CopyTo(Span<byte> destination) => _value.CopyTo(destination, this);

    public void Dispose() => _value.Dispose();
}

internal sealed class BbsPseudonymCommitment(
    BbsPseudonymSecret secret, BbsHolderBindingSecret? holder, byte[] commitment, ReadOnlySpan<byte> blind)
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

    public void Dispose() => _blind.Dispose();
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
