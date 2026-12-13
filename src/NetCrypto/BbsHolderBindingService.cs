namespace NetCrypto;

/// <summary>
/// Exposes holder binding through the configured BBS provider without owning its lifetime.
/// </summary>
internal sealed class BbsHolderBindingService(IBbsCryptoProvider bbs) : IBbsHolderBindingProvider
{
    public BbsCiphersuite Ciphersuite => bbs.Ciphersuite;

    public bool IsAvailable => bbs.IsAvailable;

    public bool IsHolderBindingAvailable =>
        bbs is IBbsHolderBindingProvider { IsHolderBindingAvailable: true };

    private IBbsHolderBindingProvider HolderBinding => bbs as IBbsHolderBindingProvider
        ?? throw new BbsUnavailableException("The configured BBS provider does not support holder binding.");

    public byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header) =>
        bbs.Sign(privateKey, messages, header);

    public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature,
        IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header) =>
        bbs.Verify(publicKey, signature, messages, header);

    public byte[] DeriveProof(ReadOnlySpan<byte> publicKey, byte[] signature, IReadOnlyList<byte[]> messages,
        IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header) =>
        bbs.DeriveProof(publicKey, signature, messages, revealedIndices, presentationHeader, header);

    public bool VerifyProof(ReadOnlySpan<byte> publicKey, byte[] proof, IReadOnlyList<byte[]> revealedMessages,
        IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header) =>
        bbs.VerifyProof(publicKey, proof, revealedMessages, revealedIndices, presentationHeader, header);

    public IBbsHolderBindingSecret CreateHolderBindingSecret() => HolderBinding.CreateHolderBindingSecret();

    public IBbsHolderBindingCommitment CreateHolderBindingCommitment(IBbsHolderBindingSecret secret) =>
        HolderBinding.CreateHolderBindingCommitment(secret);

    public byte[] SignHolderBinding(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> commitmentWithProof,
        IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header) =>
        HolderBinding.SignHolderBinding(privateKey, commitmentWithProof, messages, header);

    public bool VerifyHolderBindingSignature(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature,
        IBbsHolderBindingCommitment commitment, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header) =>
        HolderBinding.VerifyHolderBindingSignature(publicKey, signature, commitment, messages, header);

    public byte[] DeriveHolderBindingProof(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature,
        IBbsHolderBindingCommitment commitment, IReadOnlyList<byte[]> messages, IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header) =>
        HolderBinding.DeriveHolderBindingProof(publicKey, signature, commitment, messages, revealedIndices,
            presentationHeader, header);

    public bool VerifyHolderBindingProof(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> proof,
        IReadOnlyList<byte[]> revealedMessages, IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header) =>
        HolderBinding.VerifyHolderBindingProof(publicKey, proof, revealedMessages, revealedIndices,
            presentationHeader, header);
}
