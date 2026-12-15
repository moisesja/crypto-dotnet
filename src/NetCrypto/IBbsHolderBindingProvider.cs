namespace NetCrypto;

/// <summary>Blind BBS draft-05 holder binding with one always-hidden, hashed holder message.</summary>
/// <remarks>
/// This profile hashes all messages and supports disclosure of issuer messages. Its presentation
/// proofs follow draft-05 and use a different wire format and challenge from the September 2026
/// W3C bbs-2023 draft-02 vectors.
/// </remarks>
public interface IBbsHolderBindingProvider : IBbsCryptoProvider
{
    /// <summary>Whether this provider can perform all holder-binding operations.</summary>
    /// <remarks>An older native library can support base BBS without holder binding.</remarks>
    bool IsHolderBindingAvailable { get; }

    /// <summary>Creates a long-lived holder secret by reference.</summary>
    IBbsHolderBindingSecret CreateHolderBindingSecret();

    /// <summary>Creates a fresh public commitment and retains its private blinding factor by reference.</summary>
    /// <param name="secret">A live secret from this provider's holder-binding implementation.</param>
    /// <returns>The per-issuance commitment state. Keep it through receipt verification and presentation.</returns>
    /// <exception cref="ArgumentException">The secret is from another implementation.</exception>
    /// <exception cref="ObjectDisposedException">The secret has been disposed.</exception>
    IBbsHolderBindingCommitment CreateHolderBindingCommitment(IBbsHolderBindingSecret secret);

    /// <summary>Validates the holder's commitment and signs it together with the ordered issuer messages.</summary>
    /// <param name="privateKey">The issuer's 32-byte BLS12-381 secret key.</param>
    /// <param name="commitmentWithProof">The holder's 144-byte public commitment and proof.</param>
    /// <param name="messages">The ordered issuer messages. May be empty.</param>
    /// <param name="header">The signature header, fixed by the issuer.</param>
    /// <returns>The 80-byte blind signature.</returns>
    /// <exception cref="ArgumentException">An input has the wrong shape, the private key is invalid, or the commitment proof is invalid.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Signing failed.</exception>
    byte[] SignHolderBinding(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> commitmentWithProof,
        IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default);

    /// <summary>Checks a received signature against its issuer inputs and the holder's issuance state.</summary>
    /// <remarks>Call on receipt, before storing or deriving a presentation from the signature.</remarks>
    /// <param name="publicKey">The issuer's BLS12-381 G2 key.</param>
    /// <param name="signature">The blind signature to verify.</param>
    /// <param name="commitment">The holder's live commitment state for this issuance.</param>
    /// <param name="messages">All ordered issuer messages.</param>
    /// <param name="header">The signature header used by the issuer.</param>
    /// <returns>Whether the signature verifies.</returns>
    /// <exception cref="ObjectDisposedException">The commitment or its holder secret has been disposed.</exception>
    bool VerifyHolderBindingSignature(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature,
        IBbsHolderBindingCommitment commitment, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default);

    /// <summary>Derives a presentation proof that discloses only the selected issuer messages.</summary>
    /// <remarks>Verify the issuer signature on receipt. Proof generation assumes a valid signature.</remarks>
    /// <param name="publicKey">The issuer's BLS12-381 G2 key.</param>
    /// <param name="signature">The verified blind signature.</param>
    /// <param name="commitment">The holder's live commitment state for this issuance.</param>
    /// <param name="messages">All ordered issuer messages.</param>
    /// <param name="revealedIndices">The strictly increasing zero-based indexes of disclosed issuer messages.</param>
    /// <param name="presentationHeader">The intended verifier's presentation header.</param>
    /// <param name="header">The signature header used by the issuer.</param>
    /// <returns>The draft-05 presentation proof.</returns>
    /// <exception cref="ObjectDisposedException">The commitment or its holder secret has been disposed.</exception>
    byte[] DeriveHolderBindingProof(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature,
        IBbsHolderBindingCommitment commitment, IReadOnlyList<byte[]> messages, IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default);

    /// <summary>Verifies a holder-binding presentation against the disclosed issuer messages.</summary>
    /// <param name="publicKey">The issuer's BLS12-381 G2 key.</param>
    /// <param name="proof">The draft-05 presentation proof.</param>
    /// <param name="revealedMessages">The disclosed issuer messages in index order.</param>
    /// <param name="revealedIndices">The strictly increasing zero-based indexes of those messages.</param>
    /// <param name="presentationHeader">The verifier's presentation header.</param>
    /// <param name="header">The signature header used by the issuer.</param>
    /// <returns>Whether the proof verifies under this profile.</returns>
    bool VerifyHolderBindingProof(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> proof,
        IReadOnlyList<byte[]> revealedMessages, IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default);
}

/// <summary>A holder secret owned by the caller and used by reference for multiple issuances.</summary>
/// <remarks>Disposing this handle prevents new holder operations that use it.</remarks>
public interface IBbsHolderBindingSecret : IDisposable
{
}

/// <summary>A holder's state for one issuance, including its private blinding factor.</summary>
/// <remarks>Keep this handle and its holder secret live for receipt verification and presentation.</remarks>
public interface IBbsHolderBindingCommitment : IDisposable
{
    /// <summary>Returns the public commitment and its proof for the issuer.</summary>
    byte[] CommitmentWithProof { get; }
}
