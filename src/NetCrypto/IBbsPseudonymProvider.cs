namespace NetCrypto;

/// <summary>Controls whether a pseudonym credential additionally binds a holder secret.</summary>
public enum BbsPseudonymProfile : byte
{
    /// <summary>Commits to the holder's contribution to the pseudonym secret.</summary>
    Pseudonym = 0,

    /// <summary>Also commits to one always-hidden, hashed holder-binding secret.</summary>
    HolderBindingPseudonym = 1,
}

/// <summary>BBS per Verifier Linkability draft-05 with BLS12-381 SHA-256 and one pseudonym secret.</summary>
/// <remarks>The default implementation holds private state in memory. Keep input buffers stable for
/// each call, and treat the issuer contribution as issuance data shared only with the holder.</remarks>
public interface IBbsPseudonymProvider : IBbsHolderBindingProvider
{
    /// <summary>Whether the provider can perform every pseudonym operation.</summary>
    bool IsPseudonymAvailable { get; }

    /// <summary>Creates a prover contribution that can be reused by reference across issuances.</summary>
    /// <exception cref="BbsUnavailableException">The pseudonym implementation is unavailable.</exception>
    IBbsPseudonymSecret CreatePseudonymSecret();

    /// <summary>Creates an issuance commitment. Supply a live holder secret to request holder binding.</summary>
    /// <remarks>The public commitment travels to the issuer. Keep the opaque issuance state through receipt verification.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="secret"/> is null.</exception>
    /// <exception cref="ArgumentException">The secret or holder binding belongs to a different implementation.</exception>
    /// <exception cref="ObjectDisposedException">A supplied secret was disposed.</exception>
    /// <exception cref="BbsUnavailableException">The pseudonym implementation is unavailable.</exception>
    IBbsPseudonymCommitment CreatePseudonymCommitment(IBbsPseudonymSecret secret,
        IBbsHolderBindingSecret? holderBinding = null);

    /// <summary>Generates the issuer's 32-byte contribution for a new issuance.</summary>
    /// <remarks>Send the contribution to the holder with the signature. Use a fresh value for every
    /// issuance unless deliberately reissuing to the same holder to preserve its pseudonymous
    /// identity. The caller owns the returned bytes and their lifetime.</remarks>
    /// <exception cref="BbsUnavailableException">The pseudonym implementation is unavailable.</exception>
    byte[] CreatePseudonymIssuerEntropy();

    /// <summary>Validates the commitment and signs the ordered messages and issuer contribution.</summary>
    /// <param name="privateKey">The issuer's 32-byte BLS12-381 secret key.</param>
    /// <param name="profile">The requested issuance profile.</param>
    /// <param name="commitmentWithProof">The holder's public commitment and proof.</param>
    /// <param name="issuerEntropy">A 32-byte canonical nonzero scalar for this issuance.</param>
    /// <param name="messages">The ordered issuer messages.</param>
    /// <param name="header">The issuer's signature header.</param>
    /// <exception cref="ArgumentException">An input has the wrong shape, an issuer scalar is invalid,
    /// or the commitment proof fails. Names the parameter at fault.</exception>
    /// <exception cref="BbsUnavailableException">The pseudonym implementation is unavailable.</exception>
    byte[] SignPseudonym(ReadOnlySpan<byte> privateKey, BbsPseudonymProfile profile,
        ReadOnlySpan<byte> commitmentWithProof, ReadOnlySpan<byte> issuerEntropy,
        IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default);

    /// <summary>Verifies the received signature and retains the verified inputs for presentation.</summary>
    /// <returns>An opaque finalized credential, or <c>null</c> if verification fails.</returns>
    /// <exception cref="ArgumentException">An input has the wrong shape or the commitment implementation
    /// is unsupported. Names the parameter at fault.</exception>
    /// <exception cref="ObjectDisposedException">The commitment or one of its secrets was disposed.</exception>
    /// <exception cref="BbsUnavailableException">The pseudonym implementation is unavailable.</exception>
    IBbsPseudonymCredential? VerifyAndFinalizePseudonym(ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> signature, IBbsPseudonymCommitment commitment,
        ReadOnlySpan<byte> issuerEntropy, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default);

    /// <summary>Derives a presentation from a verified credential for the supplied verifier context.</summary>
    /// <remarks>Presentations from this credential have the same pseudonym in the same context.
    /// The context has 1 byte through 1 MiB. The presentation header can carry a fresh challenge.</remarks>
    /// <exception cref="ArgumentException">The context, revealed indexes or credential implementation
    /// is invalid. Names the parameter at fault.</exception>
    /// <exception cref="ObjectDisposedException">The credential or its holder-binding secret was disposed.</exception>
    /// <exception cref="BbsUnavailableException">The pseudonym implementation is unavailable.</exception>
    BbsPseudonymPresentation DerivePseudonymProof(IBbsPseudonymCredential credential,
        ReadOnlySpan<byte> verifierContext, IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader = default);

    /// <summary>Verifies the proof and the supplied pseudonym against the expected verifier context.</summary>
    /// <returns>A copy of the verified pseudonym, or <c>null</c> if verification fails.</returns>
    /// <exception cref="ArgumentException">The public key width, context, profile or list shape is
    /// invalid. Names the parameter at fault.</exception>
    /// <exception cref="BbsUnavailableException">The pseudonym implementation is unavailable.</exception>
    byte[]? VerifyPseudonymProof(ReadOnlySpan<byte> publicKey, BbsPseudonymProfile profile,
        ReadOnlySpan<byte> proof, ReadOnlySpan<byte> pseudonym, ReadOnlySpan<byte> verifierContext,
        IReadOnlyList<byte[]> revealedMessages, IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default);
}

/// <summary>A caller-owned secret reference that supplies the holder's contribution.</summary>
public interface IBbsPseudonymSecret : IDisposable
{
}

/// <summary>Opaque state for one pseudonym issuance.</summary>
public interface IBbsPseudonymCommitment : IDisposable
{
    /// <summary>The profile selected when the commitment was created.</summary>
    BbsPseudonymProfile Profile { get; }

    /// <summary>Returns the public commitment and proof to send to the issuer.</summary>
    byte[] CommitmentWithProof { get; }
}

/// <summary>Verified issuance state retained for pseudonym presentation.</summary>
/// <remarks>The built-in provider wipes its private scalar and blinding buffer on disposal.
/// The public key, signature, header and issuer messages are managed snapshots. A holder-binding
/// credential also requires its original holder secret to remain live.</remarks>
public interface IBbsPseudonymCredential : IDisposable
{
    /// <summary>The verified profile.</summary>
    BbsPseudonymProfile Profile { get; }
}

/// <summary>Draft-05 presentation proof and its 48-byte compressed pseudonym.</summary>
/// <param name="Proof">The presentation proof.</param>
/// <param name="Pseudonym">The pseudonym to verify with the proof.</param>
public sealed record BbsPseudonymPresentation(byte[] Proof, byte[] Pseudonym);
