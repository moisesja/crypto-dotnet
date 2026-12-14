using System.Security.Cryptography;
using NetCrypto.Native;

namespace NetCrypto;

public sealed partial class DefaultBbsCryptoProvider
{
    internal const int PseudonymEntropyLength = SecretKeySize;
    private const int PseudonymSize = 48;

    /// <inheritdoc />
    public bool IsPseudonymAvailable => PseudonymSupported;

    internal static bool PseudonymSupported => HolderBindingSupported && PseudonymNative.LoadError is null;

    /// <inheritdoc />
    public IBbsPseudonymSecret CreatePseudonymSecret()
    {
        EnsurePseudonymAvailable();
        Span<byte> secret = stackalloc byte[SecretKeySize];
        try
        {
            GeneratePseudonymScalar(secret);
            return new BbsPseudonymSecret(secret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <inheritdoc />
    public IBbsPseudonymCommitment CreatePseudonymCommitment(IBbsPseudonymSecret secret,
        IBbsHolderBindingSecret? holderBinding = null)
    {
        ArgumentNullException.ThrowIfNull(secret);
        if (secret is not BbsPseudonymSecret prover)
            throw new ArgumentException("The pseudonym secret belongs to another implementation.", nameof(secret));
        var holder = holderBinding as BbsHolderBindingSecret;
        if (holderBinding is not null && holder is null)
            throw new ArgumentException("The holder secret belongs to another implementation.", nameof(holderBinding));
        EnsurePseudonymAvailable();

        var profile = holder is null ? BbsPseudonymProfile.Pseudonym : BbsPseudonymProfile.HolderBindingPseudonym;
        var commitment = new byte[PseudonymCommitmentLength(profile)];
        Span<byte> material = stackalloc byte[3 * SecretKeySize];
        try
        {
            var nym = material[..SecretKeySize];
            var blind = material.Slice(SecretKeySize, SecretKeySize);
            var holderSecret = material[(2 * SecretKeySize)..];
            prover.CopyTo(nym);
            holder?.CopyTo(holderSecret);
            if (ZkryptiumNative.bbs_nym_commit((byte)profile, nym, holder is null ? [] : holderSecret,
                commitment, (nuint)commitment.Length, blind) != 0)
                throw new CryptographicException("BBS pseudonym commitment generation failed.");
            return new BbsPseudonymCommitment(prover, holder, commitment, blind);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    /// <inheritdoc />
    public byte[] CreatePseudonymIssuerEntropy()
    {
        EnsurePseudonymAvailable();
        var entropy = new byte[SecretKeySize];
        GeneratePseudonymScalar(entropy);
        return entropy;
    }

    /// <inheritdoc />
    public byte[] SignPseudonym(ReadOnlySpan<byte> privateKey, BbsPseudonymProfile profile,
        ReadOnlySpan<byte> commitmentWithProof, ReadOnlySpan<byte> issuerEntropy,
        IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(messages);
        RawKeyGuard.RequireLength(privateKey, SecretKeySize, nameof(privateKey), "A BBS issuer secret key");
        RawKeyGuard.RequireLength(commitmentWithProof, PseudonymCommitmentLength(profile),
            nameof(commitmentWithProof), "A BBS pseudonym commitment and proof");
        RawKeyGuard.RequireLength(issuerEntropy, PseudonymEntropyLength, nameof(issuerEntropy), "Issuer entropy");
        EnsurePseudonymAvailable();

        var encoded = EncodeHolderMessages(messages, ReadProfileMessageCount(messages, nameof(messages), "pseudonym"), nameof(messages));
        var signature = new byte[SignatureSize];
        var result = ZkryptiumNative.bbs_nym_sign((byte)profile, privateKey, commitmentWithProof,
            (nuint)commitmentWithProof.Length, issuerEntropy, header, (nuint)header.Length,
            encoded, (nuint)encoded.Length, signature);
        return result switch
        {
            0 => signature,
            -2 => throw new ArgumentException("The pseudonym commitment or its proof is invalid.", nameof(commitmentWithProof)),
            -4 => throw new ArgumentException("Issuer entropy must be a canonical nonzero scalar.", nameof(issuerEntropy)),
            -3 => throw new ArgumentException("The issuer private key must be a canonical nonzero scalar.", nameof(privateKey)),
            _ => throw new CryptographicException("BBS pseudonym signing failed."),
        };
    }

    /// <inheritdoc />
    public IBbsPseudonymCredential? VerifyAndFinalizePseudonym(ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> signature, IBbsPseudonymCommitment commitment,
        ReadOnlySpan<byte> issuerEntropy, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(messages);
        ArgumentNullException.ThrowIfNull(commitment);
        if (commitment is not BbsPseudonymCommitment issuance)
            throw new ArgumentException("The commitment belongs to another implementation.", nameof(commitment));
        RawKeyGuard.RequireLength(publicKey, PublicKeySize, nameof(publicKey), "A BBS issuer public key");
        RawKeyGuard.RequireLength(issuerEntropy, PseudonymEntropyLength, nameof(issuerEntropy), "Issuer entropy");
        EnsurePseudonymAvailable();
        if (signature.Length != SignatureSize)
            return null;

        var publicKeyCopy = publicKey.ToArray();
        var signatureCopy = signature.ToArray();
        var headerCopy = header.ToArray();
        var count = ReadProfileMessageCount(messages, nameof(messages), "pseudonym");
        var encoded = EncodeHolderMessages(messages, count, nameof(messages));
        Span<byte> material = stackalloc byte[5 * SecretKeySize];
        try
        {
            // Keep the finalized nym and blind adjacent so the credential can store one pinned buffer.
            var finalizedNym = material[..SecretKeySize];
            var blind = material.Slice(SecretKeySize, SecretKeySize);
            var proverNym = material.Slice(2 * SecretKeySize, SecretKeySize);
            var holderSecret = material.Slice(3 * SecretKeySize, SecretKeySize);
            var entropyCopy = material[(4 * SecretKeySize)..];
            issuerEntropy.CopyTo(entropyCopy);
            issuance.CopyTo(proverNym, blind, holderSecret);
            var result = ZkryptiumNative.bbs_nym_finalize((byte)issuance.Profile, publicKeyCopy, signatureCopy,
                proverNym, issuance.Holder is null ? [] : holderSecret, blind, entropyCopy, headerCopy,
                (nuint)headerCopy.Length, encoded, (nuint)encoded.Length, finalizedNym);
            return result == 0
                ? new BbsPseudonymCredential(issuance.Profile, issuance.Holder, publicKeyCopy, signatureCopy,
                    headerCopy, encoded, count, material[..(2 * SecretKeySize)])
                : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    /// <inheritdoc />
    public BbsPseudonymPresentation DerivePseudonymProof(IBbsPseudonymCredential credential,
        ReadOnlySpan<byte> verifierContext, IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(revealedIndices);
        if (credential is not BbsPseudonymCredential verified)
            throw new ArgumentException("The credential belongs to another implementation.", nameof(credential));
        RequireVerifierContext(verifierContext);
        EnsurePseudonymAvailable();

        var indexCount = ReadProfileMessageCount(revealedIndices, nameof(revealedIndices), "pseudonym");
        var indices = ReadDerivationIndices(revealedIndices, indexCount, verified.MessageCount, nameof(revealedIndices));
        var encodedIndices = ZkryptiumNative.EncodeIndices(indices);
        var pseudonym = new byte[PseudonymSize];
        var proof = new byte[PseudonymProofMinLength(verified.Profile) + (verified.MessageCount - indexCount) * ProofScalarSize];
        Span<byte> material = stackalloc byte[3 * SecretKeySize];
        try
        {
            var holderSecret = material[(2 * SecretKeySize)..];
            verified.CopyTo(material[..(2 * SecretKeySize)], holderSecret);
            var result = ZkryptiumNative.bbs_nym_proof_gen((byte)verified.Profile, verified.PublicKey, verified.Signature,
                material[..SecretKeySize], verified.Profile == BbsPseudonymProfile.Pseudonym ? [] : holderSecret,
                material.Slice(SecretKeySize, SecretKeySize), verifierContext, (nuint)verifierContext.Length,
                verified.Header, (nuint)verified.Header.Length, presentationHeader, (nuint)presentationHeader.Length,
                verified.EncodedMessages, (nuint)verified.EncodedMessages.Length,
                encodedIndices, (nuint)encodedIndices.Length, proof, (nuint)proof.Length, out var written, pseudonym);
            if (result != 0 || written != (nuint)proof.Length)
                throw new CryptographicException("BBS pseudonym proof generation failed.");
            return new BbsPseudonymPresentation(proof, pseudonym);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    /// <inheritdoc />
    public byte[]? VerifyPseudonymProof(ReadOnlySpan<byte> publicKey, BbsPseudonymProfile profile,
        ReadOnlySpan<byte> proof, ReadOnlySpan<byte> pseudonym, ReadOnlySpan<byte> verifierContext,
        IReadOnlyList<byte[]> revealedMessages, IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(revealedMessages);
        ArgumentNullException.ThrowIfNull(revealedIndices);
        RawKeyGuard.RequireLength(publicKey, PublicKeySize, nameof(publicKey), "A BBS issuer public key");
        RequireVerifierContext(verifierContext);
        var hiddenIssuerBytes = proof.Length - PseudonymProofMinLength(profile);
        EnsurePseudonymAvailable();

        var count = ReadCount(revealedIndices, nameof(revealedIndices));
        var limit = Math.Min(DefaultMaxProofMessageCount, MaxProofMessageCount);
        if (pseudonym.Length != PseudonymSize || count > limit || hiddenIssuerBytes < 0 ||
            hiddenIssuerBytes % ProofScalarSize != 0 || hiddenIssuerBytes / ProofScalarSize > limit - count)
            return null;
        if (ReadCount(revealedMessages, nameof(revealedMessages)) != count)
            return null;
        var indices = ReadAscendingIndices(revealedIndices, count, nameof(revealedIndices));
        if (indices is null)
            return null;

        var returnedPseudonym = pseudonym.ToArray();
        var encoded = EncodeHolderMessages(revealedMessages, count, nameof(revealedMessages));
        var encodedIndices = ZkryptiumNative.EncodeIndices(indices);
        return ZkryptiumNative.bbs_nym_proof_verify((byte)profile, publicKey, proof, (nuint)proof.Length,
            returnedPseudonym, verifierContext, (nuint)verifierContext.Length, header, (nuint)header.Length,
            presentationHeader, (nuint)presentationHeader.Length, encoded, (nuint)encoded.Length,
            encodedIndices, (nuint)encodedIndices.Length) == 0 ? returnedPseudonym : null;
    }

    internal static int PseudonymCommitmentLength(BbsPseudonymProfile profile) =>
        HolderBindingCommitmentLength + PseudonymHiddenHolderCount(profile) * SecretKeySize;

    private static int PseudonymProofMinLength(BbsPseudonymProfile profile) =>
        HolderBindingProofMinLength + PseudonymHiddenHolderCount(profile) * ProofScalarSize;

    private static int PseudonymHiddenHolderCount(BbsPseudonymProfile profile) => profile switch
    {
        BbsPseudonymProfile.Pseudonym => 0,
        BbsPseudonymProfile.HolderBindingPseudonym => 1,
        _ => throw new ArgumentOutOfRangeException(nameof(profile)),
    };

    private static void RequireVerifierContext(ReadOnlySpan<byte> verifierContext)
    {
        if (verifierContext.IsEmpty || verifierContext.Length > DefaultMaxBbsInputBytes)
            throw new ArgumentException("A verifier context must contain 1 byte through 1 MiB.", nameof(verifierContext));
    }

    private static void GeneratePseudonymScalar(Span<byte> destination)
    {
        if (ZkryptiumNative.bbs_nym_secret_gen(destination) != 0)
            throw new CryptographicException("BBS pseudonym scalar generation failed.");
    }

    internal static void EnsurePseudonymAvailable()
    {
        EnsureHolderBindingAvailable();
        if (PseudonymNative.LoadError is { } error)
            throw new BbsUnavailableException("The installed BBS native library does not provide draft-05 pseudonyms.", error);
    }

    private static class PseudonymNative
    {
        internal static readonly Exception? LoadError = Probe();

        private static Exception? Probe()
        {
            try
            {
                ZkryptiumNative.ProbePseudonym();
                return null;
            }
            catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                return error;
            }
        }
    }
}
