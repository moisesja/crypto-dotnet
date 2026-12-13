using System.Security.Cryptography;
using NetCrypto.Native;

namespace NetCrypto;

public sealed partial class DefaultBbsCryptoProvider
{
    internal const int HolderBindingCommitmentLength = 144;
    private const int HolderBindingProofMinLength = 8 + ProofFixedLength + 2 * ProofScalarSize;
    private const int HolderBindingMaxIssuerMessages = DefaultMaxProofMessageCount;

    /// <inheritdoc />
    public bool IsHolderBindingAvailable => IsAvailable && HolderBindingNative.LoadError is null;

    /// <inheritdoc />
    public IBbsHolderBindingSecret CreateHolderBindingSecret()
    {
        EnsureHolderBindingAvailable();
        Span<byte> secret = stackalloc byte[SecretKeySize];
        try
        {
            if (ZkryptiumNative.bbs_holder_binding_secret_gen(secret) != 0)
                throw new CryptographicException("BBS holder secret generation failed.");
            return new BbsHolderBindingSecret(secret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <inheritdoc />
    public IBbsHolderBindingCommitment CreateHolderBindingCommitment(IBbsHolderBindingSecret secret)
    {
        ArgumentNullException.ThrowIfNull(secret);
        if (secret is not BbsHolderBindingSecret holder)
            throw new ArgumentException("The holder secret belongs to another implementation.", nameof(secret));
        EnsureHolderBindingAvailable();

        var commitment = new byte[HolderBindingCommitmentLength];
        Span<byte> material = stackalloc byte[2 * SecretKeySize];
        try
        {
            holder.CopyTo(material[..SecretKeySize]);
            var blind = material[SecretKeySize..];
            if (ZkryptiumNative.bbs_holder_binding_commit(material[..SecretKeySize], commitment, blind) != 0)
                throw new CryptographicException("BBS holder commitment generation failed.");
            return new BbsHolderBindingCommitment(holder, commitment, blind);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    internal static bool MatchesHolderBindingIssuerKey(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
    {
        Span<byte> derivedKey = stackalloc byte[PublicKeySize];
        return privateKey.Length == SecretKeySize && publicKey.Length == PublicKeySize
            && TryDerivePublicKey(privateKey, derivedKey)
            && CryptographicOperations.FixedTimeEquals(derivedKey, publicKey);
    }

    /// <inheritdoc />
    public byte[] SignHolderBinding(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> commitmentWithProof,
        IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(messages);
        EnsureHolderBindingAvailable();
        RawKeyGuard.RequireLength(privateKey, SecretKeySize, nameof(privateKey), "A BBS issuer secret key");
        RawKeyGuard.RequireLength(commitmentWithProof, HolderBindingCommitmentLength, nameof(commitmentWithProof),
            "A holder-binding commitment and proof");
        var encodedMessages = EncodeHolderMessages(messages, ReadHolderMessageCount(messages, nameof(messages)), nameof(messages));
        var signature = new byte[SignatureSize];
        var result = ZkryptiumNative.bbs_holder_binding_sign(privateKey, commitmentWithProof, (nuint)commitmentWithProof.Length,
            header, (nuint)header.Length, encodedMessages, (nuint)encodedMessages.Length, signature);
        if (result == -2)
            throw new ArgumentException("The holder commitment or its proof is invalid.", nameof(commitmentWithProof));
        if (result == -3)
            throw new ArgumentException("The BBS issuer secret key is not a valid scalar.", nameof(privateKey));
        if (result != 0)
            throw new CryptographicException("BBS holder-binding signing failed.");
        return signature;
    }

    /// <inheritdoc />
    public bool VerifyHolderBindingSignature(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature,
        IBbsHolderBindingCommitment commitment, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(messages);
        var state = RequireHolderCommitment(commitment);
        EnsureHolderBindingAvailable();
        RawKeyGuard.RequireLength(publicKey, PublicKeySize, nameof(publicKey), "A BBS issuer public key");
        if (signature.Length != SignatureSize)
            return false;
        var encoded = EncodeHolderMessages(messages, ReadHolderMessageCount(messages, nameof(messages)), nameof(messages));

        Span<byte> material = stackalloc byte[2 * SecretKeySize];
        try
        {
            state.CopyTo(material[..SecretKeySize], material[SecretKeySize..]);
            return ZkryptiumNative.bbs_holder_binding_verify_signature(publicKey, signature, material[..SecretKeySize],
                material[SecretKeySize..], header, (nuint)header.Length, encoded, (nuint)encoded.Length) == 0;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    /// <inheritdoc />
    public byte[] DeriveHolderBindingProof(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature,
        IBbsHolderBindingCommitment commitment, IReadOnlyList<byte[]> messages, IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(messages);
        ArgumentNullException.ThrowIfNull(revealedIndices);
        var state = RequireHolderCommitment(commitment);
        EnsureHolderBindingAvailable();
        RawKeyGuard.RequireLength(publicKey, PublicKeySize, nameof(publicKey), "A BBS issuer public key");
        RawKeyGuard.RequireLength(signature, SignatureSize, nameof(signature), "A BBS issuer signature");

        var messageCount = ReadHolderMessageCount(messages, nameof(messages));
        var indexCount = ReadHolderMessageCount(revealedIndices, nameof(revealedIndices));
        var indices = ReadDerivationIndices(revealedIndices, indexCount, messageCount, nameof(revealedIndices));
        var encoded = EncodeHolderMessages(messages, messageCount, nameof(messages));
        var encodedIndices = ZkryptiumNative.EncodeIndices(indices);
        var proof = new byte[HolderBindingProofMinLength + (messageCount - indices.Length) * ProofScalarSize];
        Span<byte> material = stackalloc byte[2 * SecretKeySize];
        try
        {
            state.CopyTo(material[..SecretKeySize], material[SecretKeySize..]);
            var result = ZkryptiumNative.bbs_holder_binding_proof_gen(publicKey, signature, material[..SecretKeySize],
                material[SecretKeySize..], header, (nuint)header.Length, presentationHeader, (nuint)presentationHeader.Length,
                encoded, (nuint)encoded.Length, encodedIndices, (nuint)encodedIndices.Length, proof, (nuint)proof.Length,
                out var written);
            if (result != 0 || written != (nuint)proof.Length)
                throw new CryptographicException("BBS holder-binding proof generation failed.");
            return proof;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    /// <inheritdoc />
    public bool VerifyHolderBindingProof(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> proof,
        IReadOnlyList<byte[]> revealedMessages, IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(revealedMessages);
        ArgumentNullException.ThrowIfNull(revealedIndices);
        EnsureHolderBindingAvailable();
        RawKeyGuard.RequireLength(publicKey, PublicKeySize, nameof(publicKey), "A BBS issuer public key");

        var revealedCount = ReadCount(revealedIndices, nameof(revealedIndices));
        var issuerLimit = Math.Min(HolderBindingMaxIssuerMessages, MaxProofMessageCount);
        var hiddenIssuerBytes = proof.Length - HolderBindingProofMinLength;
        if (revealedCount > issuerLimit || hiddenIssuerBytes < 0 ||
            hiddenIssuerBytes % ProofScalarSize != 0 || hiddenIssuerBytes / ProofScalarSize > issuerLimit - revealedCount)
            return false;
        if (ReadCount(revealedMessages, nameof(revealedMessages)) != revealedCount)
            return false;
        var snapshot = ReadMessages(revealedMessages, revealedCount, nameof(revealedMessages), out var encodedSize);
        var indices = ReadAscendingIndices(revealedIndices, revealedCount, nameof(revealedIndices));
        if (indices is null)
            return false;

        var encodedMessages = ZkryptiumNative.EncodeMessages(snapshot, encodedSize);
        var encodedIndices = ZkryptiumNative.EncodeIndices(indices);
        return ZkryptiumNative.bbs_holder_binding_proof_verify(publicKey, proof, (nuint)proof.Length,
            header, (nuint)header.Length, presentationHeader, (nuint)presentationHeader.Length,
            encodedMessages, (nuint)encodedMessages.Length, encodedIndices, (nuint)encodedIndices.Length) == 0;
    }

    private static BbsHolderBindingCommitment RequireHolderCommitment(IBbsHolderBindingCommitment commitment)
    {
        ArgumentNullException.ThrowIfNull(commitment);
        return commitment as BbsHolderBindingCommitment
            ?? throw new ArgumentException("The holder commitment belongs to another implementation.", nameof(commitment));
    }

    private static int ReadHolderMessageCount<T>(IReadOnlyList<T> messages, string paramName)
    {
        var count = ReadCount(messages, paramName);
        if (count > HolderBindingMaxIssuerMessages)
            throw new ArgumentOutOfRangeException(paramName, "The list exceeds the holder-binding profile's message-count limit.");
        return count;
    }

    private byte[] EncodeHolderMessages(IReadOnlyList<byte[]> messages, int count, string paramName)
    {
        var snapshot = ReadMessages(messages, count, paramName, out var encodedSize);
        return ZkryptiumNative.EncodeMessages(snapshot, encodedSize);
    }

    private static void EnsureHolderBindingAvailable()
    {
        EnsureNativeAvailable();
        if (HolderBindingNative.LoadError is { } error)
            throw new BbsUnavailableException("The installed BBS native library does not provide draft-05 holder binding.", error);
    }

    private static class HolderBindingNative
    {
        internal static readonly Exception? LoadError = Probe();

        private static Exception? Probe()
        {
            try
            {
                ZkryptiumNative.ProbeHolderBinding();
                return null;
            }
            catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                return error;
            }
        }
    }
}
