using System.Security.Cryptography;
using NetCrypto.Native;

namespace NetCrypto;

/// <summary>
/// BBS signature operations using BLS12-381-SHA-256 (IETF draft-irtf-cfrg-bbs-signatures-10).
/// Delegates to the zkryptium-ffi native library via P/Invoke.
/// </summary>
/// <remarks>
/// To mint a BBS keypair, use <see cref="DefaultKeyGenerator.Generate"/> with
/// <see cref="KeyType.Bls12381G2"/> (96-byte public key — the variant signed/verified here) or
/// <see cref="KeyType.Bls12381G1"/>. Raw FFI keygen is intentionally internal: there is no public
/// raw secret/public-key minting helper, keeping the surface minimal and backend-agnostic.
/// </remarks>
public sealed class DefaultBbsCryptoProvider : IBbsCryptoProvider
{
    private const int SecretKeySize = 32;
    private const int PublicKeySize = 96;
    private const int SignatureSize = 80;

    // BLS12-381-SHA-256 proof size (IETF draft-10):
    //   proof_len = 3 * point_len + scalar_len * (undisclosed + 4)
    //   where point_len = 48, scalar_len = 32 (i.e. 272 + 32*undisclosed bytes).
    // We allocate the buffer generously off the total message count (always >= the
    // exact size for any reveal pattern) so the call is robust to draft/library drift;
    // the FFI writes the true length back via its out_len parameter.
    private const int ProofPointOverhead = 3 * 48;   // 144
    private const int ProofScalarSize = 32;
    private const int ProofScalarSlack = 8;          // covers the 4 fixed scalars + margin

    // First allocation of ReadOnce's snapshot; it doubles from here as elements arrive.
    private const int ReadOnceInitialCapacity = 16;

    private static readonly bool NativeAvailable;
    private static readonly Exception? NativeLoadError;

    static DefaultBbsCryptoProvider()
    {
        try
        {
            // Probe for the native library by calling a trivial function.
            // bbs_sk_to_pk with empty input will return -1 (error) but that's fine —
            // we only care that the DLL loaded and the entry point resolved.
            ZkryptiumNative.bbs_sk_to_pk(ReadOnlySpan<byte>.Empty, Span<byte>.Empty);
            NativeAvailable = true;
        }
        catch (Exception ex) when (
            ex is DllNotFoundException          // library not present for this RID
            or EntryPointNotFoundException      // wrong/older library: a symbol is missing
            or BadImageFormatException)         // architecture/format mismatch
        {
            // Treat a missing library OR an incompatible/partial one as unavailable so
            // operations surface BbsUnavailableException rather than a raw native error.
            NativeAvailable = false;
            NativeLoadError = ex;
        }
        catch
        {
            // Any other exception means the library loaded and the entry point resolved
            // but the call itself returned an error code, which is fine for a probe.
            NativeAvailable = true;
        }
    }

    /// <summary>
    /// Create a provider for the given BBS ciphersuite.
    /// </summary>
    /// <param name="ciphersuite">The BBS ciphersuite to operate with. Only
    /// <see cref="BbsCiphersuite.Bls12381Sha256"/> is supported in v1.</param>
    /// <exception cref="NotSupportedException">If <paramref name="ciphersuite"/> is not a
    /// supported suite.</exception>
    public DefaultBbsCryptoProvider(BbsCiphersuite ciphersuite = BbsCiphersuite.Bls12381Sha256)
    {
        if (ciphersuite != BbsCiphersuite.Bls12381Sha256)
            throw new NotSupportedException(
                $"BBS ciphersuite '{ciphersuite}' is not supported. " +
                $"Only '{BbsCiphersuite.Bls12381Sha256}' is available.");
        Ciphersuite = ciphersuite;
    }

    /// <inheritdoc />
    public BbsCiphersuite Ciphersuite { get; }

    /// <inheritdoc />
    public bool IsAvailable => NativeAvailable;

    /// <summary>
    /// Reads a caller-supplied list exactly once: <c>Count</c> once, then each element once, by
    /// index. Everything after this — validation, buffer sizing, encoding — works on the returned
    /// array, so it all sees the same list.
    /// </summary>
    /// <remarks>
    /// <see cref="IReadOnlyList{T}"/> is an interface the caller implements. Its <c>Count</c>,
    /// indexer and enumerator need not agree with each other or stay the same between reads:
    /// <c>default(ArraySegment&lt;T&gt;)</c> reports zero elements and throws from its
    /// enumerator, and a custom list can do anything. Reading the list twice — validating one
    /// read of an index and encoding another, or sizing a buffer from <c>Count</c> and filling it
    /// with <c>foreach</c> — let such a list reach the encoder with elements that were never
    /// checked, or leak <see cref="NullReferenceException"/> (an enumerator yielding
    /// <c>null</c>), <see cref="OverflowException"/> (a negative <c>Count</c> sizing an array) or
    /// <see cref="InvalidOperationException"/> where NFR-3 promises a parameter-named fault. The
    /// enumerator is never used. An exception the list's own <c>Count</c> or indexer throws is
    /// the caller's code failing and propagates unchanged.
    /// <para>
    /// <c>Count</c> is a claim, so it bounds the loop but does not size the allocation: the
    /// snapshot starts small and doubles as elements actually arrive, up to exactly
    /// <c>Count</c>. A list that claims two billion elements and delivers none costs sixteen
    /// slots, not gigabytes or an <see cref="OutOfMemoryException"/>.
    /// </para>
    /// <para>
    /// What this does not do: bound the list. A list that really delivers its elements is copied
    /// in full, growing costs about twice the final snapshot in transient allocation, and a
    /// <c>Count</c> above <see cref="Array.MaxLength"/> that is honored for a billion reads ends
    /// in <see cref="OutOfMemoryException"/> at the last growth. This provider has no
    /// message-count limit; <see cref="CapableInMemoryKeyStore"/> has one, and is where an
    /// untrusted list belongs.
    /// </para>
    /// </remarks>
    private static T[] ReadOnce<T>(IReadOnlyList<T> list, string paramName)
    {
        var count = list.Count;
        if (count < 0)
            throw new ArgumentException($"The list reports a negative Count ({count}).", paramName);
        if (count == 0)
            return [];

        var snapshot = new T[Math.Min(count, ReadOnceInitialCapacity)];
        for (var i = 0; i < count; i++)
        {
            // Full, and the list has more to give: double, never past Count. The long keeps the
            // doubling from overflowing; the final length is exactly Count.
            if (i == snapshot.Length)
                Array.Resize(ref snapshot, (int)Math.Min(2L * snapshot.Length, count));
            snapshot[i] = list[i];
        }

        return snapshot;
    }

    private static void EnsureNativeAvailable()
    {
        if (!NativeAvailable)
            throw new BbsUnavailableException(
                "BBS native library (zkryptium_ffi) not found for this platform. " +
                "Pre-built binaries ship in the NetCrypto package for osx-arm64, osx-x64, " +
                "linux-x64, linux-arm64, and win-x64. " +
                "See the README for the supported BBS-absent mode.",
                NativeLoadError);
    }

    /// <inheritdoc />
    public byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages,
        ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(messages);
        EnsureNativeAvailable();

        if (privateKey.Length != SecretKeySize)
            throw new ArgumentException($"BBS+ secret key must be {SecretKeySize} bytes.", nameof(privateKey));

        // An empty message list is valid input (draft-10 §3.5.1: messages is OPTIONAL and
        // defaults to the empty array): the signature then covers the header alone. It is
        // encoded as a count of zero, which the FFI hands to zkryptium as "no messages".

        // Derive the public key from the secret key
        Span<byte> pk = stackalloc byte[PublicKeySize];
        var rc = ZkryptiumNative.bbs_sk_to_pk(privateKey, pk);
        if (rc != 0)
            throw new CryptographicException("Failed to derive BBS+ public key from secret key.");

        var encodedMessages = ZkryptiumNative.EncodeMessages(ReadOnce(messages, nameof(messages)));
        Span<byte> signature = stackalloc byte[SignatureSize];

        rc = ZkryptiumNative.bbs_sign(
            privateKey, pk,
            header, (nuint)header.Length,
            encodedMessages, (nuint)encodedMessages.Length,
            signature);

        if (rc != 0)
            throw new CryptographicException("BBS+ signing failed.");

        return signature.ToArray();
    }

    /// <inheritdoc />
    public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages,
        ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(messages);
        EnsureNativeAvailable();

        if (publicKey.Length != PublicKeySize)
            throw new ArgumentException($"BBS+ public key must be {PublicKeySize} bytes.", nameof(publicKey));
        if (signature.Length != SignatureSize)
            return false;

        var encodedMessages = ZkryptiumNative.EncodeMessages(ReadOnce(messages, nameof(messages)));

        var rc = ZkryptiumNative.bbs_verify(
            publicKey,
            header, (nuint)header.Length,
            encodedMessages, (nuint)encodedMessages.Length,
            signature);

        return rc == 0;
    }

    /// <inheritdoc />
    public byte[] DeriveProof(
        ReadOnlySpan<byte> publicKey,
        byte[] signature,
        IReadOnlyList<byte[]> messages,
        IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader,
        ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(messages);
        ArgumentNullException.ThrowIfNull(revealedIndices);
        EnsureNativeAvailable();

        if (publicKey.Length != PublicKeySize)
            throw new ArgumentException($"BBS+ public key must be {PublicKeySize} bytes.", nameof(publicKey));
        if (signature.Length != SignatureSize)
            throw new ArgumentException($"BBS+ signature must be {SignatureSize} bytes.", nameof(signature));
        // An empty revealed set is valid input (draft-10 §3.5.3: disclosed_indexes is OPTIONAL
        // and defaults to the empty array), over zero or more messages: the proof then discloses
        // no message and is the largest proof for that message count.
        //
        // Validate indices on the managed side so a bad index raises a clear argument exception
        // rather than being cast to a huge uint at the FFI boundary and surfacing as an opaque
        // CryptographicException (NFR-3); it also keeps invalid indices from depending on
        // third-party checks inside the native library. Draft-10 proof_gen requires the
        // disclosed indexes to be distinct, so duplicates are rejected rather than forwarded.
        // With zero messages every index is out of range, so only the empty set passes.
        //
        // Both lists are read once, here; the indices that are range-checked below are the
        // indices that are encoded, and the message count they are checked against is the count
        // that is encoded and that sizes the proof buffer.
        var signedMessages = ReadOnce(messages, nameof(messages));
        var disclosed = ReadOnce(revealedIndices, nameof(revealedIndices));
        var seen = new bool[signedMessages.Length];
        foreach (var index in disclosed)
        {
            if (index < 0 || index >= signedMessages.Length)
                throw new ArgumentOutOfRangeException(nameof(revealedIndices),
                    $"Revealed index {index} is out of range for {signedMessages.Length} message(s).");
            if (seen[index])
                throw new ArgumentException($"Revealed index {index} is duplicated.", nameof(revealedIndices));
            seen[index] = true;
        }

        var encodedMessages = ZkryptiumNative.EncodeMessages(signedMessages);
        var encodedIndices = ZkryptiumNative.EncodeIndices(disclosed);

        // Allocate off the total message count with slack: an upper bound for the proof
        // size under any reveal pattern (undisclosed <= messages.Count; the two are equal
        // when nothing is revealed, which is the largest proof). The FFI writes the actual
        // length into proofLen.
        var proofBufSize = ProofPointOverhead + ProofScalarSize * (signedMessages.Length + ProofScalarSlack);
        var proofBuf = new byte[proofBufSize];

        var rc = ZkryptiumNative.bbs_proof_gen(
            publicKey,
            signature,
            header, (nuint)header.Length,
            presentationHeader, (nuint)presentationHeader.Length,
            encodedMessages, (nuint)encodedMessages.Length,
            encodedIndices, (nuint)encodedIndices.Length,
            proofBuf, (nuint)proofBuf.Length,
            out var proofLen);

        if (rc != 0)
            throw new CryptographicException("BBS+ proof generation failed.");

        return proofBuf.AsSpan(0, (int)proofLen).ToArray();
    }

    /// <inheritdoc />
    public bool VerifyProof(
        ReadOnlySpan<byte> publicKey,
        byte[] proof,
        IReadOnlyList<byte[]> revealedMessages,
        IReadOnlyList<int> revealedIndices,
        ReadOnlySpan<byte> presentationHeader,
        ReadOnlySpan<byte> header = default)
    {
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(revealedMessages);
        ArgumentNullException.ThrowIfNull(revealedIndices);
        EnsureNativeAvailable();

        if (publicKey.Length != PublicKeySize)
            throw new ArgumentException($"BBS+ public key must be {PublicKeySize} bytes.", nameof(publicKey));

        var encodedMessages = ZkryptiumNative.EncodeMessages(ReadOnce(revealedMessages, nameof(revealedMessages)));
        var encodedIndices = ZkryptiumNative.EncodeIndices(ReadOnce(revealedIndices, nameof(revealedIndices)));

        var rc = ZkryptiumNative.bbs_proof_verify(
            publicKey,
            proof, (nuint)proof.Length,
            header, (nuint)header.Length,
            presentationHeader, (nuint)presentationHeader.Length,
            encodedMessages, (nuint)encodedMessages.Length,
            encodedIndices, (nuint)encodedIndices.Length);

        return rc == 0;
    }
}
