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

    // The part of a proof that does not depend on the message count: three points and four
    // scalars (draft-10 §4.2.4.5), so a proof over U hidden messages is 272 + 32·U bytes.
    private const int ProofFixedLength = ProofPointOverhead + 4 * ProofScalarSize;   // 272

    // Default for MaxProofMessageCount: the cap CapableInMemoryKeyStore puts on BBS signing
    // (MaxBbsMessageCount), so a proof derived from any signature the store can make verifies.
    internal const int DefaultMaxProofMessageCount = 4096;

    // First allocation of a list snapshot; it doubles from here as elements arrive.
    private const int InitialSnapshotCapacity = 16;

    // Largest message count for which DeriveProof tracks repeated indices with one flag per
    // message; above it, with a sorted set. See ReadIndices.
    private const int MaxFlaggedMessageCount = 1024 * 1024;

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
    /// The largest number of signed messages — revealed plus hidden — that a proof passed to
    /// <see cref="VerifyProof"/> may cover. <see cref="VerifyProof"/> returns <c>false</c> for a
    /// larger proof without calling the native library. Defaults to 4096.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Verifying a proof costs work in proportion to the number of messages it covers, about
    /// 0.42 ms of CPU per message on an Apple M3 Max core: one generator (a hash-to-curve) and
    /// one scalar multiplication each. That number is <c>R + U</c>: <c>R</c> revealed messages,
    /// which the presentation supplies, and <c>U</c> hidden ones, which the proof's own length
    /// gives (for <see cref="BbsCiphersuite.Bls12381Sha256"/> a proof is 272 bytes plus 32 for each
    /// hidden message). The sender of a proof chooses both, so without a bound a 960 KB proof took
    /// the verifier 12.6 s to reject (issue #56). The draft sets no limit.
    /// </para>
    /// <para>
    /// The default, 4096, is the cap <see cref="CapableInMemoryKeyStore"/> puts on BBS signing, so
    /// every proof derived from a signature that store can make verifies; it still lets one proof
    /// cost about 1.7 s. A verifier that accepts proofs from the network should set it to the
    /// largest message count its credentials have. A proof over the limit returns <c>false</c>
    /// exactly as a forged one does, so when a large legitimate proof fails, check this value.
    /// <see cref="int.MaxValue"/> removes the bound (the behavior through 1.8.0).
    /// </para>
    /// <para>
    /// The bound applies to <see cref="VerifyProof"/> only. <see cref="Sign"/>,
    /// <see cref="Verify"/> and <see cref="DeriveProof"/> cost the same per message, but there the
    /// count is the <c>Count</c> of a list the caller built and can bound itself.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">The value is negative.</exception>
    public int MaxProofMessageCount
    {
        get => _maxProofMessageCount;
        init
        {
            // Validated here, in the accessor, not in an initializer (L11).
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            _maxProofMessageCount = value;
        }
    }

    private readonly int _maxProofMessageCount = DefaultMaxProofMessageCount;

    // ── Reading the caller's lists ──────────────────────────────────────────────────────────
    //
    // IReadOnlyList<T> is an interface the caller implements. Its Count, indexer and enumerator
    // need not agree with each other or stay the same between reads: default(ArraySegment<T>)
    // reports zero elements and throws from its enumerator, and a custom list can do anything.
    // Four rules, kept by ReadCount, ReadMessages, ReadIndices, ReadAscendingIndices and Append
    // below:
    //
    // 1. Each list is read ONCE: Count once, then each element once, by index. The enumerator is
    //    never used. Validation, buffer sizing and encoding all work on the returned snapshot, so
    //    they all see the same list. Reading twice — validating one read of an index and encoding
    //    another, or sizing a buffer from Count and filling it with foreach — let an inconsistent
    //    list reach the encoder with elements that were never checked, or leak
    //    NullReferenceException (an enumerator yielding null), OverflowException (a negative
    //    Count sizing an array) or InvalidOperationException where NFR-3 promises a
    //    parameter-named fault.
    // 2. Each element is CHECKED AS IT IS READ, before the snapshot grows for the next one. A
    //    list that is invalid at its first element is rejected after one read, as it was before
    //    lists were snapshotted; it does not cost a read and a slot for every element. In
    //    VerifyProof, an index not above the one before it ends the read with "does not verify".
    // 3. Count is a claim, so it bounds the loop but does not size any allocation. The snapshot
    //    starts small and doubles as elements actually arrive, up to exactly Count; what tracks
    //    repeated indices is at most 1 MiB or grows with the indices delivered. A list that
    //    claims two billion elements and delivers none costs sixteen slots, not gigabytes or an
    //    OutOfMemoryException.
    // 4. An exception the list's own Count or indexer throws is the caller's code failing, and
    //    propagates unchanged.
    //
    // What this does not do: bound the list. A list that really delivers its elements is copied
    // in full, growing costs about twice the final snapshot in transient allocation, and a Count
    // above Array.MaxLength that is honored for a billion reads ends in OutOfMemoryException at
    // the last growth. Sign, Verify and DeriveProof have no message-count limit;
    // CapableInMemoryKeyStore has one, and is where an untrusted list to sign belongs.
    // VerifyProof bounds the messages a proof covers (MaxProofMessageCount), but only after
    // reading the lists, so that bound limits the native work, not these reads.

    /// <summary>Reads a caller list's <c>Count</c>, once. A negative count is a parameter fault.</summary>
    private static int ReadCount<T>(IReadOnlyList<T> list, string paramName)
    {
        var count = list.Count;
        if (count < 0)
            throw new ArgumentException($"The list reports a negative Count ({count}).", paramName);
        return count;
    }

    /// <summary>
    /// Reads <paramref name="count"/> messages, each once by index, rejecting a <c>null</c>
    /// message at the read that finds it.
    /// </summary>
    /// <remarks>
    /// The fault names <c>messages</c> for every caller, as the encoder's own check always has —
    /// including <see cref="VerifyProof"/>, whose parameter is <c>revealedMessages</c>. That
    /// naming is tracked separately (issue #43) and is deliberately left as it was here.
    /// </remarks>
    private static byte[][] ReadMessages(IReadOnlyList<byte[]> messages, int count)
    {
        if (count == 0)
            return [];

        var snapshot = new byte[Math.Min(count, InitialSnapshotCapacity)][];
        for (var i = 0; i < count; i++)
        {
            var message = messages[i];
            if (message is null)
                throw new ArgumentException($"Message at index {i} is null.", nameof(messages));
            Append(ref snapshot, i, count, message);
        }

        return snapshot;
    }

    /// <summary>
    /// Reads <paramref name="count"/> indices for proof generation, each once by index, checking
    /// each against <paramref name="signedMessageCount"/> and against the indices already read, at
    /// the read that delivers it.
    /// </summary>
    /// <remarks>
    /// Draft-10 proof_gen requires the disclosed indexes to be in range and distinct. Checking
    /// them here raises a clear argument exception instead of letting a bad index be cast to a
    /// huge unsigned value at the FFI boundary and come back as an opaque
    /// <see cref="CryptographicException"/> (NFR-3), and keeps the check from depending on the
    /// native library. Their order is not checked here: zkryptium sorts them, so the proof is the
    /// proof for the sorted indices (issue #49).
    /// </remarks>
    private static int[] ReadIndices(IReadOnlyList<int> revealedIndices, int count, int signedMessageCount)
    {
        if (count == 0)
            return [];

        var snapshot = new int[Math.Min(count, InitialSnapshotCapacity)];
        bool[]? seenFlags = null;
        SortedSet<int>? seenSet = null;
        for (var i = 0; i < count; i++)
        {
            var index = revealedIndices[i];
            if (index < 0 || index >= signedMessageCount)
                throw new ArgumentOutOfRangeException(nameof(revealedIndices),
                    $"Revealed index {index} is out of range for {signedMessageCount} message(s).");

            // Has this index been read already? One flag per message is what this method
            // has always used, and is exact and constant-time. But the message count is still
            // only the other list's claim at this point, so it may size an allocation only
            // while that stays harmless if the claim is false: up to MaxFlaggedMessageCount
            // (1 MiB of flags). Beyond that — far past any message count a proof is practical
            // for — a sorted set, which grows with the indices actually delivered (about 48
            // bytes each) and, having no hash, cannot be slowed down by indices chosen to
            // collide.
            bool repeated;
            if (signedMessageCount <= MaxFlaggedMessageCount)
            {
                seenFlags ??= new bool[signedMessageCount];
                repeated = seenFlags[index];
                seenFlags[index] = true;
            }
            else
            {
                repeated = !(seenSet ??= []).Add(index);
            }

            if (repeated)
                throw new ArgumentException($"Revealed index {index} is duplicated.", nameof(revealedIndices));

            Append(ref snapshot, i, count, index);
        }

        return snapshot;
    }

    /// <summary>
    /// Reads <paramref name="count"/> indices for proof verification, each once by index, and
    /// returns <c>null</c> at the first index that is not greater than the one before it.
    /// </summary>
    /// <remarks>
    /// Draft-10 ProofVerify (§3.5.4) takes the disclosed indexes "in ascending order", and the
    /// challenge hashes each index with its message in the order given, so a proof only verifies
    /// for that order. zkryptium 0.9.0 sorts the index/message pairs itself, which would accept a
    /// valid proof presented in any order; 0.6.1 sorted the indices but not the messages. Both
    /// differ from the draft and from the second implementation NetCrypto is checked against, so
    /// the order is checked here: anything but strictly ascending — out of order, or repeated —
    /// is a proof that does not verify. A list that is out of order at its first pair is rejected
    /// after two reads. Range is not checked: an index the proof does not carry is simply a proof
    /// that does not verify.
    /// </remarks>
    private static int[]? ReadAscendingIndices(IReadOnlyList<int> revealedIndices, int count)
    {
        if (count == 0)
            return [];

        var snapshot = new int[Math.Min(count, InitialSnapshotCapacity)];
        for (var i = 0; i < count; i++)
        {
            var index = revealedIndices[i];
            if (i > 0 && index <= snapshot[i - 1])
                return null;

            Append(ref snapshot, i, count, index);
        }

        return snapshot;
    }

    /// <summary>
    /// Stores an element that has just been read and checked, growing the snapshot first if it
    /// is full: doubled, never past <paramref name="count"/>, so the final length is exactly
    /// <paramref name="count"/>. The <c>long</c> keeps the doubling from overflowing.
    /// </summary>
    private static void Append<T>(ref T[] snapshot, int position, int count, T element)
    {
        if (position == snapshot.Length)
            Array.Resize(ref snapshot, (int)Math.Min(2L * snapshot.Length, count));
        snapshot[position] = element;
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

        var encodedMessages = ZkryptiumNative.EncodeMessages(
            ReadMessages(messages, ReadCount(messages, nameof(messages))));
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

        var encodedMessages = ZkryptiumNative.EncodeMessages(
            ReadMessages(messages, ReadCount(messages, nameof(messages))));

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
        // no message and is the largest proof for that message count. With zero messages every
        // index is out of range, so only the empty set passes.
        //
        // Order matters. The message count is read first because the indices are checked against
        // it; then the indices, each range- and uniqueness-checked as it is read; then the
        // messages, each null-checked as it is read. So a bad index is reported before any message
        // is read — a bad index has always been reported ahead of a null message — and neither
        // costs more reads than it takes to find. The indices checked are the indices encoded,
        // and the count they are checked against is the count of messages then read, encoded,
        // and used to size the proof buffer.
        var messageCount = ReadCount(messages, nameof(messages));
        var disclosed = ReadIndices(
            revealedIndices, ReadCount(revealedIndices, nameof(revealedIndices)), messageCount);
        var signedMessages = ReadMessages(messages, messageCount);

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

        // Messages first, then indices, as before: a null message is still reported whatever the
        // indices are. Indices that are not strictly ascending make the proof one that does not
        // verify (see ReadAscendingIndices); the native library is not called.
        var messages = ReadMessages(revealedMessages, ReadCount(revealedMessages, nameof(revealedMessages)));
        var indices = ReadAscendingIndices(revealedIndices, ReadCount(revealedIndices, nameof(revealedIndices)));
        if (indices is null || messages.Length != indices.Length)
            return false;

        // Bound the work (issue #56). Verification costs one generator and one scalar
        // multiplication per message the proof covers: L = R + U (draft-10 §3.5.4), with R the
        // revealed indices and U the hidden messages implied by the proof's length. The sender
        // chooses both. A proof longer than the longest one MaxProofMessageCount allows for this
        // R does not verify. This caps the length; it does not check it — a proof of invalid
        // length under the cap is rejected by zkryptium's own first check (#41). In long, so
        // MaxProofMessageCount = int.MaxValue is "no limit" rather than an overflow. Checked
        // after the reads, so every argument fault is reported as before, and before anything is
        // encoded.
        if (indices.Length > MaxProofMessageCount
            || proof.Length > ProofFixedLength + (long)ProofScalarSize * (MaxProofMessageCount - indices.Length))
            return false;

        var encodedMessages = ZkryptiumNative.EncodeMessages(messages);
        var encodedIndices = ZkryptiumNative.EncodeIndices(indices);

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
