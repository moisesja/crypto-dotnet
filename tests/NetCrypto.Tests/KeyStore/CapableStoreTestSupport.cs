using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Shared fixtures and test doubles for the <see cref="ICapableKeyStore"/> suite (issue #26).
/// </summary>
internal static class CapableStoreTestSupport
{
    internal static readonly DefaultKeyGenerator KeyGenerator = new();
    internal static readonly DefaultCryptoProvider CryptoProvider = new();
    internal static readonly DefaultBbsCryptoProvider BbsProvider = new();

    /// <summary>A store with its own backend, in the default namespace, without BBS.</summary>
    internal static CapableInMemoryKeyStore NewStore() => new(KeyGenerator, CryptoProvider);

    /// <summary>A store with its own backend, in the default namespace, with the real BBS provider.</summary>
    internal static CapableInMemoryKeyStore NewBbsStore() => new(KeyGenerator, CryptoProvider, BbsProvider);

    /// <summary>A store over a caller-supplied backend and namespace.</summary>
    internal static CapableInMemoryKeyStore NewStore(
        InMemoryKeyStoreBackend backend, string ns, ICryptoProvider? crypto = null, IBbsCryptoProvider? bbs = null) =>
        new(backend, new KeyStoreNamespaceId(ns), KeyGenerator, crypto ?? CryptoProvider, bbs);

    /// <summary>A fresh idempotency key.</summary>
    internal static KeyOperationId NewOperationId() => new(Guid.NewGuid().ToString("N"));

    /// <summary>Generates a key through the capable path and returns its alias and instance id.</summary>
    internal static async Task<(string Alias, KeyInstanceId InstanceId)> SeedAsync(
        this CapableInMemoryKeyStore store, string alias, KeyType keyType)
    {
        var result = await store.GenerateAsync(new KeyGenerateRequest(NewOperationId(), alias, keyType));
        return (alias, result.InstanceId);
    }

    /// <summary>
    /// Asserts that <paramref name="pair"/> was disposed, and so wiped: a disposed
    /// <see cref="KeyPair"/> throws <see cref="ObjectDisposedException"/> on any key access.
    /// </summary>
    internal static void ShouldBeWiped(KeyPair pair, string because)
        => pair.Invoking(p => p.PublicKey).Should().Throw<ObjectDisposedException>(because);
}

/// <summary>
/// Delegates to the real generator, counts <see cref="Generate"/> calls, and records every pair
/// it returns, so a test can check what became of a key the store obtained but did not keep.
/// </summary>
/// <remarks>
/// Thread-safe: the lock-wait tests generate on background threads.
/// </remarks>
internal sealed class RecordingKeyGenerator : IKeyGenerator
{
    private readonly IKeyGenerator _inner = CapableStoreTestSupport.KeyGenerator;
    private readonly object _gate = new();
    private readonly List<KeyPair> _returned = [];
    private int _generateCalls;

    internal int GenerateCalls => Volatile.Read(ref _generateCalls);

    /// <summary>A snapshot of every pair this generator has returned, in order.</summary>
    internal IReadOnlyList<KeyPair> Returned
    {
        get
        {
            lock (_gate)
                return _returned.ToArray();
        }
    }

    public KeyPair Generate(KeyType keyType)
    {
        Interlocked.Increment(ref _generateCalls);
        return Record(_inner.Generate(keyType));
    }

    public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
        => Record(_inner.FromPrivateKey(keyType, privateKey));

    public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
        => _inner.FromPublicKey(keyType, publicKey);

    public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair)
        => Record(_inner.DeriveX25519FromEd25519(ed25519KeyPair));

    public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
        => _inner.DeriveX25519PublicKeyFromEd25519(ed25519PublicKey);

    private KeyPair Record(KeyPair pair)
    {
        lock (_gate)
            _returned.Add(pair);
        return pair;
    }
}

/// <summary>
/// Records each key pair a <see cref="CapableInMemoryKeyStore"/> creates as its own copy of
/// key-generator output, through its internal <c>OwnedCopyCreated</c> seam. The copy is what the
/// store stores, so it is the pair to check when the backend did not end up holding it.
/// </summary>
/// <remarks>Thread-safe: the lock-wait tests generate on background threads.</remarks>
internal sealed class CopyRecorder
{
    private readonly object _gate = new();
    private readonly List<KeyPair> _copies = [];

    /// <summary>A snapshot of every copy recorded, in order.</summary>
    internal IReadOnlyList<KeyPair> Copies
    {
        get
        {
            lock (_gate)
                return _copies.ToArray();
        }
    }

    internal void Record(KeyPair copy)
    {
        lock (_gate)
            _copies.Add(copy);
    }
}

/// <summary>A <see cref="TimeProvider"/> whose clock fails, counting how often it was read.</summary>
internal sealed class ThrowingTimeProvider : TimeProvider
{
    private int _calls;

    internal int Calls => Volatile.Read(ref _calls);

    public override DateTimeOffset GetUtcNow()
    {
        Interlocked.Increment(ref _calls);
        throw new ClockFailureException();
    }

    /// <summary>The marker the failing clock throws.</summary>
    internal sealed class ClockFailureException() : Exception("The test clock is unavailable.");
}

/// <summary>
/// An <see cref="ICryptoProvider"/> that counts calls and can be told to misbehave: the
/// injected provider is a trust boundary (the Posture-1 swap seam), so the store's handling of
/// a hostile one is part of its contract, not an implementation detail.
/// </summary>
internal sealed class HostileCryptoProvider : ICryptoProvider
{
    private readonly ICryptoProvider _inner = CapableStoreTestSupport.CryptoProvider;

    /// <summary>Thrown instead of signing, when set.</summary>
    internal Func<Exception>? SignThrows { get; set; }

    /// <summary>Returned instead of a real signature, when set.</summary>
    internal Func<byte[]>? SignReturns { get; set; }

    /// <summary>Thrown instead of agreeing, when set.</summary>
    internal Func<Exception>? AgreeThrows { get; set; }

    /// <summary>Returned instead of a real shared secret, when set.</summary>
    internal Func<byte[]>? AgreeReturns { get; set; }

    /// <summary>The last buffer this provider handed back, so a test can mutate it afterwards.</summary>
    internal byte[]? LastReturnedBuffer { get; private set; }

    internal Action<ReadOnlySpan<byte>>? ObserveKey { get; set; }

    internal int SignCalls { get; private set; }

    internal int AgreeCalls { get; private set; }

    public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
        => Sign(keyType, privateKey, data, EcdsaSignatureFormat.Der);

    public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format)
    {
        SignCalls++;
        ObserveKey?.Invoke(privateKey);
        if (SignThrows is { } thrower)
            throw thrower();
        if (SignReturns is { } producer)
            return LastReturnedBuffer = producer();

        return LastReturnedBuffer = _inner.Sign(keyType, privateKey, data, format);
    }

    public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        => _inner.Verify(keyType, publicKey, data, signature);

    public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, EcdsaSignatureFormat format)
        => _inner.Verify(keyType, publicKey, data, signature, format);

    public byte[] KeyAgreement(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
        => _inner.KeyAgreement(privateKey, publicKey);

    public byte[] DeriveSharedSecret(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
    {
        AgreeCalls++;
        ObserveKey?.Invoke(privateKey);
        if (AgreeThrows is { } thrower)
            throw thrower();
        if (AgreeReturns is { } producer)
            return LastReturnedBuffer = producer();

        return LastReturnedBuffer = _inner.DeriveSharedSecret(keyType, privateKey, publicKey);
    }
}

/// <summary>An <see cref="IBbsCryptoProvider"/> that reports itself unavailable and never signs.</summary>
internal sealed class UnavailableBbsProvider : IBbsCryptoProvider
{
    public BbsCiphersuite Ciphersuite => BbsCiphersuite.Bls12381Sha256;

    public bool IsAvailable => false;

    public byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
        => throw new BbsUnavailableException("unavailable");

    public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
        => throw new BbsUnavailableException("unavailable");

    public byte[] DeriveProof(ReadOnlySpan<byte> publicKey, byte[] signature, IReadOnlyList<byte[]> messages,
        IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header = default)
        => throw new BbsUnavailableException("unavailable");

    public bool VerifyProof(ReadOnlySpan<byte> publicKey, byte[] proof, IReadOnlyList<byte[]> revealedMessages,
        IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header = default)
        => throw new BbsUnavailableException("unavailable");
}
