using System.Globalization;
using System.Numerics;
using System.Reflection;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// The longest DER encoding a real ECDSA signature can have on P-256 or P-384: <c>r</c> and
/// <c>s</c> both with their top bit set, so each <c>INTEGER</c> carries a leading zero. Built by
/// hand from a verified IEEE P1363 signature, not by the library, so a test can show that a DER
/// length bound admits it: 72 bytes for P-256 and 104 for P-384.
/// </summary>
internal static class LongestDerSignature
{
    internal static readonly BigInteger P256Order = BigInteger.Parse(
        "0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", NumberStyles.HexNumber);

    internal static readonly BigInteger P384Order = BigInteger.Parse(
        "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
        NumberStyles.HexNumber);

    /// <summary>
    /// Signs with <paramref name="signP1363"/> until <c>r</c> has its top bit set (about one try
    /// in two: the curve's signing is randomized), replaces <c>s</c> with <c>n − s</c> when only
    /// that one has its top bit set (both verify), and encodes the pair in DER.
    /// </summary>
    internal static async Task<byte[]> FromAsync(Func<Task<byte[]>> signP1363, int coordinateLength, BigInteger order)
    {
        var topBit = BigInteger.One << (8 * coordinateLength - 1);
        for (var attempt = 0; attempt < 256; attempt++)
        {
            var p1363 = await signP1363();
            var r = new BigInteger(p1363.AsSpan(0, coordinateLength), isUnsigned: true, isBigEndian: true);
            var s = new BigInteger(p1363.AsSpan(coordinateLength, coordinateLength), isUnsigned: true, isBigEndian: true);
            if (r < topBit)
                continue;
            if (s < topBit)
                s = order - s;
            if (s < topBit)
                continue;

            var integerLength = 2 + 1 + coordinateLength;
            var der = new byte[2 + 2 * integerLength];
            der[0] = 0x30;
            der[1] = (byte)(2 * integerLength);
            WriteInteger(der.AsSpan(2, integerLength), r, coordinateLength);
            WriteInteger(der.AsSpan(2 + integerLength, integerLength), s, coordinateLength);
            return der;
        }

        throw new InvalidOperationException("No signature with both top bits set in 256 attempts.");
    }

    /// <summary>
    /// A well-formed DER <c>SEQUENCE { INTEGER r, INTEGER s }</c> with <c>r = s = 2^520</c>, built
    /// by hand: the shape and length, 139 bytes, of the longest real P-521 signature. Each value is
    /// 66 bytes with top byte <c>0x01</c>, below the order and with its top bit clear, so it takes
    /// no leading zero; the 136-byte content needs the long-form length <c>0x81 0x88</c>. It is not
    /// a signature by any key a test generates, so it reaches verification and fails there.
    /// </summary>
    internal static byte[] ShapedLikeTheLongestP521()
    {
        var value = new byte[66];
        value[0] = 0x01;
        byte[] integer = [0x02, (byte)value.Length, .. value];
        return [0x30, 0x81, (byte)(2 * integer.Length), .. integer, .. integer];
    }

    private static void WriteInteger(Span<byte> target, BigInteger value, int coordinateLength)
    {
        target[0] = 0x02;
        target[1] = (byte)(coordinateLength + 1);
        target[2] = 0x00;
        value.TryWriteBytes(target[3..], out var written, isUnsigned: true, isBigEndian: true).Should().BeTrue();
        written.Should().Be(coordinateLength);
    }
}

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
        return (alias, result.Info.InstanceId);
    }

    /// <summary>
    /// Imports <paramref name="pair"/> through the request path
    /// (<see cref="TransferableKeyMaterial.FromKeyPair"/>), the replacement for the removed
    /// alias-only <c>ImportAsync(alias, KeyPair)</c>. The store copies the material, so the
    /// caller still owns <paramref name="pair"/>.
    /// </summary>
    internal static async Task<(string Alias, KeyInstanceId InstanceId)> ImportPairAsync(
        this ICapableKeyStore store, string alias, KeyPair pair, CancellationToken ct = default)
    {
        using var material = TransferableKeyMaterial.FromKeyPair(pair);
        var result = await store.ImportAsync(new KeyImportRequest(NewOperationId(), alias, material), ct);
        return (alias, result.Info.InstanceId);
    }

    /// <summary>
    /// Deletes whatever instance <paramref name="alias"/> currently holds, through the request
    /// path: the replacement for the removed alias-only <c>DeleteAsync(alias)</c>. Returns
    /// <c>false</c> when the alias holds no key.
    /// </summary>
    internal static async Task<bool> DeleteAliasAsync(this ICapableKeyStore store, string alias, CancellationToken ct = default)
    {
        var info = await store.GetInfoAsync(alias, ct);
        if (info is null)
            return false;
        var result = await store.DeleteAsync(new KeyDeleteRequest(NewOperationId(), alias, info.InstanceId), ct);
        return result.Deleted;
    }

    /// <summary>The aliases <see cref="ICapableKeyStore.ListKeysAsync"/> reports, in its order.</summary>
    internal static async Task<IReadOnlyList<string>> ListAliasesAsync(this ICapableKeyStore store, CancellationToken ct = default)
        => (await store.ListKeysAsync(ct)).Select(info => info.Alias).ToArray();

    /// <summary>
    /// Plants <paramref name="pair"/> in <paramref name="backend"/> under
    /// <paramref name="alias"/> in namespace <paramref name="ns"/> <b>without any of the
    /// store's checks</b>, and returns the instance id it was given. The store takes ownership:
    /// deleting the alias or disposing the backend wipes the pair.
    /// </summary>
    /// <remarks>
    /// Test seam only. Before 2.0.0 the alias-only <c>ImportAsync(alias, KeyPair)</c> stored a
    /// pair as given, which is how tests reached the store's defenses against its own malformed
    /// state (mismatched halves, wrong-length keys). That member is gone (issue #118) and every
    /// public path now validates, so those defenses are reached by writing the backend directly.
    /// <paramref name="publicKeyOverride"/> replaces the advertised public key in the stored info.
    /// </remarks>
    internal static KeyInstanceId PlantUnchecked(
        InMemoryKeyStoreBackend backend, string ns, string alias, KeyPair pair, byte[]? publicKeyOverride = null)
    {
        var instanceId = new KeyInstanceId(Guid.NewGuid().ToString("N"));
        var info = new StoredKeyInfo
        {
            Alias = alias,
            KeyType = pair.KeyType,
            PublicKey = publicKeyOverride ?? pair.PublicKey,
            InstanceId = instanceId,
        };
        lock (backend.Gate)
            backend.Keys[(ns, alias)] = new InMemoryKeyStoreBackend.StoredEntry(pair, info, instanceId);
        return instanceId;
    }

    /// <summary>The namespace a store created without an explicit one operates in.</summary>
    internal const string DefaultNamespace = CapableInMemoryKeyStore.DefaultNamespaceValue;

    /// <summary>
    /// A <see cref="KeyGenerateRequest"/> carrying <paramref name="keyType"/> even when it is outside
    /// the enum, which the record's own <c>KeyType</c> accessor refuses (issue #78).
    /// </summary>
    /// <remarks>
    /// Test seam only. The request is built valid and its private backing field is then rewritten
    /// by reflection, because the constructor validates and so does the accessor that an object
    /// initializer or a <c>with</c> expression setting the key type runs. The store still checks the key type at entry
    /// because a request can be built this way (reflection, unsafe code, a serializer that writes
    /// fields), and that check is what these requests reach.
    /// </remarks>
    internal static KeyGenerateRequest GenerateRequestBypassingValidation(string alias, KeyType keyType)
    {
        var request = new KeyGenerateRequest(NewOperationId(), alias, KeyType.Ed25519);
        SetBackingField(request, "_keyType", keyType);
        request.KeyType.Should().Be(keyType, "the seam must actually carry the value past the accessor");
        return request;
    }

    /// <summary>
    /// A copy of <paramref name="request"/> carrying <paramref name="profile"/> even when it is
    /// outside the enum, which the record's own <c>Profile</c> accessor refuses (issue #78). The
    /// same seam as <see cref="GenerateRequestBypassingValidation"/>, for the same reason: the
    /// store's own profile check is reachable only by a request built without the accessor.
    /// </summary>
    internal static KeyBbsPseudonymSignRequest WithProfileBypassingValidation(
        this KeyBbsPseudonymSignRequest request, BbsPseudonymProfile profile)
    {
        var copy = request with { };
        SetBackingField(copy, "_profile", profile);
        copy.Profile.Should().Be(profile, "the seam must actually carry the value past the accessor");
        return copy;
    }

    // FieldInfo.SetValue writes an instance readonly field; the field names are the records'
    // private backing fields in KeyStoreRequests.cs.
    private static void SetBackingField<T>(object target, string fieldName, T value)
    {
        var field = target.GetType().GetField(fieldName, BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException($"{target.GetType().Name} has no instance field '{fieldName}'.");
        field.FieldType.Should().Be(typeof(T));
        field.SetValue(target, value);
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
