namespace NetCrypto.Tests.Crypto;

/// <summary>
/// An <see cref="IBbsHolderStateStore"/> over <see cref="InMemoryBbsHolderStateStore"/> that records the buffers
/// custody hands it and returns, and that lets a test tamper with records or inject faults.
/// </summary>
internal sealed class ObservingHolderStateStore : IBbsHolderStateStore, IDisposable
{
    private readonly InMemoryBbsHolderStateStore _inner = new();
    private readonly Dictionary<string, byte[]> _replacements = new(StringComparer.Ordinal);

    /// <summary>Each buffer custody passed to <see cref="CreateAsync"/>, kept so a test can see it wiped.</summary>
    internal List<ReadOnlyMemory<byte>> CreatedBuffers { get; } = [];

    /// <summary>A copy of each record as it was when custody created it.</summary>
    internal Dictionary<string, byte[]> CreatedRecords { get; } = new(StringComparer.Ordinal);

    /// <summary>Each array <see cref="ReadAsync"/> returned, kept so a test can see custody wiped it.</summary>
    internal List<byte[]> ReturnedArrays { get; } = [];

    internal int Creates { get; private set; }
    internal int Reads { get; private set; }
    internal int Deletes { get; private set; }

    /// <summary>When set, every call throws what it returns instead of reaching the inner store.</summary>
    internal Func<Exception>? Fault { get; set; }

    /// <summary>Runs inside <see cref="CreateAsync"/> after the inner store has accepted the record.</summary>
    internal Action? AfterCreate { get; set; }

    /// <summary>Writes over the caller's buffer after the inner store has copied it, as an in-place sealer would.</summary>
    internal bool ScrambleHandedBuffer { get; set; }

    /// <summary>Runs at the start of each <see cref="ReadAsync"/>, before the record is looked up.</summary>
    internal Action<string>? BeforeRead { get; set; }

    /// <summary>Makes <see cref="ReadAsync"/> return <paramref name="bytes"/> for <paramref name="id"/>.</summary>
    internal void Replace(string id, byte[] bytes) => _replacements[id] = bytes;

    public async Task CreateAsync(string id, ReadOnlyMemory<byte> record, CancellationToken ct = default)
    {
        Creates++;
        if (Fault is { } fault)
            throw fault();
        CreatedBuffers.Add(record);
        CreatedRecords[id] = record.ToArray();
        await _inner.CreateAsync(id, record, ct);
        if (ScrambleHandedBuffer && System.Runtime.InteropServices.MemoryMarshal.TryGetArray(record, out var segment))
            segment.AsSpan().Fill(0xaa);
        AfterCreate?.Invoke();
    }

    public async Task<byte[]?> ReadAsync(string id, CancellationToken ct = default)
    {
        Reads++;
        if (Fault is { } fault)
            throw fault();
        BeforeRead?.Invoke(id);
        var record = _replacements.TryGetValue(id, out var replacement)
            ? (byte[])replacement.Clone()
            : await _inner.ReadAsync(id, ct);
        if (record is not null)
            ReturnedArrays.Add(record);
        return record;
    }

    public Task<bool> DeleteAsync(string id, CancellationToken ct = default)
    {
        Deletes++;
        if (Fault is { } fault)
            throw fault();
        return _inner.DeleteAsync(id, ct);
    }

    public void Dispose() => _inner.Dispose();
}

internal static class HolderStateTestSupport
{
    internal static readonly byte[][] Messages = ["Ada"u8.ToArray(), "Member since 2024"u8.ToArray(), "Gold"u8.ToArray()];
    internal static readonly byte[] Header = "issuer context"u8.ToArray();
    internal static readonly byte[] Challenge = "verifier challenge"u8.ToArray();
    internal static readonly byte[] VerifierContext = "https://verifier.example"u8.ToArray();

    internal static IReadOnlyList<ReadOnlyMemory<byte>> StoreMessages =>
        Array.ConvertAll(Messages, bytes => (ReadOnlyMemory<byte>)bytes);

    /// <summary>The BLS12-381 scalar group order r, big-endian.</summary>
    internal static byte[] GroupOrder => Convert.FromHexString(
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");

    internal static bool IsWiped(ReadOnlyMemory<byte> buffer) => !buffer.Span.ContainsAnyExcept((byte)0);

    /// <summary>A key store holding one BLS12-381 G2 issuer key.</summary>
    internal static async Task<Issuer> NewIssuerAsync()
    {
        var store = NetCrypto.Tests.KeyStore.CapableStoreTestSupport.NewBbsStore();
        var (alias, instance) = await NetCrypto.Tests.KeyStore.CapableStoreTestSupport.SeedAsync(store, "issuer", KeyType.Bls12381G2);
        var publicKey = (await store.GetInfoAsync(alias, instance))!.PublicKey;
        return new Issuer(store, alias, instance, publicKey);
    }

    internal sealed record Issuer(CapableInMemoryKeyStore Store, string Alias, KeyInstanceId Instance, byte[] PublicKey)
        : IDisposable
    {
        internal Task<byte[]> BlindSignAsync(byte[] commitment) =>
            Store.SignBbsBlindAsync(new KeyBbsBlindSignRequest(Alias, Instance, KeyStoreAlgorithms.BbsBlindBls12381Sha256,
                StoreMessages, Header, commitment));

        internal Task<byte[]> PseudonymSignAsync(BbsPseudonymProfile profile, byte[] commitment, byte[] entropy) =>
            Store.SignBbsPseudonymAsync(new KeyBbsPseudonymSignRequest(Alias, Instance,
                KeyStoreAlgorithms.BbsPseudonymBls12381Sha256, StoreMessages, Header, profile, commitment, entropy));

        public void Dispose() => Store.Dispose();
    }
}
