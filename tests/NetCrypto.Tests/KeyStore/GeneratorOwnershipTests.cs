using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #39, adversarial round 1. The store must own the key it keeps. A key generator is
/// injected code: it may keep the pair it returned, dispose it later or return it again, and it
/// (or the injected time provider) may dispose the store or its backend while the call runs
/// under the backend lock. None of that may leave the store holding a wiped key, wipe a key the
/// store holds, or commit a key to a backend whose <c>Dispose</c> has already run.
/// </summary>
public class GeneratorOwnershipTests
{
    private static readonly byte[] Payload = "payload"u8.ToArray();

    public enum Path
    {
        RequestGenerate,
        LegacyGenerate,
        RequestImport,
    }

    public static TheoryData<Path> AllPaths() => new(Enum.GetValues<Path>());

    // ---------------------------------------------------------- the store keeps its own copy

    [Theory]
    [MemberData(nameof(AllPaths))]
    public async Task OnSuccess_TheStoreKeepsItsOwnCopy_AndWipesTheGeneratorsInstance(Path path)
    {
        var generator = new ScriptedKeyGenerator();
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, generator, copies: copies);
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);

        var info = await Through(store, path, "k", source);

        generator.Returned.Should().ContainSingle("the store obtained exactly one pair from the generator");
        CapableStoreTestSupport.ShouldBeWiped(
            generator.Returned[0], "the generator's instance is never stored, so the store wipes it");
        copies.Copies.Should().ContainSingle("the store made one copy");
        backend.Keys[("ns", "k")].KeyPair.Should().BeSameAs(
            copies.Copies[0], "the store keeps the copy that only it references");

        var signature = await store.SignAsync("k", Payload);
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, info.PublicKey, Payload, signature)
            .Should().BeTrue("the stored copy is the validated key");
    }

    // ---------------------------------------------------------- a generator that keeps its instance

    [Theory]
    [MemberData(nameof(AllPaths))]
    public async Task AGeneratorThatReturnsTheSameInstanceAgain_CannotWipeOrShareAStoredKey(Path path)
    {
        // Round 1 F2: the store used to keep the generator's own instance. A generator that
        // returned it again made two aliases share one pair, and a second call the store refused
        // wiped the key the first call had stored.
        var generator = new ScriptedKeyGenerator { ReuseInstance = true };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, generator);
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var secondSource = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var first = await Through(store, path, "a", source);

        var again = () => Through(store, path, "b", secondSource);

        var thrown = (await again.Should().ThrowAsync<KeyStoreException>(
            "the instance came back disposed, because the store wiped it after copying it")).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<ObjectDisposedException>();
        (await store.GetInfoAsync("b")).Should().BeNull("a rejected pair is not stored");
        backend.Keys[("ns", "a")].KeyPair.Should().NotBeSameAs(
            generator.Returned[0], "the first alias holds the store's copy, not the generator's instance");

        var signature = await store.SignAsync("a", Payload);
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, first.PublicKey, Payload, signature)
            .Should().BeTrue("the key stored under the first alias was neither shared nor wiped");
    }

    // ---------------------------------------------------------- injected code disposes the store

    public static TheoryData<Path, string, string> DisposalFromInjectedCode()
    {
        var data = new TheoryData<Path, string, string>();
        foreach (var disposed in new[] { "store", "backend" })
        {
            data.Add(Path.RequestGenerate, "generator", disposed);
            data.Add(Path.RequestGenerate, "clock", disposed);
            data.Add(Path.RequestImport, "generator", disposed);
            data.Add(Path.RequestImport, "clock", disposed);
            data.Add(Path.LegacyGenerate, "generator", disposed);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(DisposalFromInjectedCode))]
    public async Task InjectedCodeThatDisposesTheStoreOrBackend_GetsDisposal_AndNothingIsCommitted(
        Path path, string culprit, string disposed)
    {
        // Round 1 F1: the request paths run the generator and the clock under the backend lock.
        // Monitor is reentrant and the operation scope does not refuse Dispose, so either could
        // dispose the store or the backend there. The call then wrote the key into a backend whose
        // Dispose had already run, where nothing would ever wipe it, and reported success.
        var generator = new ScriptedKeyGenerator();
        var copies = new CopyRecorder();
        var clock = new CallbackTimeProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, generator, clock, copies);
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var material = path == Path.RequestImport ? TransferableKeyMaterial.FromKeyPair(source) : null;
        Action dispose = disposed == "store" ? store.Dispose : backend.Dispose;
        if (culprit == "generator")
            generator.During = dispose;
        else
            clock.OnRead = dispose;

        var act = () => Through(store, path, "k", source, material);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>(
            $"the {disposed} was disposed by the {culprit} before the store committed the key");
        generator.Returned.Should().ContainSingle("the store obtained exactly one pair");
        copies.Copies.Should().ContainSingle("the store made one copy of it");
        CapableStoreTestSupport.ShouldBeWiped(copies.Copies[0], "a copy the store did not keep is wiped");
        if (culprit == "clock")
            clock.Reads.Should().Be(1, "the call reached the clock, so the disposal happened inside it");

        if (disposed == "backend")
        {
            backend.Keys.Should().BeEmpty("nothing is committed to a backend after its Dispose has run");
            backend.Ledger.Should().BeEmpty("nothing is recorded in a backend after its Dispose has run");
        }
        else
        {
            using var observer = new CapableInMemoryKeyStore(
                backend, new KeyStoreNamespaceId("ns"),
                CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
            (await observer.ListAsync()).Should().BeEmpty("a disposed store commits nothing");
            backend.Ledger.Should().BeEmpty("a disposed store records no receipt");
        }
    }

    // ---------------------------------------------------------- caller-visible ordering

    [Fact]
    public async Task RequestGenerate_OfAnAliasThatExists_NeverRunsTheGenerator()
    {
        // Round 1 T1: the request overload checks the alias under the lock before it generates,
        // so a duplicate alias costs no key and leaves nothing to wipe.
        var generator = new CountingKeyGenerator();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = NewStore(backend, generator);
        await store.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        var act = () => store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        await act.Should().ThrowExactlyAsync<InvalidOperationException>("a duplicate alias is the caller's fault");
        generator.GenerateCalls.Should().Be(1, "only the first call reached the generator");
    }

    // ---------------------------------------------------------- helpers

    private static CapableInMemoryKeyStore NewStore(
        InMemoryKeyStoreBackend backend, IKeyGenerator generator, TimeProvider? clock = null, CopyRecorder? copies = null) =>
        new(backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider,
            bbsProvider: null, timeProvider: clock)
        {
            OwnedCopyCreated = copies is null ? null : copies.Record,
        };

    private static async Task<StoredKeyInfo> Through(
        CapableInMemoryKeyStore store, Path path, string alias, KeyPair source, TransferableKeyMaterial? material = null)
    {
        switch (path)
        {
            case Path.RequestGenerate:
                return (await store.GenerateAsync(
                    new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), alias, KeyType.Ed25519))).Info;
            case Path.LegacyGenerate:
                return await store.GenerateAsync(alias, KeyType.Ed25519);
            case Path.RequestImport:
                using (var owned = material is null ? TransferableKeyMaterial.FromKeyPair(source) : null)
                {
                    return (await store.ImportAsync(new KeyImportRequest(
                        CapableStoreTestSupport.NewOperationId(), alias, material ?? owned!))).Info;
                }

            default:
                throw new ArgumentOutOfRangeException(nameof(path));
        }
    }

    /// <summary>
    /// Delegates to the real generator and records every pair it returns. It can return the same
    /// instance every time, and run code just before it returns.
    /// </summary>
    private sealed class ScriptedKeyGenerator : IKeyGenerator
    {
        private readonly IKeyGenerator _inner = CapableStoreTestSupport.KeyGenerator;
        private KeyPair? _reused;

        /// <summary>Return the first pair made, every time, instead of a new one.</summary>
        internal bool ReuseInstance { get; init; }

        /// <summary>Runs inside <see cref="Generate"/> and <see cref="FromPrivateKey"/>, once.</summary>
        internal Action? During { get; set; }

        internal List<KeyPair> Returned { get; } = [];

        public KeyPair Generate(KeyType keyType) => Return(() => _inner.Generate(keyType));

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
        {
            if (ReuseInstance && _reused is { } reused)
                return Return(() => reused);

            var made = _inner.FromPrivateKey(keyType, privateKey);
            return Return(() => made);
        }

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => _inner.FromPublicKey(keyType, publicKey);

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair)
            => _inner.DeriveX25519FromEd25519(ed25519KeyPair);

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => _inner.DeriveX25519PublicKeyFromEd25519(ed25519PublicKey);

        private KeyPair Return(Func<KeyPair> make)
        {
            var pair = ReuseInstance ? _reused ??= make() : make();
            Returned.Add(pair);
            var during = During;
            During = null;
            during?.Invoke();
            return pair;
        }
    }

    /// <summary>A real clock that runs <see cref="OnRead"/> on the first read it sees.</summary>
    private sealed class CallbackTimeProvider : TimeProvider
    {
        internal Action? OnRead { get; set; }

        internal int Reads { get; private set; }

        public override DateTimeOffset GetUtcNow()
        {
            Reads++;
            var onRead = OnRead;
            OnRead = null;
            onRead?.Invoke();
            return TimeProvider.System.GetUtcNow();
        }
    }
}
