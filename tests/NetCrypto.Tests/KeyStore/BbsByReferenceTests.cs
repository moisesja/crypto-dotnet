using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #26 rule 8 — BBS multi-message signing by reference. This is the same shape issue #21
/// fixed for recoverable ECDSA: the primitive takes a raw private scalar
/// (<see cref="IBbsCryptoProvider.Sign"/>), which excludes exactly the keys a custody store
/// exists to hold.
/// </summary>
public class BbsByReferenceTests
{
    private static readonly byte[][] Messages =
    [
        "given-name=Ada"u8.ToArray(),
        "family-name=Lovelace"u8.ToArray(),
        "birth-year=1815"u8.ToArray(),
    ];

    private static KeyBbsSignRequest Request(string alias, KeyInstanceId instanceId, byte[] header) =>
        new(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
            Messages.Select(m => new ReadOnlyMemory<byte>(m)).ToList(), header);

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task StoreHeldBbsSignature_VerifiesUnderTheProviderOracle()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var info = await store.GetInfoAsync(alias, instanceId);
        var header = "mandatory-disclosure-group"u8.ToArray();

        var signature = await store.SignBbsAsync(Request(alias, instanceId, header));

        signature.Should().HaveCount(80);
        CapableStoreTestSupport.BbsProvider
            .Verify(info!.PublicKey, signature, Messages, header)
            .Should().BeTrue();
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task TheHeaderIsBoundIntoTheSignature()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var info = await store.GetInfoAsync(alias, instanceId);

        var signature = await store.SignBbsAsync(Request(alias, instanceId, "header-a"u8.ToArray()));

        CapableStoreTestSupport.BbsProvider
            .Verify(info!.PublicKey, signature, Messages, "header-b"u8.ToArray())
            .Should().BeFalse("the header is committed at sign time");
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AnEmptyHeaderIsHonoured()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var info = await store.GetInfoAsync(alias, instanceId);

        var signature = await store.SignBbsAsync(Request(alias, instanceId, []));

        CapableStoreTestSupport.BbsProvider.Verify(info!.PublicKey, signature, Messages).Should().BeTrue();
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task BbsIsAdvertisedWhenTheImplementationIsAvailable()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();

        var capabilities = await store.GetCapabilitiesAsync();

        capabilities.Find(KeyType.Bls12381G2, KeyStoreOperation.BbsSign, KeyStoreAlgorithms.BbsBls12381Sha256)
            .Should().NotBeNull()
            .And.Match<KeyStoreCapability>(c => c!.MaxInputBytes > 0);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task OversizeBbsInput_FailsBeforeTheProviderIsTouched()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.Bls12381G2, KeyStoreOperation.BbsSign, KeyStoreAlgorithms.BbsBls12381Sha256)!;

        var request = new KeyBbsSignRequest(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
            [new byte[capability.MaxInputBytes], new byte[1]], ReadOnlyMemory<byte>.Empty);

        var act = () => store.SignBbsAsync(request);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task TheHeaderCountsTowardsTheBound()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.Bls12381G2, KeyStoreOperation.BbsSign, KeyStoreAlgorithms.BbsBls12381Sha256)!;

        var request = new KeyBbsSignRequest(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
            [new byte[capability.MaxInputBytes]], new byte[1]);

        var act = () => store.SignBbsAsync(request);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task PlainBlsSigning_IsNeverAcceptedAsBbs()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var asBbs = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.Bls12381G2Basic,
            [new ReadOnlyMemory<byte>("m"u8.ToArray())], ReadOnlyMemory<byte>.Empty));
        (await asBbs.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);

        var asPlain = () => store.SignAsync(new KeySignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, "m"u8.ToArray()));
        (await asPlain.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task ANonBlsKey_IsRefusedForBbs()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);

        var act = () => store.SignBbsAsync(Request(alias, instanceId, []));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    // --- BBS-absent supported mode: these must pass on the no-native CI leg too ---

    [Fact]
    public async Task WithoutABbsProvider_BbsIsNotAdvertised_AndIsRefused()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        (await store.GetCapabilitiesAsync())
            .Capabilities.Should().NotContain(c => c.Operation == KeyStoreOperation.BbsSign);

        var act = () => store.SignBbsAsync(Request(alias, instanceId, []));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    public async Task WithAnUnavailableBbsProvider_BbsIsNotAdvertised_AndIsRefusedWithoutCallingIt()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: new UnavailableBbsProvider());
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        (await store.GetCapabilitiesAsync())
            .Capabilities.Should().NotContain(c => c.Operation == KeyStoreOperation.BbsSign);

        var act = () => store.SignBbsAsync(Request(alias, instanceId, []));

        // Unsupported, not BbsUnavailableException: an unavailable implementation is simply not
        // advertised, so the request never reaches the provider.
        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    // --- Issue #33: an empty message set is valid input, signed over the header alone ---

    private static KeyBbsSignRequest EmptyRequest(string alias, KeyInstanceId instanceId, byte[] header) =>
        new(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, [], header);

    [Theory]
    [Trait("Category", "NativeFFI")]
    [InlineData("mandatory-disclosure-group")]
    [InlineData("")]
    public async Task AnEmptyMessageSet_IsSigned_AndVerifiesUnderTheProviderOracle(string headerText)
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var info = await store.GetInfoAsync(alias, instanceId);
        var header = System.Text.Encoding.UTF8.GetBytes(headerText);

        var signature = await store.SignBbsAsync(EmptyRequest(alias, instanceId, header));

        signature.Should().HaveCount(80);
        CapableStoreTestSupport.BbsProvider
            .Verify(info!.PublicKey, signature, [], header)
            .Should().BeTrue("the store signed no message, only the header");
        CapableStoreTestSupport.BbsProvider
            .Verify(info.PublicKey, signature, [Array.Empty<byte>()], header)
            .Should().BeFalse("no message is not one empty message");
        CapableStoreTestSupport.BbsProvider
            .Verify(info.PublicKey, signature, [], "another-header"u8.ToArray())
            .Should().BeFalse("the header is the only content this signature covers");
    }

    [Fact]
    public async Task AnEmptyMessageSet_WithoutBbs_IsUnsupported_NotAParameterFault()
    {
        // Runs on the no-native leg too. An empty list is valid input, so with BBS not advertised
        // it gets the same answer as any other BBS request: Unsupported.
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(EmptyRequest(alias, instanceId, []));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AnEmptyMessageSet_ReachesTheProviderAsAnEmptyList_Once()
    {
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        await store.SignBbsAsync(EmptyRequest(alias, instanceId, "h"u8.ToArray()));

        bbs.SignCalls.Should().Be(1);
        bbs.LastSignMessageCount.Should().Be(0, "the provider is handed an empty list, not null and not a placeholder");
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AnEmptyMessageSet_NeverTouchesTheListsElements()
    {
        // Count is read once: a list that says it is empty on that read is signed as empty,
        // whatever a later read of Count, its indexer or its enumerator would have produced.
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var info = await store.GetInfoAsync(alias, instanceId);
        var header = "h"u8.ToArray();
        var messages = new EmptyButBoobyTrapped();

        var signature = await store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, messages, header));

        messages.ElementReads.Should().Be(0);
        CapableStoreTestSupport.BbsProvider.Verify(info!.PublicKey, signature, [], header).Should().BeTrue();
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AnEmptyMessageSet_StillCountsTheHeaderAgainstTheBound()
    {
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var capability = (await store.GetCapabilitiesAsync()).Find(
            KeyType.Bls12381G2, KeyStoreOperation.BbsSign, KeyStoreAlgorithms.BbsBls12381Sha256)!;

        var act = () => store.SignBbsAsync(EmptyRequest(alias, instanceId, new byte[capability.MaxInputBytes + 1]));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        bbs.SignCalls.Should().Be(0);
    }

    // The return path for the empty shape (NFR-6, FR-7b rule 11). An injected provider is a trust
    // boundary: whatever it does with a request for a signature over nothing, the caller gets
    // either a signature that verifies over nothing under the advertised key, or Unavailable.

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AProviderThatStillRefusesAnEmptyList_SurfacesAsUnavailable_NotAsTheCallersFault()
    {
        // The request is valid, so a provider that rejects it is the one out of contract. Its
        // ArgumentException names "messages" — a parameter of the provider, not of this call.
        var refusal = new ArgumentException("At least one message is required.", "messages");
        var bbs = new HostileBbsProvider
        {
            BeforeSign = messages => { if (messages.Count == 0) throw refusal; },
        };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(EmptyRequest(alias, instanceId, "h"u8.ToArray()));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeSameAs(refusal);
    }

    [Theory]
    [Trait("Category", "NativeFFI")]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(79)]
    [InlineData(81)]
    [InlineData(160)]
    public async Task AProviderReturningTheWrongLengthForAnEmptyList_IsRejected(int length)
    {
        var bbs = new HostileBbsProvider { SignReturns = () => new byte[length] };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(EmptyRequest(alias, instanceId, "h"u8.ToArray()));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AProviderReturningNullForAnEmptyList_IsRejected()
    {
        var bbs = new HostileBbsProvider { SignReturns = () => null! };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(EmptyRequest(alias, instanceId, "h"u8.ToArray()));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AProviderThatSignsSomethingElseInsteadOfNothing_IsRejected()
    {
        // A genuine signature by the stored key, over a list the caller never asked for. Length
        // and key are right; only the independent check over the store's own (empty) snapshot
        // can tell.
        var bbs = new HostileBbsProvider
        {
            SignsInstead = _ => ["a statement the caller never signed"u8.ToArray()],
        };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(EmptyRequest(alias, instanceId, "h"u8.ToArray()));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
        bbs.SignCalls.Should().Be(1);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AProviderThatSignsNothingInsteadOfTheCallersMessages_IsRejected()
    {
        // The mirror image: now that a signature over nothing exists, it must not be accepted as
        // the answer to a request that had messages.
        var bbs = new HostileBbsProvider { SignsInstead = _ => [] };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(Request(alias, instanceId, "h"u8.ToArray()));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AZeroMessageSignatureUnderAnotherKey_IsRejected_EvenWhenTheProviderVouchesForIt()
    {
        using var anotherKey = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        var header = "h"u8.ToArray();
        var foreign = CapableStoreTestSupport.BbsProvider.Sign(anotherKey.PrivateKey, [], header);
        var bbs = new HostileBbsProvider
        {
            SignReturns = () => foreign,
            VerifyReturns = () => true,
        };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(EmptyRequest(alias, instanceId, header));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
        bbs.VerifyCalls.Should().Be(0, "the store checks through its own verifier, never the producer's");
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AZeroMessageSignatureOverAnotherHeader_IsRejected()
    {
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var signingStore = CapableStoreTestSupport.NewStore(backend, "ns", bbs: CapableStoreTestSupport.BbsProvider);
        var (alias, instanceId) = await signingStore.SeedAsync("issuer", KeyType.Bls12381G2);
        // A genuine zero-message signature by the SAME stored key, over a different header.
        var overAnotherHeader = await signingStore.SignBbsAsync(EmptyRequest(alias, instanceId, "another header"u8.ToArray()));
        bbs.SignReturns = () => overAnotherHeader;
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);

        var act = () => store.SignBbsAsync(EmptyRequest(alias, instanceId, "h"u8.ToArray()));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    // Adversarial pass, issue #33 (F1). The store verified the provider's output against the same
    // header array it had handed the provider. A provider that wrote to that buffer signed its own
    // header and the store's check passed against the rewritten bytes — and over zero messages
    // the header is the whole signed statement. The provider now gets a copy of its own, as it
    // already did for the messages (NFR-6.3).
    [Theory]
    [Trait("Category", "NativeFFI")]
    [InlineData(0)]
    [InlineData(3)]
    public async Task AProviderThatWritesToTheHeaderItWasHanded_CannotChangeWhatTheStoreVerifiesAgainst(int messageCount)
    {
        var forged = "attacker-chosen-statement"u8.ToArray();
        var bbs = new HostileBbsProvider { OverwriteHeaderWith = forged };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var requested = "what-the-caller-asked-for"u8.ToArray();
        requested.Should().HaveSameCount(forged, "the forgery overwrites the whole header");
        var messages = Messages.Take(messageCount).Select(m => new ReadOnlyMemory<byte>(m)).ToList();

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, messages, requested));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
        bbs.SignCalls.Should().Be(1, "the provider did sign — its own header, which the store then refused");
        requested.Should().Equal("what-the-caller-asked-for"u8.ToArray(), "the caller's buffer is never the provider's");
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AnEmptyMessageSet_WithAHeaderExactlyAtTheBound_IsSigned()
    {
        // The other side of AnEmptyMessageSet_StillCountsTheHeaderAgainstTheBound, and a header
        // far larger than any other header-only test signs.
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var info = await store.GetInfoAsync(alias, instanceId);
        var capability = (await store.GetCapabilitiesAsync()).Find(
            KeyType.Bls12381G2, KeyStoreOperation.BbsSign, KeyStoreAlgorithms.BbsBls12381Sha256)!;
        var header = new byte[capability.MaxInputBytes];
        header[^1] = 0x5A;

        var signature = await store.SignBbsAsync(EmptyRequest(alias, instanceId, header));

        CapableStoreTestSupport.BbsProvider.Verify(info!.PublicKey, signature, [], header).Should().BeTrue();
    }

    /// <summary>
    /// A list that reports no elements the first time its Count is read and three afterwards;
    /// reading an element is recorded and throws.
    /// </summary>
    private sealed class EmptyButBoobyTrapped : IReadOnlyList<ReadOnlyMemory<byte>>
    {
        private int _countReads;

        internal int ElementReads { get; private set; }

        public int Count => _countReads++ == 0 ? 0 : 3;

        public ReadOnlyMemory<byte> this[int index]
        {
            get
            {
                ElementReads++;
                throw new InvalidOperationException("an empty list has no elements to read");
            }
        }

        public IEnumerator<ReadOnlyMemory<byte>> GetEnumerator()
        {
            ElementReads++;
            throw new InvalidOperationException("an empty list has nothing to enumerate");
        }

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }

    [Fact]
    public async Task ANullMessageList_IsAParameterFault()
    {
        using var store = CapableStoreTestSupport.NewBbsStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, null!, ReadOnlyMemory<byte>.Empty));

        await act.Should().ThrowAsync<ArgumentNullException>();
    }
}
