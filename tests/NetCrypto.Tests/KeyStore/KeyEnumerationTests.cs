using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #117 — <see cref="ICapableKeyStore.ListKeysAsync"/>: every key in the instance's
/// namespace with its alias, key type, public key and a non-null <see cref="KeyInstanceId"/>. It
/// replaces the alias-only <see cref="IKeyStore.ListAsync"/> and is how a caller discovers the
/// instance an alias currently holds.
/// </summary>
public class KeyEnumerationTests
{
    [Fact]
    public async Task ListKeysAsync_ListsEveryKey_WithTheInstanceIdItsMutationReturned()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var importedPair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P256);
        // The legacy import takes ownership of the pair, so the store disposes it.
        var legacyPair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        var legacyPublicKey = legacyPair.PublicKey;

        var requestGenerated = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "a-request-generated", KeyType.Ed25519));
        var requestImported = await store.ImportAsync(new KeyImportRequest(
            CapableStoreTestSupport.NewOperationId(), "b-request-imported", TransferableKeyMaterial.FromKeyPair(importedPair)));
        var legacyGenerated = await store.GenerateAsync("c-legacy-generated", KeyType.Secp256k1);
        var legacyImported = await store.ImportAsync("d-legacy-imported", legacyPair);

        var listed = await store.ListKeysAsync();

        listed.Select(info => info.Alias).Should().Equal(
            "a-request-generated", "b-request-imported", "c-legacy-generated", "d-legacy-imported");
        listed.Should().OnlyContain(info => info.InstanceId != null);

        listed[0].InstanceId.Should().Be(requestGenerated.InstanceId);
        listed[0].KeyType.Should().Be(KeyType.Ed25519);
        listed[0].PublicKey.Should().Equal(requestGenerated.Info.PublicKey);

        listed[1].InstanceId.Should().Be(requestImported.InstanceId);
        listed[1].KeyType.Should().Be(KeyType.P256);
        listed[1].PublicKey.Should().Equal(importedPair.PublicKey);

        listed[2].InstanceId.Should().Be((await store.GetInfoAsync("c-legacy-generated"))!.InstanceId);
        listed[2].InstanceId.Should().Be(legacyGenerated.InstanceId);
        listed[2].KeyType.Should().Be(KeyType.Secp256k1);
        listed[2].PublicKey.Should().Equal(legacyGenerated.PublicKey);

        listed[3].InstanceId.Should().Be((await store.GetInfoAsync("d-legacy-imported"))!.InstanceId);
        listed[3].InstanceId.Should().Be(legacyImported.InstanceId);
        listed[3].KeyType.Should().Be(KeyType.X25519);
        listed[3].PublicKey.Should().Equal(legacyPublicKey);

        foreach (var info in listed)
            (await store.GetInfoAsync(info.Alias, info.InstanceId!.Value)).Should().Be(info,
                "each listed info is what the instance lookup returns");
    }

    [Fact]
    public async Task ListKeysAsync_AfterRequestDelete_NoLongerListsTheKey()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);
        var (keptAlias, keptInstance) = await store.SeedAsync("kept", KeyType.Ed25519);

        await store.DeleteAsync(new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), alias, instanceId));

        var listed = await store.ListKeysAsync();
        listed.Should().ContainSingle().Which.InstanceId.Should().Be(keptInstance);
        listed[0].Alias.Should().Be(keptAlias);
    }

    [Fact]
    public async Task ListKeysAsync_AfterDeleteAndRecreate_ListsOnlyTheNewInstance()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, stale) = await store.SeedAsync("k", KeyType.Ed25519);
        await store.DeleteAsync(new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), alias, stale));
        var (_, current) = await store.SeedAsync("k", KeyType.Ed25519);

        var listed = await store.ListKeysAsync();

        listed.Should().ContainSingle().Which.InstanceId.Should().Be(current);
        current.Should().NotBe(stale);
    }

    [Fact]
    public async Task ListKeysAsync_ListsOnlyItsOwnNamespace_OverASharedBackend()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var tenantA = CapableStoreTestSupport.NewStore(backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(backend, "tenant-b");
        using var tenantC = CapableStoreTestSupport.NewStore(backend, "tenant-c");
        var (_, inA) = await tenantA.SeedAsync("shared-name", KeyType.Ed25519);
        var (_, inB) = await tenantB.SeedAsync("shared-name", KeyType.Ed25519);
        await tenantB.SeedAsync("only-b", KeyType.P256);

        (await tenantA.ListKeysAsync()).Should().ContainSingle().Which.InstanceId.Should().Be(inA);
        (await tenantB.ListKeysAsync()).Select(info => info.InstanceId).Should().HaveCount(2).And.Contain(inB).And.NotContain(inA);
        (await tenantC.ListKeysAsync()).Should().BeEmpty("an empty namespace lists nothing");
    }

    [Fact]
    public async Task ListKeysAsync_EmptyStore_ReturnsAnEmptyList()
    {
        using var store = CapableStoreTestSupport.NewStore();

        (await store.ListKeysAsync()).Should().NotBeNull().And.BeEmpty();
    }

    [Fact]
    public async Task ListKeysAsync_IsOrderedByAlias_Ordinally()
    {
        using var store = CapableStoreTestSupport.NewStore();
        // Ordinal order puts upper case before lower case and compares UTF-16 code units, unlike a
        // culture-aware comparison.
        foreach (var alias in new[] { "b", "a", "B", "é", "A", "aa", "\U0001F511" })
            await store.SeedAsync(alias, KeyType.Ed25519);

        var aliases = (await store.ListKeysAsync()).Select(info => info.Alias).ToArray();

        aliases.Should().Equal("A", "B", "a", "aa", "b", "é", "\U0001F511");
        aliases.Should().Equal(aliases.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task ListKeysAsync_ReturnsAFreshCollection_ThatTheCallerCannotUseToChangeTheStore()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);
        var (otherAlias, otherInstance) = await store.SeedAsync("other", KeyType.Ed25519);

        var first = await store.ListKeysAsync();
        var asArray = first.Should().BeOfType<StoredKeyInfo[]>().Subject;
        asArray[0] = asArray[1];
        asArray[0].PublicKey[0] ^= 0xFF; // the getter hands out a copy

        var second = await store.ListKeysAsync();

        second.Should().NotBeSameAs(first);
        second.Select(info => info.InstanceId).Should().Equal(instanceId, otherInstance);
        second[0].Alias.Should().Be(alias);
        second[1].Alias.Should().Be(otherAlias);
        second[0].Should().Be(await store.GetInfoAsync(alias, instanceId));
    }

    // ------------------------------------------------------------ disposal and cancellation

    [Fact]
    public async Task ListKeysAsync_PreCancelled_ThrowsTheCallersCancellation()
    {
        using var store = CapableStoreTestSupport.NewStore();
        await store.SeedAsync("k", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        (await FluentActions.Awaiting(() => store.ListKeysAsync(cts.Token))
            .Should().ThrowExactlyAsync<OperationCanceledException>()).Which.CancellationToken.Should().Be(cts.Token);
    }

    [Fact]
    public async Task ListKeysAsync_DisposedStore_IsObjectDisposed_AheadOfCancellation()
    {
        var store = CapableStoreTestSupport.NewStore();
        await store.SeedAsync("k", KeyType.Ed25519);
        store.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await FluentActions.Awaiting(() => store.ListKeysAsync()).Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => store.ListKeysAsync(cts.Token)).Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task ListKeysAsync_DisposedSharedBackend_IsObjectDisposed()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns");
        await store.SeedAsync("k", KeyType.Ed25519);
        backend.Dispose();

        await FluentActions.Awaiting(() => store.ListKeysAsync()).Should().ThrowExactlyAsync<ObjectDisposedException>();
    }
}
