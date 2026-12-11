using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #117 — <see cref="ICapableKeyStore.ListKeysAsync"/>: every key in the instance's
/// namespace with its alias, key type, public key and <see cref="KeyInstanceId"/>. It replaced the
/// alias-only <c>IKeyStore.ListAsync</c> (removed in 2.0.0, issue #118) and is how a caller
/// discovers the instance an alias currently holds.
/// </summary>
public class KeyEnumerationTests
{
    [Fact]
    public async Task ListKeysAsync_ListsEveryKey_WithTheInstanceIdItsMutationReturned()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var importedP256 = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P256);
        using var importedX25519 = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        using var p256Material = TransferableKeyMaterial.FromKeyPair(importedP256);
        using var x25519Material = TransferableKeyMaterial.FromKeyPair(importedX25519);

        var mutations = new[]
        {
            await store.GenerateAsync(
                new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "a-generated", KeyType.Ed25519)),
            await store.ImportAsync(
                new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "b-imported", p256Material)),
            await store.GenerateAsync(
                new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "c-generated", KeyType.Secp256k1)),
            await store.ImportAsync(
                new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "d-imported", x25519Material)),
        };

        var listed = await store.ListKeysAsync();

        listed.Select(info => info.Alias).Should().Equal("a-generated", "b-imported", "c-generated", "d-imported");
        listed.Select(info => info.InstanceId).Should().Equal(mutations.Select(mutation => mutation.Info.InstanceId),
            "each listed key carries the instance id its generate or import returned");
        listed.Should().Equal(mutations.Select(mutation => mutation.Info),
            "each listed info is the info its mutation returned");
        listed.Select(info => info.KeyType).Should().Equal(KeyType.Ed25519, KeyType.P256, KeyType.Secp256k1, KeyType.X25519);
        listed[1].PublicKey.Should().Equal(importedP256.PublicKey);
        listed[3].PublicKey.Should().Equal(importedX25519.PublicKey);

        foreach (var info in listed)
        {
            (await store.GetInfoAsync(info.Alias)).Should().Be(info,
                "the alias lookup reports the instance the alias holds: the one ListKeysAsync lists and the mutation returned");
            (await store.GetInfoAsync(info.Alias, info.InstanceId)).Should().Be(info,
                "each listed info is what the instance lookup returns");
        }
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
