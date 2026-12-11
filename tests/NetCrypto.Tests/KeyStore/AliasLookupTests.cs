using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #118 — <see cref="ICapableKeyStore.GetInfoAsync(string, CancellationToken)"/>, the
/// alias-only lookup that moved onto <see cref="ICapableKeyStore"/> when the <c>IKeyStore</c>
/// interface it came from was removed. Its tightened contract: an info it returns describes the
/// key instance the alias holds at that moment and always carries that instance's id; an alias
/// that holds no key gives <c>null</c>.
/// </summary>
/// <remarks>
/// Argument faults, disposal and cancellation are pinned with the other members in
/// <see cref="CapableKeyStoreInputValidationTests"/> and <see cref="PreCancelledTokenTests"/>;
/// agreement with <see cref="ICapableKeyStore.ListKeysAsync"/> in <see cref="KeyEnumerationTests"/>.
/// </remarks>
public class AliasLookupTests
{
    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.Secp256k1)]
    [InlineData(KeyType.X25519)]
    public async Task AGeneratedKey_IsFoundWithTheInstanceIdItsGenerateReturned(KeyType keyType)
    {
        ICapableKeyStore store = CapableStoreTestSupport.NewStore();
        var generated = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", keyType));

        var info = await store.GetInfoAsync("k");

        info.Should().NotBeNull();
        info!.InstanceId.Should().Be(generated.Info.InstanceId);
        info.InstanceId.Value.Should().NotBeNullOrEmpty("every info carries a real instance id, never default");
        info.Should().Be(generated.Info, "the lookup reports the key the mutation stored");
        (await store.GetInfoAsync("k", generated.Info.InstanceId)).Should().Be(info,
            "the alias-only and instance-checked lookups agree while the alias holds that instance");
        ((IDisposable)store).Dispose();
    }

    [Fact]
    public async Task AnImportedKey_IsFoundWithTheInstanceIdItsImportReturned()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P384);

        var (alias, instanceId) = await store.ImportPairAsync("imported", pair);
        var info = await store.GetInfoAsync(alias);

        info.Should().NotBeNull();
        info!.InstanceId.Should().Be(instanceId);
        info.KeyType.Should().Be(KeyType.P384);
        info.PublicKey.Should().Equal(pair.PublicKey);
    }

    [Fact]
    public async Task AnAliasThatHoldsNoKey_GivesNull()
    {
        using var store = CapableStoreTestSupport.NewStore();
        await store.SeedAsync("present", KeyType.Ed25519);

        (await store.GetInfoAsync("absent")).Should().BeNull();
    }

    [Fact]
    public async Task AfterARequestDelete_TheAliasGivesNull()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);

        var deleted = await store.DeleteAsync(
            new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), alias, instanceId));

        deleted.Deleted.Should().BeTrue();
        (await store.GetInfoAsync(alias)).Should().BeNull();
    }

    [Fact]
    public async Task AfterDeleteAndRecreate_TheAliasReportsTheNewInstance_SoACallerCanSeeTheRebinding()
    {
        // The lookup names no instance, so it cannot refuse a rebinding itself. What it promises
        // is that the id it reports is the current one: a caller comparing it with the id it holds
        // sees the change, and the old id no longer resolves through the checked overload.
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, oldId) = await store.SeedAsync("k", KeyType.Ed25519);
        await store.DeleteAsync(new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), alias, oldId));
        var (_, newId) = await store.SeedAsync("k", KeyType.Ed25519);

        var info = await store.GetInfoAsync(alias);

        info.Should().NotBeNull();
        info!.InstanceId.Should().Be(newId);
        info.InstanceId.Should().NotBe(oldId);
        (await store.GetInfoAsync(alias, oldId)).Should().BeNull();
    }

    // Keyed by case name: xUnit serializes theory data, and a lone surrogate does not survive the
    // round trip (it comes back as U+FFFD, a valid alias), so the theory passes only the name.
    private static readonly Dictionary<string, string> IllFormedAliasByCase = new()
    {
        // Unpaired surrogates: Encoding.UTF8 would encode each of these to U+FFFD's bytes, so a
        // lookup that accepted them could answer for a different alias (FR-7b rule 12).
        ["lone high surrogate"] = "\uD800",
        ["lone low surrogate"] = "\uDC00",
        ["reversed pair"] = "\uDC00\uD800",
        ["high surrogate before a letter"] = "a\uD800b",
        ["trailing high surrogate"] = "wallet-\uD83D",
        // One byte over the advertised 512-byte bound, in 1-, 3- and 4-byte UTF-8 sequences.
        ["513 ASCII bytes"] = new string('a', 513),
        ["171 three-byte chars (513 bytes)"] = new string('€', 171),
        ["128 four-byte chars and one ASCII byte (513 bytes)"] = string.Concat(Enumerable.Repeat("😀", 128)) + "a",
        // DEL and a C1 control.
        ["DEL"] = "a\u007Fb",
        ["C1 control"] = "a\u0085b",
    };

    public static TheoryData<string> IllFormedAliasCases => new(IllFormedAliasByCase.Keys);

    [Theory]
    [MemberData(nameof(IllFormedAliasCases))]
    public async Task AnIllFormedOrOverLongAlias_IsAParameterFault_NamingTheAlias(string @case)
    {
        var alias = IllFormedAliasByCase[@case];
        ICapableKeyStore store = CapableStoreTestSupport.NewStore();
        var (_, instanceId) = await ((CapableInMemoryKeyStore)store).SeedAsync("present", KeyType.Ed25519);

        await FluentActions.Awaiting(() => store.GetInfoAsync(alias))
            .Should().ThrowExactlyAsync<ArgumentException>("the alias-only lookup refuses it ({0})", @case)
            .WithParameterName("alias");
        // The instance-checked overload applies the same alias rules (the CHANGELOG migration
        // table promises them for every member).
        await FluentActions.Awaiting(() => store.GetInfoAsync(alias, instanceId))
            .Should().ThrowExactlyAsync<ArgumentException>("the instance-checked lookup refuses it ({0})", @case)
            .WithParameterName("alias");
        ((IDisposable)store).Dispose();
    }

    public static TheoryData<string, string> AliasesAtTheBound => new()
    {
        { "512 ASCII bytes", new string('a', 512) },
        { "170 three-byte chars and two ASCII bytes (512 bytes)", new string('€', 170) + "ab" },
        { "128 four-byte chars (512 bytes)", string.Concat(Enumerable.Repeat("😀", 128)) },
    };

    [Theory]
    [MemberData(nameof(AliasesAtTheBound))]
    public async Task AnAliasOfExactly512Utf8Bytes_IsLookedUp(string @case, string alias)
    {
        System.Text.Encoding.UTF8.GetByteCount(alias).Should().Be(512, "precondition: {0}", @case);
        using var store = CapableStoreTestSupport.NewStore();

        (await store.GetInfoAsync(alias)).Should().BeNull("nothing is stored under it yet");
        var (_, instanceId) = await store.SeedAsync(alias, KeyType.Ed25519);
        (await store.GetInfoAsync(alias))!.InstanceId.Should().Be(instanceId);
    }

    [Fact]
    public async Task ThroughTheInterface_ABareDefaultLiteral_BindsToTheAliasOnlyLookup()
    {
        // The two overloads both default their token (RS0026 is suppressed on the interface for
        // this). `GetInfoAsync(alias, default)` must bind to the alias-only one — with `default`
        // as the token no default argument is filled in — and so answer with the current
        // instance, not an argument fault for a default instance id.
        ICapableKeyStore store = CapableStoreTestSupport.NewStore();
        var generated = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        var viaBareDefault = await store.GetInfoAsync("k", default);

        viaBareDefault.Should().NotBeNull();
        viaBareDefault!.InstanceId.Should().Be(generated.Info.InstanceId);
        await FluentActions.Awaiting(() => store.GetInfoAsync("k", default(KeyInstanceId)))
            .Should().ThrowAsync<ArgumentException>()
            .WithParameterName("instanceId", "a value typed as KeyInstanceId binds to the checked overload and is validated");
        ((IDisposable)store).Dispose();
    }
}
