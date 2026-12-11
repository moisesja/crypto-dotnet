using System.Reflection;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #118 (owner decision): a mutation result and its receipt carry the key instance's id in
/// one place. <see cref="KeyMutationResult"/>, <see cref="KeyGeneratedOutcome"/> and
/// <see cref="KeyImportedOutcome"/> lost their duplicate <c>InstanceId</c>; the id is
/// <c>Info.InstanceId</c>. <see cref="KeyDeletionOutcome"/> has no info, so its
/// <see cref="KeyDeletionOutcome.InstanceId"/> stays and, like every receipt's
/// <see cref="KeyMutationOutcome.OperationId"/>, refuses <c>default</c>.
/// </summary>
public class MutationResultIdentityTests
{
    private static readonly DateTimeOffset At = new(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);

    private static StoredKeyInfo Info(string id = "instance-1") => new()
    {
        Alias = "k",
        KeyType = KeyType.Ed25519,
        PublicKey = new byte[32],
        InstanceId = new KeyInstanceId(id),
    };

    // ------------------------------------------------------------ every kind, fresh and replay

    [Fact]
    public async Task Generate_FreshAndReplayed_ReportTheStoredInstance_AndSoDoesItsReceipt()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var operationId = CapableStoreTestSupport.NewOperationId();
        var request = new KeyGenerateRequest(operationId, "gen", KeyType.Ed25519);

        var fresh = await store.GenerateAsync(request);
        var stored = (await store.GetInfoAsync("gen"))!;
        var replayed = await store.GenerateAsync(request);
        var receipt = await store.GetMutationOutcomeAsync(KeyMutationKind.Generate, operationId);

        fresh.Replayed.Should().BeFalse();
        fresh.Info.InstanceId.Should().Be(stored.InstanceId, "the fresh result names the instance the store holds");
        fresh.Info.Should().Be(stored);
        replayed.Replayed.Should().BeTrue();
        replayed.Info.Should().Be(fresh.Info, "a replay reports the original result, id included");
        receipt.Should().BeOfType<KeyGeneratedOutcome>()
            .Which.Info.Should().Be(fresh.Info, "the receipt records the same instance");
        receipt!.OperationId.Should().Be(operationId);
    }

    [Fact]
    public async Task Import_FreshAndReplayed_ReportTheStoredInstance_AndSoDoesItsReceipt()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P256);
        var operationId = CapableStoreTestSupport.NewOperationId();

        KeyMutationResult fresh;
        using (var material = TransferableKeyMaterial.FromKeyPair(pair))
            fresh = await store.ImportAsync(new KeyImportRequest(operationId, "imp", material));
        var stored = (await store.GetInfoAsync("imp"))!;
        KeyMutationResult replayed;
        using (var again = TransferableKeyMaterial.FromKeyPair(pair))
            replayed = await store.ImportAsync(new KeyImportRequest(operationId, "imp", again));
        var receipt = await store.GetMutationOutcomeAsync(KeyMutationKind.Import, operationId);

        fresh.Replayed.Should().BeFalse();
        fresh.Info.InstanceId.Should().Be(stored.InstanceId);
        fresh.Info.Should().Be(stored);
        replayed.Replayed.Should().BeTrue();
        replayed.Info.Should().Be(fresh.Info);
        receipt.Should().BeOfType<KeyImportedOutcome>().Which.Info.Should().Be(fresh.Info);
        receipt!.OperationId.Should().Be(operationId);
    }

    [Fact]
    public async Task Delete_FreshAndReplayed_ItsReceiptNamesTheDeletedInstance()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("del", KeyType.Ed25519);
        var operationId = CapableStoreTestSupport.NewOperationId();
        var request = new KeyDeleteRequest(operationId, alias, instanceId);

        var fresh = await store.DeleteAsync(request);
        var replayed = await store.DeleteAsync(request);
        var receipt = await store.GetMutationOutcomeAsync(KeyMutationKind.Delete, operationId);

        fresh.Should().Be(new KeyDeleteResult(Deleted: true, Replayed: false));
        replayed.Should().Be(new KeyDeleteResult(Deleted: true, Replayed: true));
        var deletion = receipt.Should().BeOfType<KeyDeletionOutcome>().Which;
        deletion.InstanceId.Should().Be(instanceId);
        deletion.Deleted.Should().BeTrue();
        deletion.OperationId.Should().Be(operationId);
    }

    [Fact]
    public async Task AReplayAfterTheKeyWasDeletedAndRecreated_StillReportsTheOriginalInstance()
    {
        // A replay reports what the original mutation did (KeyMutationResult.Replayed), so its id is
        // the one that mutation created, not whatever the alias holds now.
        using var store = CapableStoreTestSupport.NewStore();
        var request = new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519);
        var original = await store.GenerateAsync(request);
        await store.DeleteAsync(new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), "k", original.Info.InstanceId));
        var (_, recreated) = await store.SeedAsync("k", KeyType.Ed25519);

        var replayed = await store.GenerateAsync(request);

        replayed.Replayed.Should().BeTrue();
        replayed.Info.InstanceId.Should().Be(original.Info.InstanceId).And.NotBe(recreated);
    }

    // ------------------------------------------------------------ receipts refuse default ids

    [Fact]
    public void EveryReceipt_RefusesADefaultOperationId()
    {
        FluentActions.Invoking(() => new KeyGeneratedOutcome(default, At, Info()))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("operationId");
        FluentActions.Invoking(() => new KeyImportedOutcome(default, At, Info()))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("operationId");
        FluentActions.Invoking(() => new KeyDeletionOutcome(default, At, new KeyInstanceId("i"), deleted: true))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("operationId");
    }

    [Fact]
    public void ADeletionReceipt_RefusesADefaultInstanceId()
    {
        FluentActions.Invoking(() => new KeyDeletionOutcome(new KeyOperationId("op"), At, default, deleted: false))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("instanceId");
    }

    [Fact]
    public void GenerateAndImportReceipts_RefuseANullInfo()
    {
        FluentActions.Invoking(() => new KeyGeneratedOutcome(new KeyOperationId("op"), At, null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("info");
        FluentActions.Invoking(() => new KeyImportedOutcome(new KeyOperationId("op"), At, null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("info");
    }

    [Fact]
    public void AWithExpression_CopiesTheCheckedIds_AndCannotReplaceThem()
    {
        // The ids are get-only, so `with` can only copy them (it cannot even name them: there is no
        // setter to call). The copy carries the values the constructor checked.
        var deletion = new KeyDeletionOutcome(new KeyOperationId("op"), At, new KeyInstanceId("i"), deleted: true);
        var generated = new KeyGeneratedOutcome(new KeyOperationId("op"), At, Info());

        (deletion with { }).Should().Be(deletion);
        (generated with { }).Should().Be(generated);

        foreach (var (type, name) in new[]
                 {
                     (typeof(KeyMutationOutcome), nameof(KeyMutationOutcome.OperationId)),
                     (typeof(KeyDeletionOutcome), nameof(KeyDeletionOutcome.InstanceId)),
                     (typeof(KeyGeneratedOutcome), nameof(KeyGeneratedOutcome.Info)),
                     (typeof(KeyImportedOutcome), nameof(KeyImportedOutcome.Info)),
                 })
        {
            type.GetProperty(name)!.SetMethod.Should().BeNull($"{type.Name}.{name} must not be settable by `with`");
        }
    }

    [Fact]
    public void ResultsAndInfoBearingReceipts_CarryTheInstanceIdOnlyInTheirInfo()
    {
        // One source of truth: no second InstanceId that could disagree with Info.InstanceId.
        foreach (var type in new[] { typeof(KeyMutationResult), typeof(KeyGeneratedOutcome), typeof(KeyImportedOutcome) })
        {
            type.GetProperty("InstanceId", BindingFlags.Public | BindingFlags.Instance)
                .Should().BeNull($"{type.Name} carries its instance id as Info.InstanceId only");
            type.GetProperty("Info")!.PropertyType.Should().Be(typeof(StoredKeyInfo));
        }
        typeof(KeyMutationResult).GetConstructors().Single(c => c.GetParameters().Length > 1)
            .GetParameters().Select(p => p.ParameterType)
            .Should().Equal(typeof(StoredKeyInfo), typeof(bool));
    }
}
