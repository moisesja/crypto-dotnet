using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #26 rule 4 — namespace scoping is least-privilege, and a contract property rather than
/// an alias-prefix naming convention. Every test here puts two stores over <em>one</em> backend:
/// over two separate dictionaries the claim would be vacuously true.
/// </summary>
public class NamespaceIsolationTests
{
    private readonly InMemoryKeyStoreBackend _backend = new();

    [Fact]
    public async Task ANeighbourNamespace_CannotSeeTheKey()
    {
        using var tenantA = CapableStoreTestSupport.NewStore(_backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(_backend, "tenant-b");

        var created = await tenantA.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "shared-name", KeyType.Ed25519));

        (await tenantB.GetInfoAsync("shared-name", created.Info.InstanceId)).Should().BeNull();
        (await tenantB.GetInfoAsync("shared-name")).Should().BeNull();
        (await tenantB.ListKeysAsync()).Should().BeEmpty();
        (await tenantA.ListKeysAsync()).Should().ContainSingle().Which.Should().Be(created.Info);
    }

    [Fact]
    public async Task ANeighbourNamespace_CannotSignWithTheKey()
    {
        using var tenantA = CapableStoreTestSupport.NewStore(_backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(_backend, "tenant-b");

        var created = await tenantA.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.P256));

        var act = () => tenantB.SignAsync(
            new KeySignRequest("k", created.Info.InstanceId, KeyStoreAlgorithms.Es256P1363, "x"u8.ToArray()));
        await act.Should().ThrowAsync<KeyNotFoundException>();
    }

    [Fact]
    public async Task ANeighbourNamespace_CannotAgreeWithTheKey()
    {
        using var tenantA = CapableStoreTestSupport.NewStore(_backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(_backend, "tenant-b");

        var created = await tenantA.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.X25519));
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);

        var act = () => tenantB.DeriveSharedSecretAsync(
            new KeyAgreementRequest("k", created.Info.InstanceId, KeyStoreAlgorithms.EcdhX25519, peer.PublicKey));
        await act.Should().ThrowAsync<KeyNotFoundException>();
    }

    [Fact]
    public async Task ANeighbourNamespace_CannotListDigestSignOrCreateASignerForTheKey()
    {
        // The issue #117 members are scoped like every other: ListKeysAsync, the digest request and
        // the instance-bound CreateSignerAsync see only their own namespace.
        using var tenantA = CapableStoreTestSupport.NewStore(_backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(_backend, "tenant-b");

        var created = await tenantA.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Secp256k1));

        (await tenantB.ListKeysAsync()).Should().BeEmpty();
        (await tenantA.ListKeysAsync()).Should().ContainSingle().Which.InstanceId.Should().Be(created.Info.InstanceId);

        var digest = () => tenantB.SignDigestAsync(new KeySignDigestRequest("k", created.Info.InstanceId, new byte[32]));
        await digest.Should().ThrowExactlyAsync<KeyNotFoundException>();

        var signer = () => tenantB.CreateSignerAsync("k", created.Info.InstanceId, KeyStoreAlgorithms.Es256K);
        await signer.Should().ThrowExactlyAsync<KeyNotFoundException>();
    }

    [Fact]
    public async Task ANeighbourNamespace_CannotDeleteTheKey()
    {
        using var tenantA = CapableStoreTestSupport.NewStore(_backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(_backend, "tenant-b");

        var created = await tenantA.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        var result = await tenantB.DeleteAsync(
            new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), "k", created.Info.InstanceId));
        result.Deleted.Should().BeFalse();

        (await tenantA.GetInfoAsync("k", created.Info.InstanceId)).Should().NotBeNull("the key survived the attempt");
    }

    [Fact]
    public async Task TheSameAliasInTwoNamespaces_AreTwoIndependentKeys()
    {
        using var tenantA = CapableStoreTestSupport.NewStore(_backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(_backend, "tenant-b");

        var a = await tenantA.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));
        var b = await tenantB.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        b.Info.InstanceId.Should().NotBe(a.Info.InstanceId);
        b.Info.PublicKey.Should().NotEqual(a.Info.PublicKey);
    }

    [Fact]
    public async Task TheSameOperationId_DoesNotCollideAcrossNamespaces()
    {
        using var tenantA = CapableStoreTestSupport.NewStore(_backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(_backend, "tenant-b");
        var operationId = CapableStoreTestSupport.NewOperationId();

        var a = await tenantA.GenerateAsync(new KeyGenerateRequest(operationId, "k", KeyType.Ed25519));
        var b = await tenantB.GenerateAsync(new KeyGenerateRequest(operationId, "k", KeyType.Ed25519));

        a.Replayed.Should().BeFalse();
        b.Replayed.Should().BeFalse("mutation identity includes the namespace");
        b.Info.InstanceId.Should().NotBe(a.Info.InstanceId);

        (await tenantB.GetMutationOutcomeAsync(KeyMutationKind.Generate, operationId))
            .Should().BeOfType<KeyGeneratedOutcome>()
            .Which.Info.InstanceId.Should().Be(b.Info.InstanceId, "each namespace reads its own receipt");
    }

    [Fact]
    public async Task DisposingOneStore_LeavesTheOtherNamespaceWorking()
    {
        var tenantA = CapableStoreTestSupport.NewStore(_backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(_backend, "tenant-b");

        var b = await tenantB.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));
        tenantA.Dispose();

        (await tenantB.GetInfoAsync("k", b.Info.InstanceId)).Should().NotBeNull(
            "a store handed a shared backend must not dispose state it does not own");
    }

    [Fact]
    public async Task DisposingTheBackend_StopsEveryStoreOverIt()
    {
        using var tenantA = CapableStoreTestSupport.NewStore(_backend, "tenant-a");
        await tenantA.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        _backend.Dispose();

        var act = () => tenantA.ListKeysAsync();
        await act.Should().ThrowAsync<ObjectDisposedException>();
    }
}
