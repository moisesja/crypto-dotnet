using System.Reflection;
using System.Reflection.Emit;
using FluentAssertions;
using NBitcoin.Secp256k1;
using NetCrypto.Tests.KeyStore;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// Issue #17 (FR-18) — deterministic on-disposal zeroization of asymmetric key material.
/// Covers the acceptance criteria: disposing a <see cref="KeyPair"/> zeroizes its backing store
/// and makes key-material access throw; the borrow API lends the secret without cloning;
/// <see cref="CapableInMemoryKeyStore.DeleteAsync(KeyDeleteRequest, CancellationToken)"/> destroys
/// (not merely unlists) the evicted key, and disposing a store that owns its backend destroys every key it holds;
/// <see cref="KeyPairSigner"/> ownership semantics; non-disposing callers are unaffected.
/// </summary>
public class ZeroizationTests
{
    private static readonly DefaultKeyGenerator KeyGenerator = new();
    private static readonly DefaultCryptoProvider CryptoProvider = new();

    private static byte[] BackingPrivateKey(KeyPair pair)
    {
        var field = typeof(KeyPair).GetField("_privateKey", BindingFlags.NonPublic | BindingFlags.Instance);
        field.Should().NotBeNull();
        return (byte[])field!.GetValue(pair)!;
    }

    [Fact]
    public void Secp256k1PrivateKeyAcquisitions_DisposeTheOwnedKeyInFinally()
    {
        var callers = RandomSourceWiringTests.Calls
            .Where(call => AcquiresSecp256k1PrivateKey(call.Callee))
            .Select(call => call.Caller)
            .Distinct()
            .ToArray();

        (Type Owner, string Name)[] knownCallers =
        [
            (typeof(DefaultKeyGenerator), nameof(DefaultKeyGenerator.CreateSecp256k1FromCandidates)),
            (typeof(DefaultKeyGenerator), "RestoreSecp256k1"),
            (typeof(DefaultCryptoProvider), "SignSecp256k1"),
            (typeof(Secp256k1Recoverable), nameof(Secp256k1Recoverable.Sign)),
        ];
        callers.Select(method => (method.DeclaringType!, method.Name))
            .Should().Contain(knownCallers, "the inventory must find all four known acquisition paths");

        foreach (var method in callers)
        {
            var caller = $"{method.DeclaringType!.FullName}.{method.Name}";
            var instructions = RandomSourceWiringTests.Instructions(method).ToList();
            var acquire = instructions.Should().ContainSingle(i => AcquiresSecp256k1PrivateKey(i.Member),
                $"{caller} needs one direct acquisition for this scope check").Subject;
            var acquisitionIndex = instructions.IndexOf(acquire);
            var acquisitionReturnsKey = acquire.Member is ConstructorInfo ||
                acquire.Member is MethodInfo info && info.ReturnType == typeof(ECPrivKey);
            var localInstruction = instructions[acquisitionReturnsKey ? acquisitionIndex + 1 : acquisitionIndex - 1];
            localInstruction.OpCode.Name.Should().StartWith(acquisitionReturnsKey ? "stloc" : "ldloca",
                $"{caller} must store the acquired key in a local");
            var keyLocal = localInstruction.LocalIndex
                ?? throw new InvalidOperationException($"{method} must store the acquired key in a local");

            var cleanup = method.GetMethodBody()!.ExceptionHandlingClauses.Should().ContainSingle(clause =>
                clause.Flags == ExceptionHandlingClauseOptions.Finally &&
                DisposesSecp256k1PrivateKey(instructions, clause, keyLocal),
                $"{caller} must dispose the acquired key instance or its using alias in finally").Subject;

            // The failed acquisition may construct its argument exception. The success path
            // should enter the cleanup scope before any further method call.
            instructions.Skip(acquisitionIndex + 1).TakeWhile(i => i.Offset < cleanup.TryOffset)
                .Where(i => i.OpCode == OpCodes.Call || i.OpCode == OpCodes.Callvirt || i.OpCode == OpCodes.Calli)
                .Should().BeEmpty($"{caller} must enter the cleanup scope before making another call");

            instructions.Skip(acquisitionIndex + 1).Where(i => RequiresSecp256k1CleanupScope(i.Member)
                    && (i.Offset < cleanup.TryOffset || i.Offset >= cleanup.TryOffset + cleanup.TryLength))
                .Should().BeEmpty($"{caller} must protect key use and result construction with the cleanup scope");
        }
    }

    private static bool AcquiresSecp256k1PrivateKey(MemberInfo? member)
    {
        var keyType = typeof(ECPrivKey);
        return member is ConstructorInfo ctor && ctor.DeclaringType == keyType ||
            member is MethodInfo method && method.DeclaringType?.Assembly == keyType.Assembly
                && (method.ReturnType == keyType || method.GetParameters().Any(
                    p => p.IsOut && p.ParameterType == keyType.MakeByRefType()));
    }

    private static bool RequiresSecp256k1CleanupScope(MemberInfo? member)
    {
        // Match typed operations by identity so additional same-name calls can be checked too.
        return member?.DeclaringType == typeof(ECPrivKey) && member.Name != nameof(IDisposable.Dispose)
            || member is ConstructorInfo && member.DeclaringType == typeof(KeyPair)
            || member?.DeclaringType == typeof(System.Security.Cryptography.SHA256)
                && member.Name == nameof(System.Security.Cryptography.SHA256.HashData)
            || member?.DeclaringType == typeof(Span<byte>) && member.Name == nameof(Span<byte>.ToArray);
    }

    private static bool DisposesSecp256k1PrivateKey(
        List<RandomSourceWiringTests.Instruction> instructions, ExceptionHandlingClause clause, int keyLocal)
    {
        // A using statement may copy the acquired local immediately before entering its try.
        var tryStart = instructions.FindIndex(i => i.Offset == clause.TryOffset);
        var usingAlias = tryStart >= 2 && instructions[tryStart - 2].LocalIndex == keyLocal
            && instructions[tryStart - 2].OpCode.Name!.StartsWith("ldloc", StringComparison.Ordinal)
            && instructions[tryStart - 1].OpCode.Name!.StartsWith("stloc", StringComparison.Ordinal)
                ? instructions[tryStart - 1].LocalIndex : null;

        var handler = instructions.Where(i => i.Offset >= clause.HandlerOffset
            && i.Offset < clause.HandlerOffset + clause.HandlerLength).ToList();
        var dispose = handler.FindIndex(i => i.Member?.Name == nameof(IDisposable.Dispose)
            && (i.Member.DeclaringType == typeof(ECPrivKey) || i.Member.DeclaringType == typeof(IDisposable)));
        if (dispose < 1 || handler[dispose - 1].LocalIndex is not int disposedLocal
            || disposedLocal != keyLocal && disposedLocal != usingAlias)
            return false;

        // C# may branch past Dispose on null, or branch to it on non-null and otherwise skip it.
        var branches = handler.Take(dispose).Select((instruction, index) => (instruction, index))
            .Where(entry => entry.instruction.OpCode.FlowControl is FlowControl.Branch or FlowControl.Cond_Branch)
            .ToArray();
        if (branches.Length == 0)
            return true;

        var (guard, guardIndex) = branches[0];
        if (guardIndex == 0 || handler[guardIndex - 1].LocalIndex != disposedLocal)
            return false;

        var disposeOffset = handler[dispose].Offset;
        var skipsDisposeOnNull = branches.Length == 1 && guard.BranchTarget > disposeOffset
            && (guard.OpCode == OpCodes.Brfalse || guard.OpCode == OpCodes.Brfalse_S);
        var branchesToDisposeOnNonNull = branches.Length == 2
            && guard.BranchTarget == handler[dispose - 1].Offset
            && (guard.OpCode == OpCodes.Brtrue || guard.OpCode == OpCodes.Brtrue_S)
            && branches[1].instruction.OpCode.FlowControl == FlowControl.Branch
            && branches[1].instruction.BranchTarget > disposeOffset;
        return skipsDisposeOnNull || branchesToDisposeOnNonNull;
    }

    [Fact]
    public void Secp256k1BackendDispose_ClearsItsScalar()
    {
        Span<byte> scalar = stackalloc byte[32];
        scalar.Clear();
        scalar[^1] = 1;
        using var key = ECPrivKey.Create(scalar);
        key.sec.IsZero.Should().BeFalse();
        key.Dispose();
        key.sec.IsZero.Should().BeTrue();
        scalar[^1].Should().Be(1, "disposal only clears the copy in the backend key");
    }

    // The pinned backend's parameterless SecretKey constructor allocates its own byte[32].
    // Check the compiled ownership and cleanup paths without searching process memory.
    [Theory]
    [InlineData(typeof(DefaultKeyGenerator), "GenerateBls", 2)]
    [InlineData(typeof(DefaultKeyGenerator), "RestoreBls", 1)]
    [InlineData(typeof(DefaultCryptoProvider), "SignBls", 1)]
    public void BlsSecretStorage_IsBorrowedAndWipedInFinally(Type owner, string name, int wipes)
    {
        var method = owner.GetMethod(name, BindingFlags.NonPublic | BindingFlags.Static)!;
        var instructions = RandomSourceWiringTests.Instructions(method).ToList();
        var ctor = instructions.Single(i => i.Member is ConstructorInfo
            && i.Member.DeclaringType == typeof(Nethermind.Crypto.Bls.SecretKey));
        ((ConstructorInfo)ctor.Member!).GetParameters().Select(p => p.ParameterType)
            .Should().Equal(new[] { typeof(Span<byte>) }, "the backend must borrow storage owned by this call");

        var cleanup = method.GetMethodBody()!.ExceptionHandlingClauses.Single(c =>
            c.Flags == ExceptionHandlingClauseOptions.Finally && ctor.Offset >= c.TryOffset
            && ctor.Offset < c.TryOffset + c.TryLength);
        instructions.Count(i => i.Offset >= cleanup.HandlerOffset && i.Offset < cleanup.HandlerOffset + cleanup.HandlerLength
            && i.Member?.DeclaringType == typeof(System.Security.Cryptography.CryptographicOperations)
            && i.Member.Name == "ZeroMemory").Should().Be(wipes);
    }

    [Fact]
    public void BlsPublicKeyDerivation_CreatesNoBackendScalarCopy()
    {
        var method = typeof(DefaultKeyGenerator).GetMethod("BuildBlsKeyPair", BindingFlags.NonPublic | BindingFlags.Static)!;
        RandomSourceWiringTests.Instructions(method).Select(i => i.Member?.DeclaringType)
            .Should().NotContain(typeof(Nethermind.Crypto.Bls.Scalar));
    }

    [Fact]
    public void WithProviderKey_AllocatesAFixedSizeStackBuffer()
    {
        var method = typeof(KeyPair).GetMethod(nameof(KeyPair.WithProviderKey),
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var instructions = RandomSourceWiringTests.Instructions(method).ToList();
        var allocation = instructions.Single(i => i.OpCode == OpCodes.Localloc);
        var size = instructions.TakeWhile(i => i.Offset < allocation.Offset)
            .Last(i => i.OpCode != OpCodes.Conv_U);

        size.OpCode.Should().Be(OpCodes.Ldc_I4_S, "the stack allocation must use a constant byte count");
        method.GetMethodBody()!.GetILAsByteArray()![size.Offset + size.OpCode.Size].Should().Be(66,
            "P-521 has the largest supported raw private key");
    }

    [Fact]
    public void WithProviderKey_InvokesTheWipingHelper()
    {
        const BindingFlags instance = BindingFlags.NonPublic | BindingFlags.Instance;
        var method = typeof(KeyPair).GetMethod(nameof(KeyPair.WithProviderKey), instance)!;
        var wipePath = typeof(KeyPair).GetMethod(nameof(KeyPair.InvokeWithKeyCopy), instance)!;
        var calls = RandomSourceWiringTests.Instructions(method)
            .Where(i => i.OpCode == OpCodes.Call || i.OpCode == OpCodes.Callvirt)
            .Select(i => i.Member).ToList();

        calls.Should().Contain(wipePath, "provider calls must use the tested copy-and-wipe path");
        calls.Should().NotContain(typeof(Func<ReadOnlySpan<byte>, byte[]>).GetMethod("Invoke")!,
            "WithProviderKey must not bypass cleanup by calling the provider directly");
    }

    [Theory]
    [InlineData(nameof(KeyPair.InvokeWithKeyCopy), 1)]
    [InlineData(nameof(KeyPair.CopyRecoverableSigningKey), 2)]
    public void SigningSnapshots_CheckDisposalAndCopyUnderThePairLock(string name, int expectedCopies)
    {
        var method = typeof(KeyPair).GetMethod(name, BindingFlags.NonPublic | BindingFlags.Instance)!;
        var instructions = RandomSourceWiringTests.Instructions(method).ToList();
        var monitor = method.GetMethodBody()!.ExceptionHandlingClauses.Should().ContainSingle(clause =>
            clause.Flags == ExceptionHandlingClauseOptions.Finally && instructions.Any(i =>
                i.Offset >= clause.HandlerOffset && i.Offset < clause.HandlerOffset + clause.HandlerLength
                && i.Member != null && i.Member.DeclaringType == typeof(Monitor)
                && i.Member.Name == nameof(Monitor.Exit)), "the snapshot must hold the pair's monitor").Subject;
        var insideLock = instructions.Where(i => i.Offset >= monitor.TryOffset
            && i.Offset < monitor.TryOffset + monitor.TryLength).ToList();
        var enter = insideLock.Should().ContainSingle(i => i.Member != null
            && i.Member.DeclaringType == typeof(Monitor) && i.Member.Name == nameof(Monitor.Enter)).Subject;
        var gate = instructions.Should().ContainSingle(i => i.OpCode == OpCodes.Ldfld
            && i.Member != null && i.Member.DeclaringType == typeof(KeyPair) && i.Member.Name == "_gate").Subject;
        var exit = instructions.Should().ContainSingle(i => i.Member != null
            && i.Member.DeclaringType == typeof(Monitor) && i.Member.Name == nameof(Monitor.Exit)).Subject;
        var gateLocal = instructions[instructions.IndexOf(gate) + 1].LocalIndex;
        gateLocal.Should().NotBeNull("the lock stores the pair's gate for Enter and Exit");
        instructions[instructions.IndexOf(enter) - 2].LocalIndex.Should().Be(gateLocal,
            "the snapshot must use the same gate as Dispose");
        instructions[instructions.IndexOf(exit) - 1].LocalIndex.Should().Be(gateLocal);

        var disposed = instructions.Should().ContainSingle(i => i.OpCode == OpCodes.Ldfld
            && i.Member != null && i.Member.DeclaringType == typeof(KeyPair)
            && i.Member.Name == "_disposed").Subject;
        var check = instructions.Should().ContainSingle(i => i.Member != null
            && i.Member.DeclaringType == typeof(ObjectDisposedException)
            && i.Member.Name == nameof(ObjectDisposedException.ThrowIf)).Subject;
        var copies = instructions.Where(i => i.Member?.DeclaringType == typeof(Span<byte>)
            && i.Member.Name == nameof(Span<byte>.CopyTo)).ToList();

        insideLock.Should().Contain(disposed, "disposal and copying must use the same lock")
            .And.Contain(check, "the disposed check must run before releasing the lock");
        disposed.Offset.Should().BeGreaterThan(enter.Offset);
        check.Offset.Should().BeGreaterThan(disposed.Offset);
        copies.Should().HaveCount(expectedCopies).And.OnlyContain(i =>
            i.Offset > check.Offset && i.Offset < monitor.TryOffset + monitor.TryLength,
            "key material must be copied after the disposed check and before unlocking");
        if (name == nameof(KeyPair.InvokeWithKeyCopy))
        {
            var invoke = instructions.Should().ContainSingle(i => i.Member != null
                && i.Member.DeclaringType == typeof(Func<ReadOnlySpan<byte>, byte[]>)
                && i.Member.Name == "Invoke").Subject;
            invoke.Offset.Should().BeGreaterThanOrEqualTo(monitor.HandlerOffset + monitor.HandlerLength,
                "the injected provider must run after the lock has been released");
        }
        else
        {
            instructions.Select(i => i.Member).Should().NotContain(member => member != null &&
                (member.DeclaringType == typeof(RecoverableSignatureCheck)
                    || (member.DeclaringType == typeof(Secp256k1Recoverable)
                        && (member.Name == nameof(Secp256k1Recoverable.Sign)
                            || member.Name == nameof(Secp256k1Recoverable.RecoverPublicKey)))),
                "digest signing and recovery must run outside the snapshot");
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ProviderKeyCopy_WipesTheSpanPassedToTheCallback(bool providerThrows)
    {
        byte[] source = Enumerable.Repeat((byte)0xA5, 32).ToArray();
        byte[] scratch = Enumerable.Repeat((byte)0x5A, 66).ToArray();
        using var pair = new KeyPair { KeyType = KeyType.Ed25519, PublicKey = [], PrivateKey = source };
        var failure = new InvalidOperationException("provider failed");
        byte[] output = [7];
        var call = () => pair.InvokeWithKeyCopy(KeyStoreOperation.Sign, scratch, key =>
        {
            key.Overlaps(scratch).Should().BeTrue();
            key.SequenceEqual(source).Should().BeTrue();
            if (providerThrows)
                throw failure;
            return output;
        });

        if (providerThrows)
            call.Should().Throw<InvalidOperationException>().Which.Should().BeSameAs(failure);
        else
            call().Should().BeSameAs(output);

        scratch.Should().OnlyContain(b => b == 0);
        BackingPrivateKey(pair).Should().OnlyContain(b => b == 0xA5);
    }

    // --- KeyPair.Dispose ---

    [Fact]
    public void KeyPair_Dispose_ZeroizesBackingPrivateKey()
    {
        var pair = KeyGenerator.Generate(KeyType.Ed25519);
        var backing = BackingPrivateKey(pair);
        backing.Should().Contain(b => b != 0, "a real private key cannot be all zeros");

        pair.Dispose();

        backing.Should().OnlyContain(b => b == 0, "Dispose must zeroize the canonical private-key copy");
    }

    [Fact]
    public void KeyPair_Dispose_MakesKeyMaterialAccessThrow()
    {
        var pair = KeyGenerator.Generate(KeyType.Ed25519);
        _ = pair.PrivateKey; // reading before dispose is fine
        pair.Dispose();

        pair.Invoking(p => p.PrivateKey).Should().Throw<ObjectDisposedException>();
        pair.Invoking(p => p.PublicKey).Should().Throw<ObjectDisposedException>();
        pair.Invoking(p => p.MultibasePublicKey).Should().Throw<ObjectDisposedException>();
        pair.Invoking(p => p.ToPublicJwk()).Should().Throw<ObjectDisposedException>();
        pair.Invoking(p => p.ToPrivateJwk()).Should().Throw<ObjectDisposedException>();
        pair.Invoking(p => p.WithPrivateKey(_ => 0)).Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public void KeyPair_Dispose_IsIdempotent()
    {
        var pair = KeyGenerator.Generate(KeyType.P256);
        pair.Dispose();
        pair.Invoking(p => p.Dispose()).Should().NotThrow();
    }

    [Fact]
    public void KeyPair_KeyType_RemainsReadableAfterDispose()
    {
        var pair = KeyGenerator.Generate(KeyType.Secp256k1);
        pair.Dispose();
        pair.KeyType.Should().Be(KeyType.Secp256k1);
    }

    [Fact]
    public void KeyPair_NonDisposingCaller_KeepsExistingBehavior()
    {
        // Backward compatibility: without a Dispose call, the clone-per-read contract is unchanged.
        var pair = KeyGenerator.Generate(KeyType.Ed25519);
        var first = pair.PrivateKey;
        var second = pair.PrivateKey;
        first.Should().NotBeSameAs(second, "each read returns a fresh defensive copy");
        first.Should().Equal(second);
        pair.PublicKey.Should().Equal(pair.PublicKey);
    }

    // --- KeyPair.WithPrivateKey (borrow API) ---

    [Fact]
    public void WithPrivateKey_LendsTheExactKeyBytes_WithoutCloning()
    {
        var pair = KeyGenerator.Generate(KeyType.Ed25519);
        var expected = pair.PrivateKey;

        var observed = pair.WithPrivateKey(privateKey => privateKey.ToArray());
        observed.Should().Equal(expected);

        // The span must alias the pinned backing store (no copy) — prove it by reference identity.
        var backing = BackingPrivateKey(pair);
        pair.WithPrivateKey(privateKey =>
            System.Runtime.CompilerServices.Unsafe.AreSame(
                in System.Runtime.InteropServices.MemoryMarshal.GetReference(privateKey),
                in backing[0]))
            .Should().BeTrue("the borrow API must lend the canonical copy, not a clone");
    }

    [Fact]
    public void WithPrivateKey_ReturnsCallbackResult_AndSupportsSigning()
    {
        var pair = KeyGenerator.Generate(KeyType.Ed25519);
        var data = "payload"u8.ToArray();

        var signature = pair.WithPrivateKey(privateKey => CryptoProvider.Sign(pair.KeyType, privateKey, data));

        CryptoProvider.Verify(pair.KeyType, pair.PublicKey, data, signature).Should().BeTrue();
    }

    [Fact]
    public void WithPrivateKey_NullCallback_Throws()
    {
        var pair = KeyGenerator.Generate(KeyType.Ed25519);
        pair.Invoking(p => p.WithPrivateKey<int>(null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("use");
    }

    // --- Restored/derived pairs are also disposable ---

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.X25519)]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    [InlineData(KeyType.Secp256k1)]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void GeneratedAndRestoredPairs_DisposeToZero_ForEveryKeyType(KeyType keyType)
    {
        var generated = KeyGenerator.Generate(keyType);
        var restored = KeyGenerator.FromPrivateKey(keyType, generated.PrivateKey);
        restored.PublicKey.Should().Equal(generated.PublicKey);

        foreach (var pair in new[] { generated, restored })
        {
            var backing = BackingPrivateKey(pair);
            pair.Dispose();
            backing.Should().OnlyContain(b => b == 0, $"{keyType} backing store must be zeroed after Dispose");
        }
    }

    [Fact]
    public void DeriveX25519FromEd25519_OnDisposedPair_ThrowsObjectDisposed()
    {
        var ed = KeyGenerator.Generate(KeyType.Ed25519);
        ed.Dispose();
        KeyGenerator.Invoking(g => g.DeriveX25519FromEd25519(ed)).Should().Throw<ObjectDisposedException>();
    }

    // --- CapableInMemoryKeyStore ---

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RequestDelete_DestroysTheEvictedKey(bool imported)
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(backend, new KeyStoreNamespaceId("ns"), KeyGenerator, CryptoProvider);
        using var source = KeyGenerator.Generate(KeyType.Ed25519);
        var (alias, instanceId) = imported
            ? await store.ImportPairAsync("alias", source)
            : await store.SeedAsync("alias", KeyType.Ed25519);
        var stored = backend.Keys[("ns", alias)].KeyPair;
        var backing = BackingPrivateKey(stored);
        backing.Should().Contain(b => b != 0, "a real private key cannot be all zeros");

        var result = await store.DeleteAsync(
            new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), alias, instanceId));

        result.Deleted.Should().BeTrue();
        backing.Should().OnlyContain(b => b == 0, "DeleteAsync must zeroize, not merely unlist, the key");
        stored.Invoking(p => p.PrivateKey).Should().Throw<ObjectDisposedException>();
        BackingPrivateKey(source).Should().Contain(b => b != 0,
            "the store deleted its own copy; the pair an import was made from is still the caller's");
    }

    [Fact]
    public async Task OwningStoreDispose_DestroysAllKeys_AndFurtherOpsThrow()
    {
        var copies = new List<KeyPair>();
        // The default constructor: the store owns its backend, so disposing the store disposes it.
        var store = new CapableInMemoryKeyStore(KeyGenerator, CryptoProvider) { OwnedCopyCreated = copies.Add };
        using var source = KeyGenerator.Generate(KeyType.Ed25519);
        var (_, importedId) = await store.ImportPairAsync("a", source);
        await store.SeedAsync("b", KeyType.P256);
        copies.Should().HaveCount(2, "the store made its own copy of the imported and of the generated key");
        var backings = copies.Select(BackingPrivateKey).ToArray();
        backings.Should().AllSatisfy(backing => backing.Should().Contain(b => b != 0));

        store.Dispose();

        backings.Should().AllSatisfy(backing => backing.Should().OnlyContain(b => b == 0,
            "disposing the store zeroizes every key it held"));
        await store.Invoking(s => s.SignAsync(new KeySignRequest("a", importedId, KeyStoreAlgorithms.Ed25519, new byte[] { 1 })))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
        await store.Invoking(s => s.GenerateAsync(
                new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "c", KeyType.Ed25519)))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
        await store.Invoking(s => s.ListKeysAsync()).Should().ThrowExactlyAsync<ObjectDisposedException>();
        await store.Invoking(s => s.DeleteAsync(
                new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), "a", importedId)))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
        store.Invoking(s => s.Dispose()).Should().NotThrow("Dispose is idempotent");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RequestMutation_OfAnAliasThatExists_KeepsTheOriginalIntact(bool import)
    {
        // The request path checks the alias under the lock before it generates a key or reads
        // import material, so a refused duplicate leaves no orphan pair to wipe and must leave
        // the stored key exactly as it was.
        var generator = new RecordingKeyGenerator();
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(backend, new KeyStoreNamespaceId("ns"), generator, CryptoProvider)
        {
            OwnedCopyCreated = copies.Record,
        };
        var (alias, instanceId) = await store.SeedAsync("alias", KeyType.Ed25519);
        var stored = backend.Keys[("ns", alias)].KeyPair;
        using var other = KeyGenerator.Generate(KeyType.Ed25519);
        using var material = TransferableKeyMaterial.FromKeyPair(other);

        Func<Task> duplicate = import
            ? () => store.ImportAsync(new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), alias, material))
            : () => store.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), alias, KeyType.Ed25519));

        await duplicate.Should().ThrowExactlyAsync<InvalidOperationException>("the alias already holds a key");
        generator.GenerateCalls.Should().Be(1, "only the original key was generated");
        copies.Copies.Should().ContainSingle("the refused call made no copy, so there is nothing to orphan");
        material.IsConsumed.Should().BeFalse("a refused import leaves the material with the caller");
        backend.Keys[("ns", alias)].KeyPair.Should().BeSameAs(stored, "the refused call replaced nothing");

        // The original key must still be fully usable.
        var data = "still works"u8.ToArray();
        var signature = await store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Ed25519, data));
        var info = await store.GetInfoAsync(alias, instanceId);
        CryptoProvider.Verify(info!.KeyType, info.PublicKey, data, signature).Should().BeTrue();
    }

    [Fact]
    public async Task RequestSignAndDerive_DoNotDisturbTheStoredKey()
    {
        using var store = new CapableInMemoryKeyStore(KeyGenerator, CryptoProvider);
        var (sigAlias, sigInstance) = await store.SeedAsync("sig", KeyType.Ed25519);
        var (ecdhAlias, ecdhInstance) = await store.SeedAsync("ecdh", KeyType.X25519);
        using var peer = KeyGenerator.Generate(KeyType.X25519);

        // Repeated borrows must keep producing valid results (the borrow must not wipe the key).
        var data = "data"u8.ToArray();
        var info = await store.GetInfoAsync(sigAlias, sigInstance);
        for (var i = 0; i < 3; i++)
        {
            var signature = await store.SignAsync(new KeySignRequest(sigAlias, sigInstance, KeyStoreAlgorithms.Ed25519, data));
            CryptoProvider.Verify(info!.KeyType, info.PublicKey, data, signature).Should().BeTrue();
        }

        var agreement = new KeyAgreementRequest(ecdhAlias, ecdhInstance, KeyStoreAlgorithms.EcdhX25519, peer.PublicKey);
        var z1 = await store.DeriveSharedSecretAsync(agreement);
        var z2 = await store.DeriveSharedSecretAsync(agreement);
        z1.Should().Equal(z2);
        var ecdhInfo = await store.GetInfoAsync(ecdhAlias, ecdhInstance);
        peer.WithPrivateKey(privateKey => CryptoProvider.DeriveSharedSecret(KeyType.X25519, privateKey, ecdhInfo!.PublicKey))
            .Should().Equal(z2, "the stored key still agrees with the peer after repeated borrows");
    }

    // --- KeyPairSigner ownership ---

    [Fact]
    public async Task KeyPairSigner_OwnsKeyPairByDefault_DisposeZeroizesIt()
    {
        var pair = KeyGenerator.Generate(KeyType.Ed25519);
        var backing = BackingPrivateKey(pair);
        var signer = new KeyPairSigner(pair, CryptoProvider);

        var data = "signed"u8.ToArray();
        var signature = await signer.SignAsync(data);
        CryptoProvider.Verify(pair.KeyType, pair.PublicKey, data, signature).Should().BeTrue();

        signer.Dispose();

        backing.Should().OnlyContain(b => b == 0, "the owning signer must destroy the wrapped key pair");
        pair.Invoking(p => p.PrivateKey).Should().Throw<ObjectDisposedException>();
        await signer.Invoking(s => s.SignAsync(data)).Should().ThrowAsync<ObjectDisposedException>();
        signer.Invoking(s => s.PublicKey).Should().Throw<ObjectDisposedException>();
        signer.Invoking(s => s.MultibasePublicKey).Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public async Task KeyPairSigner_NonOwning_LeavesKeyPairAlive()
    {
        using var pair = KeyGenerator.Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(pair, CryptoProvider, ownsKeyPair: false);

        signer.Dispose();

        // The signer is dead, but the caller-owned pair is untouched.
        await signer.Invoking(s => s.SignAsync(new byte[] { 1 })).Should().ThrowAsync<ObjectDisposedException>();
        pair.PrivateKey.Should().NotBeEmpty();
        BackingPrivateKey(pair).Should().Contain(b => b != 0);
    }

    // --- JWK egress ---

    [Fact]
    public void ToPrivateJwk_StillProducesPrivateJwk_AndPairRemainsUsable()
    {
        using var pair = KeyGenerator.Generate(KeyType.Ed25519);
        var jwk = pair.ToPrivateJwk();
        jwk.D.Should().NotBeNullOrEmpty();

        // The wipe inside ToPrivateJwk must only hit its own transient copy, never the pair.
        pair.PrivateKey.Should().Contain(b => b != 0);
        var again = pair.ToPrivateJwk();
        again.D.Should().Be(jwk.D);
    }

    // --- Concurrent borrow vs. dispose (F1 regression) ---

    [Fact]
    public async Task WithPrivateKey_ConcurrentDispose_NeverSignsOverAZeroedKey()
    {
        // A Dispose racing an in-flight borrow must never let the callback observe a half-wiped
        // secret and silently return a wrong signature. Each round must end in exactly one of:
        // a signature that verifies, or ObjectDisposedException — never a verify-false signature.
        var data = "concurrent"u8.ToArray();
        const int rounds = 2000;
        var wrongSignatures = 0;

        for (var i = 0; i < rounds; i++)
        {
            var pair = KeyGenerator.Generate(KeyType.Ed25519);
            var publicKey = pair.PublicKey;
            using var start = new ManualResetEventSlim(false);

            var signer = Task.Run(() =>
            {
                start.Wait();
                try
                {
                    var sig = pair.WithPrivateKey(pk => CryptoProvider.Sign(pair.KeyType, pk, data));
                    if (!CryptoProvider.Verify(pair.KeyType, publicKey, data, sig))
                        Interlocked.Increment(ref wrongSignatures);
                }
                catch (ObjectDisposedException) { /* acceptable loud failure */ }
            });

            var disposer = Task.Run(() =>
            {
                start.Wait();
                pair.Dispose();
            });

            start.Set(); // release both tasks as simultaneously as possible
            await Task.WhenAll(signer, disposer);
        }

        wrongSignatures.Should().Be(0,
            "a borrow must complete atomically against Dispose — never sign over a zeroed key");
    }

    // --- Pinned canonical copy ---

    [Fact]
    public void KeyPair_PrivateKeyBackingStore_SurvivesCompactingGcThenZeroesOnDispose()
    {
        // Pinned-object-heap membership is not observable from managed code (a `fixed` block would
        // pin any array and prove nothing), so this asserts the guarantee that actually matters:
        // the canonical secret is intact after a forced compacting GC and is wiped on dispose.
        var pair = KeyGenerator.Generate(KeyType.Ed25519);
        var expected = pair.WithPrivateKey(pk => pk.ToArray());
        var backing = BackingPrivateKey(pair);

        GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();

        pair.WithPrivateKey(pk => pk.ToArray()).Should().Equal(expected, "the key survives a compacting GC");
        pair.Dispose();
        backing.Should().OnlyContain(b => b == 0);
    }
}
