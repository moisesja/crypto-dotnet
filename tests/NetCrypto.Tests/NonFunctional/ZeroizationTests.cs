using System.Reflection;
using System.Reflection.Emit;
using FluentAssertions;
using NBitcoin.Secp256k1;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// Issue #17 (FR-18) — deterministic on-disposal zeroization of asymmetric key material.
/// Covers the acceptance criteria: disposing a <see cref="KeyPair"/> zeroizes its backing store
/// and makes key-material access throw; the borrow API lends the secret without cloning;
/// <see cref="InMemoryKeyStore.DeleteAsync"/> destroys (not merely unlists) the evicted key;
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

    // Check the compiled lifetime in production without instrumenting private key creation.
    [Theory]
    [InlineData(typeof(DefaultKeyGenerator), nameof(DefaultKeyGenerator.CreateSecp256k1FromCandidates), "TryCreate")]
    [InlineData(typeof(DefaultKeyGenerator), "RestoreSecp256k1", "CreatePubKey")]
    [InlineData(typeof(DefaultCryptoProvider), "SignSecp256k1", "HashData")]
    public void Secp256k1PrivateKey_IsDisposedInFinally(Type owner, string name, string firstProtectedCall)
    {
        var method = owner.GetMethod(name, BindingFlags.NonPublic | BindingFlags.Static)!;
        var instructions = RandomSourceWiringTests.Instructions(method).ToList();
        var dispose = instructions.Should().ContainSingle(i =>
            i.Member != null && i.Member.Name == nameof(IDisposable.Dispose) &&
            (i.Member.DeclaringType == typeof(ECPrivKey) || i.Member.DeclaringType == typeof(IDisposable)),
            "the temporary ECPrivKey needs deterministic disposal").Subject;
        var cleanup = method.GetMethodBody()!.ExceptionHandlingClauses.Should().ContainSingle(c =>
            c.Flags == ExceptionHandlingClauseOptions.Finally &&
            dispose.Offset >= c.HandlerOffset && dispose.Offset < c.HandlerOffset + c.HandlerLength,
            "the key must be disposed even if using it throws").Subject;

        var firstCall = instructions.Single(i => i.Member?.Name == firstProtectedCall);
        var lastCall = instructions.Single(i => owner == typeof(DefaultKeyGenerator)
            ? i.Member is ConstructorInfo && i.Member.DeclaringType == typeof(KeyPair)
            : i.Member?.Name == nameof(Span<byte>.ToArray));
        firstCall.Offset.Should().BeGreaterThanOrEqualTo(cleanup.TryOffset);
        lastCall.Offset.Should().BeLessThan(cleanup.TryOffset + cleanup.TryLength);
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
        const BindingFlags helper = BindingFlags.NonPublic | BindingFlags.Static;
        var method = typeof(KeyPair).GetMethod(nameof(KeyPair.WithProviderKey), instance)!;
        var wipePath = typeof(KeyPair).GetMethod(nameof(KeyPair.InvokeWithKeyCopy), helper)!;
        var calls = RandomSourceWiringTests.Instructions(method)
            .Where(i => i.OpCode == OpCodes.Call || i.OpCode == OpCodes.Callvirt)
            .Select(i => i.Member).ToList();

        calls.Should().Contain(wipePath, "provider calls must use the tested copy-and-wipe path");
        calls.Should().NotContain(typeof(Func<ReadOnlySpan<byte>, byte[]>).GetMethod("Invoke")!,
            "WithProviderKey must not bypass cleanup by calling the provider directly");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ProviderKeyCopy_WipesTheSpanPassedToTheCallback(bool providerThrows)
    {
        byte[] source = Enumerable.Repeat((byte)0xA5, 32).ToArray();
        byte[] scratch = new byte[source.Length];
        var failure = new InvalidOperationException("provider failed");
        byte[] output = [7];
        var call = () => KeyPair.InvokeWithKeyCopy(source, scratch, key =>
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
        source.Should().OnlyContain(b => b == 0xA5);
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

    // --- InMemoryKeyStore ---

    [Fact]
    public async Task InMemoryKeyStore_Delete_DestroysTheEvictedKey()
    {
        using var store = new InMemoryKeyStore(KeyGenerator, CryptoProvider);
        var imported = KeyGenerator.Generate(KeyType.Ed25519);
        var backing = BackingPrivateKey(imported);
        await store.ImportAsync("alias", imported);

        (await store.DeleteAsync("alias")).Should().BeTrue();

        backing.Should().OnlyContain(b => b == 0, "DeleteAsync must zeroize, not merely unlist, the key");
        imported.Invoking(p => p.PrivateKey).Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public async Task InMemoryKeyStore_Dispose_DestroysAllKeys_AndFurtherOpsThrow()
    {
        var store = new InMemoryKeyStore(KeyGenerator, CryptoProvider);
        var imported = KeyGenerator.Generate(KeyType.Ed25519);
        var backing = BackingPrivateKey(imported);
        await store.ImportAsync("a", imported);
        await store.GenerateAsync("b", KeyType.P256);

        store.Dispose();

        backing.Should().OnlyContain(b => b == 0);
        await store.Invoking(s => s.SignAsync("a", new byte[] { 1 })).Should().ThrowAsync<ObjectDisposedException>();
        await store.Invoking(s => s.GenerateAsync("c", KeyType.Ed25519)).Should().ThrowAsync<ObjectDisposedException>();
        await store.Invoking(s => s.ListAsync()).Should().ThrowAsync<ObjectDisposedException>();
        await store.Invoking(s => s.DeleteAsync("a")).Should().ThrowAsync<ObjectDisposedException>();
        store.Invoking(s => s.Dispose()).Should().NotThrow("Dispose is idempotent");
    }

    [Fact]
    public async Task InMemoryKeyStore_DuplicateGenerate_DisposesTheOrphanPair_AndKeepsOriginal()
    {
        using var store = new InMemoryKeyStore(KeyGenerator, CryptoProvider);
        await store.GenerateAsync("alias", KeyType.Ed25519);

        await store.Invoking(s => s.GenerateAsync("alias", KeyType.Ed25519))
            .Should().ThrowAsync<InvalidOperationException>();

        // The original key must still be fully usable.
        var data = "still works"u8.ToArray();
        var signature = await store.SignAsync("alias", data);
        var info = await store.GetInfoAsync("alias");
        CryptoProvider.Verify(info!.KeyType, info.PublicKey, data, signature).Should().BeTrue();
    }

    [Fact]
    public async Task InMemoryKeyStore_SignAndDerive_DoNotDisturbTheStoredKey()
    {
        using var store = new InMemoryKeyStore(KeyGenerator, CryptoProvider);
        await store.GenerateAsync("sig", KeyType.Ed25519);
        await store.GenerateAsync("ecdh", KeyType.X25519);
        var peer = KeyGenerator.Generate(KeyType.X25519);

        // Repeated borrows must keep producing valid results (the borrow must not wipe the key).
        var data = "data"u8.ToArray();
        var info = await store.GetInfoAsync("sig");
        for (var i = 0; i < 3; i++)
        {
            var signature = await store.SignAsync("sig", data);
            CryptoProvider.Verify(info!.KeyType, info.PublicKey, data, signature).Should().BeTrue();
        }

        var z1 = await store.DeriveSharedSecretAsync("ecdh", peer.PublicKey);
        var z2 = await store.DeriveSharedSecretAsync("ecdh", peer.PublicKey);
        z1.Should().Equal(z2);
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
