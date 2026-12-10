using System.Collections;
using System.Reflection;
using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Regression tests for the defects the issue #26 adversarial pass and NFR-3 sweep found. Each
/// one fails if its guard is reverted, so this file is the record of what was actually wrong
/// rather than a restatement of what the code does.
/// </summary>
public class CapableKeyStoreHardeningTests
{
    private static readonly byte[] Payload = "payload"u8.ToArray();

    // ---------------------------------------------------------- output really speaks for the key

    [Fact]
    public async Task ASignatureMadeUnderADifferentKey_IsRejected()
    {
        // Length is not identity. A provider is an arbitrary injected implementation, and a
        // length-only check accepts a perfectly well-formed signature made under another key.
        using var attacker = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P256);
        var crypto = new HostileCryptoProvider
        {
            SignReturns = () => attacker.WithPrivateKey(privateKey =>
                CapableStoreTestSupport.CryptoProvider.Sign(
                    KeyType.P256, privateKey, Payload, EcdsaSignatureFormat.IeeeP1363)),
        };

        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    public async Task AWellFormedButMeaninglessDerSignature_IsRejected()
    {
        // DER is variable-width, so a length check cannot catch anything here — only verifying
        // against the advertised key can.
        var crypto = new HostileCryptoProvider { SignReturns = () => [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01] };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256Der, Payload));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    public async Task AProviderThatAlsoLiesInVerify_CannotBlessItsOwnForgery()
    {
        // The output check runs through a private DefaultCryptoProvider, not the injected one,
        // so a provider cannot both forge a signature and certify it.
        var crypto = new AlwaysAgreeableProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Ed25519, Payload));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [Trait("Category", "NativeFFI")]
    public async Task WrongLengthStoredBbsKey_IsUnavailableBeforeCallingProvider(int length)
    {
        using var backend = new InMemoryKeyStoreBackend();
        var provider = new HostileBbsProvider();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: provider);
        using var valid = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        var info = await store.ImportAsync("issuer", new KeyPair
        {
            KeyType = valid.KeyType, PublicKey = valid.PublicKey, PrivateKey = new byte[length],
        });
        var request = new KeyBbsSignRequest(info.Alias, info.InstanceId!.Value,
            KeyStoreAlgorithms.BbsBls12381Sha256, [], ReadOnlyMemory<byte>.Empty);

        var act = () => store.SignBbsAsync(request);
        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("privateKey");
        provider.SignCalls.Should().Be(0);
    }

    [Theory]
    [InlineData(KeyType.X25519, "X25519 is a key agreement algorithm, not a signing algorithm.")]
    [InlineData((KeyType)8, "Unsupported key type for signing: 8")]
    public async Task MalformedSigningPair_PreservesUnsupportedAlgorithmDiagnostic(KeyType keyType, string message)
    {
        using var pair = new KeyPair { KeyType = keyType, PrivateKey = [1], PublicKey = [2] };
        using var signer = new KeyPairSigner(pair, CapableStoreTestSupport.CryptoProvider, ownsKeyPair: false);
        var sign = () => signer.SignAsync(Payload);
        var actual = (await sign.Should().ThrowExactlyAsync<ArgumentException>()).Which;
        actual.ParamName.Should().BeNull();
        actual.Message.Should().Be(message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MalformedEd25519Pair_LegacyAgreementRejectsKeyType(bool capable)
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var legacy = new InMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
        using var capableStore = CapableStoreTestSupport.NewStore(backend, "ns");
        IKeyStore store = capable ? capableStore : legacy;
        await store.ImportAsync("k", new KeyPair { KeyType = KeyType.Ed25519, PrivateKey = [1], PublicKey = [2] });
        var agree = () => store.DeriveSharedSecretAsync("k", Payload);
        (await agree.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("keyType");
    }

    [Fact]
    public async Task CustomProvider_DoesNotReceiveAnExpandedEd25519Key()
    {
        using var generated = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var pair = new KeyPair
        {
            KeyType = KeyType.Ed25519, PublicKey = generated.PublicKey, PrivateKey = new byte[64],
        };
        var provider = new HostileCryptoProvider { SignReturns = () => new byte[64] };
        using var signer = new KeyPairSigner(pair, provider, ownsKeyPair: false);
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", provider);
        var info = await store.ImportAsync("k", pair);

        var direct = () => signer.SignAsync(Payload);
        var byRequest = () => store.SignAsync(new KeySignRequest("k", info.InstanceId!.Value,
            KeyStoreAlgorithms.Ed25519, Payload));

        (await direct.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("privateKey");
        var thrown = (await byRequest.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("privateKey");

        var legacy = () => store.SignAsync("k", Payload);
        await legacy.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("privateKey");
        provider.SignCalls.Should().Be(0);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task InjectedCryptoProvider_ReceivesIndependentKey(bool sign, bool useRequest)
    {
        using var backend = new InMemoryKeyStoreBackend();
        var provider = new HostileCryptoProvider();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", provider);
        var type = sign ? KeyType.Ed25519 : KeyType.X25519;
        var (alias, id) = await store.SeedAsync("k", type);
        var pair = backend.Keys[("ns", alias)].KeyPair;
        var field = typeof(KeyPair).GetField("_privateKey", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var stored = (byte[])field.GetValue(pair)!;
        bool? overlaps = null;
        provider.ObserveKey = key => overlaps = key.Overlaps(stored);

        if (sign && useRequest)
            await store.SignAsync(new KeySignRequest(alias, id, KeyStoreAlgorithms.Ed25519, Payload));
        else if (sign)
            await store.SignAsync(alias, Payload);
        else
        {
            using var peer = CapableStoreTestSupport.KeyGenerator.Generate(type);
            if (useRequest)
                await store.DeriveSharedSecretAsync(new KeyAgreementRequest(alias, id,
                    KeyStoreAlgorithms.EcdhX25519, peer.PublicKey));
            else
                await store.DeriveSharedSecretAsync(alias, peer.PublicKey);
        }

        overlaps.Should().BeFalse();
    }

    [Theory]
    [InlineData("store sign")]
    [InlineData("store signer")]
    [InlineData("store agreement")]
    [InlineData("pair signer")]
    public async Task SimpleProviderPaths_ReceiveIndependentKeys(string path)
    {
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P384);
        var field = typeof(KeyPair).GetField("_privateKey", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var stored = (byte[])field.GetValue(pair)!;
        bool? overlaps = null;
        var provider = new HostileCryptoProvider { ObserveKey = key => overlaps = key.Overlaps(stored) };
        using var store = new InMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, provider);
        await store.ImportAsync("k", pair);

        switch (path)
        {
            case "store sign":
                await store.SignAsync("k", Payload);
                break;
            case "store signer":
                var aliasSigner = await store.CreateSignerAsync("k");
                await aliasSigner.SignAsync(Payload);
                break;
            case "store agreement":
                using (var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P384))
                    await store.DeriveSharedSecretAsync("k", peer.PublicKey);
                break;
            case "pair signer":
                using (var signer = new KeyPairSigner(pair, provider, ownsKeyPair: false))
                    await signer.SignAsync(Payload);
                break;
        }

        overlaps.Should().BeFalse();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Trait("Category", "NativeFFI")]
    public async Task BbsProvider_BorrowsAnIndependentKey(bool throwOnFirstCall)
    {
        using var backend = new InMemoryKeyStoreBackend();
        var provider = new HostileBbsProvider();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: provider);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var pair = backend.Keys[("ns", alias)].KeyPair;
        var field = typeof(KeyPair).GetField("_privateKey", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var stored = (byte[])field.GetValue(pair)!;
        bool? overlaps = null;
        provider.ObserveKey = key =>
        {
            overlaps = key.Overlaps(stored);
            if (throwOnFirstCall)
                throw new InvalidOperationException("provider failed");
        };
        var request = new KeyBbsSignRequest(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
            [new ReadOnlyMemory<byte>(Payload)], ReadOnlyMemory<byte>.Empty);
        if (throwOnFirstCall)
            await FluentActions.Awaiting(() => store.SignBbsAsync(request)).Should().ThrowAsync<KeyStoreException>();
        else
            await store.SignBbsAsync(request);

        overlaps.Should().BeFalse("the provider must receive its own span");
        provider.ObserveKey = null;
        await store.SignBbsAsync(request);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AWellFormedButMeaninglessBbsSignature_IsRejected()
    {
        using var backend = new InMemoryKeyStoreBackend();
        var bbs = new HostileBbsProvider { SignReturns = () => Enumerable.Repeat((byte)0xAB, 80).ToArray() };
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
            [new ReadOnlyMemory<byte>("m"u8.ToArray())], ReadOnlyMemory<byte>.Empty));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task ABbsProviderThatLiesInBothSignAndVerify_CannotBlessItsOwnForgery()
    {
        // PR #27 review: the earlier regression's fake lied only in Sign and delegated Verify to
        // the real provider — which is exactly the check a fully hostile provider defeats. The
        // BBS output check must run through a verifier independent of the producing provider,
        // mirroring what the ECDSA path already does.
        var bbs = new HostileBbsProvider
        {
            SignReturns = () => Enumerable.Repeat((byte)0xAB, 80).ToArray(),
            VerifyReturns = () => true,
        };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
            [new ReadOnlyMemory<byte>("m"u8.ToArray())], ReadOnlyMemory<byte>.Empty));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task ABbsProviderCannotRewriteThePayloadUsedByTheIndependentVerifier()
    {
        var bbs = new HostileBbsProvider
        {
            BeforeSign = messages => messages[0][0] = 0xEE,
        };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var callerMessage = new byte[] { 0x07, 0x08, 0x09 };

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
            [new ReadOnlyMemory<byte>(callerMessage)], ReadOnlyMemory<byte>.Empty));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
        // The provider must receive neither the caller's buffer nor the verifier's snapshot.
        callerMessage.Should().Equal(0x07, 0x08, 0x09);
    }

    [Fact]
    public async Task BbsIsAdvertisedOnlyWhenAnIndependentVerifierIsAvailable()
    {
        // A producer reporting itself available is insufficient: in the no-native leg the only
        // in-repo verifier is absent, so asking this same producer to Verify would let it certify
        // its own fabricated output. This test deliberately runs on both legs.
        var bbs = new HostileBbsProvider
        {
            SignReturns = () => Enumerable.Repeat((byte)0xAB, 80).ToArray(),
            VerifyReturns = () => true,
        };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var advertised = (await store.GetCapabilitiesAsync()).Capabilities
            .Any(c => c.Operation == KeyStoreOperation.BbsSign);

        advertised.Should().Be(CapableStoreTestSupport.BbsProvider.IsAvailable,
            "the reference store may advertise BBS only when its independent verifier is loadable");

        if (!CapableStoreTestSupport.BbsProvider.IsAvailable)
        {
            var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
                alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
                [new ReadOnlyMemory<byte>("m"u8.ToArray())], ReadOnlyMemory<byte>.Empty));

            (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error
                .Should().Be(KeyStoreError.Unsupported);
            bbs.SignCalls.Should().Be(0);
            bbs.VerifyCalls.Should().Be(0);
        }
    }

    [Fact]
    public async Task AnImportWhoseGeneratorFailsWithABackendError_SurfacesAsUnavailable()
    {
        // PR #27 review: only ArgumentException from FromPrivateKey was mapped, so a generator
        // failing with a backend/platform type escaped raw — after the material was consumed —
        // contradicting "no backend exception type escapes a capable-store member".
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), new BackendFailingGenerator(),
            CapableStoreTestSupport.CryptoProvider);

        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(pair);

        var act = () => store.ImportAsync(new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<DllNotFoundException>();
        (await store.ListAsync()).Should().BeEmpty("a failed ingestion must not commit a key");
        material.IsConsumed.Should().BeTrue("the store saw the secret, so the transfer is spent");
    }

    /// <summary>The two ways to generate a key in the capable store.</summary>
    public enum GenerateOverload
    {
        /// <summary><see cref="CapableInMemoryKeyStore.GenerateAsync(KeyGenerateRequest, CancellationToken)"/>.</summary>
        Request,

        /// <summary>The inherited <see cref="IKeyStore.GenerateAsync(string, KeyType, CancellationToken)"/>.</summary>
        Legacy,
    }

    public static TheoryData<GenerateOverload> BothGenerateOverloads() => new(Enum.GetValues<GenerateOverload>());

    private static Task GenerateThrough(CapableInMemoryKeyStore store, GenerateOverload overload, string alias) =>
        overload == GenerateOverload.Request
            ? store.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), alias, KeyType.Ed25519))
            : store.GenerateAsync(alias, KeyType.Ed25519);

    [Theory]
    [MemberData(nameof(BothGenerateOverloads))]
    public async Task GeneratorOriginatedExceptionTypes_AreUnavailableOnGenerate(GenerateOverload overload)
    {
        // Issue #39: the legacy overload let each of these escape raw. The generator receives a
        // validated enum and no token, so none of them can be the caller's fault: not the
        // disposal, not the cancellation, not the argument fault, and not a KeyStoreException the
        // generator raised itself, whose retry hint must not pass through as the store's.
        Exception[] failures =
        [
            new DllNotFoundException("the HSM driver is missing"),
            new ObjectDisposedException("vendorSession"),
            new OperationCanceledException("fabricated cancellation"),
            new ArgumentException("invalid vendor configuration", "configuration"),
            new KeyStoreException(KeyStoreError.Throttled, "vendor rate limit", TimeSpan.FromHours(6), null),
        ];

        foreach (var failure in failures)
        {
            using var backend = new InMemoryKeyStoreBackend();
            using var store = new CapableInMemoryKeyStore(
                backend, new KeyStoreNamespaceId("ns"), new ConfigurableFailingGenerator(failure),
                CapableStoreTestSupport.CryptoProvider);

            var act = () => GenerateThrough(store, overload, "k");

            var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
            thrown.Error.Should().Be(KeyStoreError.Unavailable, $"a generator's {failure.GetType().Name} is a backend failure");
            thrown.InnerException.Should().BeSameAs(failure);
            thrown.RetryAfter.Should().BeNull("the store adds no retry hint and does not pass the generator's on");
            (await store.ListAsync()).Should().BeEmpty();
        }
    }

    [Fact]
    public async Task GeneratorOriginatedExceptionTypes_AreUnavailableOnImport()
    {
        Exception[] failures =
        [
            new ObjectDisposedException("vendorSession"),
            new OperationCanceledException("fabricated cancellation"),
            new ArgumentException("invalid vendor configuration", "configuration"),
        ];

        foreach (var failure in failures)
        {
            using var backend = new InMemoryKeyStoreBackend();
            using var store = new CapableInMemoryKeyStore(
                backend, new KeyStoreNamespaceId("ns"), new ConfigurableFailingGenerator(failure),
                CapableStoreTestSupport.CryptoProvider);
            using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
            var material = TransferableKeyMaterial.FromKeyPair(pair);

            var act = () => store.ImportAsync(
                new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

            var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
            thrown.Error.Should().Be(KeyStoreError.Unavailable);
            thrown.InnerException.Should().BeSameAs(failure);
            material.IsConsumed.Should().BeTrue("the generator saw the secret before failing");
            (await store.ListAsync()).Should().BeEmpty();
        }
    }

    [Fact]
    public async Task AGeneratorPrivateKeyRejection_RemainsARequestArgumentFault()
    {
        var rejection = new ArgumentException("invalid private scalar", "privateKey");
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), new ConfigurableFailingGenerator(rejection),
            CapableStoreTestSupport.CryptoProvider);
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(pair);

        var act = () => store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        (await act.Should().ThrowAsync<ArgumentException>()).Which.ParamName.Should().Be("request");
        material.IsConsumed.Should().BeTrue();
        (await store.ListAsync()).Should().BeEmpty();
    }

    public static TheoryData<InvalidGeneratorOutput, GenerateOverload> InvalidOutputsOnBothOverloads()
    {
        var data = new TheoryData<InvalidGeneratorOutput, GenerateOverload>();
        foreach (var output in Enum.GetValues<InvalidGeneratorOutput>())
        {
            foreach (var overload in Enum.GetValues<GenerateOverload>())
                data.Add(output, overload);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(InvalidOutputsOnBothOverloads))]
    public async Task InvalidGeneratorOutputs_AreUnavailableOnGenerate(InvalidGeneratorOutput output, GenerateOverload overload)
    {
        // Issue #39: the legacy overload stored whatever the generator returned.
        var generator = new InvalidOutputGenerator(output);
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copies.Record,
        };

        var act = () => GenerateThrough(store, overload, "k");

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        switch (output)
        {
            case InvalidGeneratorOutput.Null:
                // The store's own null check, not a NullReferenceException from validating null.
                thrown.InnerException.Should().BeOfType<InvalidOperationException>()
                    .Which.Message.Should().Contain("returned null");
                break;
            case InvalidGeneratorOutput.WrongKeyType:
                thrown.InnerException.Should().BeOfType<InvalidOperationException>();
                break;
            case InvalidGeneratorOutput.Disposed:
                thrown.InnerException.Should().BeOfType<ObjectDisposedException>();
                break;
            default:
                thrown.InnerException.Should().NotBeNull();
                break;
        }

        (await store.ListAsync()).Should().BeEmpty();
        (await store.GetInfoAsync("k")).Should().BeNull("a rejected pair is not stored");
        if (output == InvalidGeneratorOutput.Null)
        {
            generator.Returned.Should().BeNull();
            copies.Copies.Should().BeEmpty("there was nothing to copy");
        }
        else if (output == InvalidGeneratorOutput.Disposed)
        {
            // A disposed pair cannot be borrowed, so the store never made a copy. (Its wipe
            // assertion would be vacuous: the generator handed it over already disposed.)
            copies.Copies.Should().BeEmpty("a disposed pair cannot be copied");
        }
        else
        {
            CapableStoreTestSupport.ShouldBeWiped(generator.Returned!, "the store wipes the generator's instance");
            copies.Copies.Should().ContainSingle("the store copies the pair before it validates it");
            CapableStoreTestSupport.ShouldBeWiped(copies.Copies[0], "the store wipes the copy it rejects");
        }
    }

    [Theory]
    [InlineData(InvalidGeneratorOutput.Null)]
    [InlineData(InvalidGeneratorOutput.WrongKeyType)]
    [InlineData(InvalidGeneratorOutput.Disposed)]
    [InlineData(InvalidGeneratorOutput.MalformedSameType)]
    public async Task InvalidGeneratorOutputs_AreUnavailableOnImport(InvalidGeneratorOutput output)
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), new InvalidOutputGenerator(output),
            CapableStoreTestSupport.CryptoProvider);
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(pair);

        var act = () => store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeAssignableTo<Exception>();
        material.IsConsumed.Should().BeTrue();
        (await store.ListAsync()).Should().BeEmpty();
    }

    [Theory]
    [MemberData(nameof(BothGenerateOverloads))]
    public async Task AGeneratedPairWithMismatchedPublicAndPrivateHalves_IsRejectedBeforeCommit(GenerateOverload overload)
    {
        var generator = new MismatchedPairGenerator();
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copies.Record,
        };

        var act = () => GenerateThrough(store, overload, "k");

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<InvalidOperationException>();
        (await store.ListAsync()).Should().BeEmpty();
        (await store.GetInfoAsync("k")).Should().BeNull("a rejected pair is not stored");
        CapableStoreTestSupport.ShouldBeWiped(generator.Returned!, "the store wipes the generator's instance");
        copies.Copies.Should().ContainSingle("the store copies the pair before it validates it");
        CapableStoreTestSupport.ShouldBeWiped(copies.Copies[0], "the store wipes the copy it rejects");
    }

    [Fact]
    public async Task AnImportedPairWithMismatchedPublicAndPrivateHalves_IsRejectedBeforeCommit()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), new MismatchedPairGenerator(),
            CapableStoreTestSupport.CryptoProvider);
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(source);

        var act = () => store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<InvalidOperationException>();
        material.IsConsumed.Should().BeTrue();
        (await store.ListAsync()).Should().BeEmpty();
    }

    [Fact]
    public void WithExpressions_CannotProduceAnInconsistentOperationAlgorithmPair()
    {
        // PR #27 review: per-field init validation misses the cross-field invariant — mutating
        // Operation alone kept an algorithm on a Generate capability. Every publicly
        // constructible state must satisfy "algorithm present iff the operation selects one".
        var signing = new KeyStoreCapability(KeyType.P256, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es256P1363, 1024);
        var generate = new KeyStoreCapability(KeyType.P256, KeyStoreOperation.Generate, null, 512);

        FluentActions.Invoking(() => signing with { Operation = KeyStoreOperation.Generate })
            .Should().Throw<ArgumentException>("Generate selects no algorithm, and this one still carries es256-p1363");
        FluentActions.Invoking(() => signing with { Operation = KeyStoreOperation.Import })
            .Should().Throw<ArgumentException>();
        FluentActions.Invoking(() => generate with { Operation = KeyStoreOperation.Sign })
            .Should().Throw<ArgumentException>("Sign requires an algorithm, and this one has none");

        // Same-family transitions keep the invariant and must keep working.
        FluentActions.Invoking(() => signing with { Operation = KeyStoreOperation.KeyAgreement }).Should().NotThrow();
        FluentActions.Invoking(() => generate with { Operation = KeyStoreOperation.Import }).Should().NotThrow();
    }

    [Theory]
    [InlineData(int.MaxValue)]
    [InlineData(-5)]
    [InlineData(-1)]            // issue #33: zero is valid now, so -1 is the boundary of this guard
    [InlineData(int.MinValue)]
    public async Task AMessageListReportingAnAbsurdCount_IsRejectedBeforeAnyAllocation(int reportedCount)
    {
        // PR #27 review: the snapshot allocated new byte[count][] straight from the untrusted
        // Count. int.MaxValue produced OutOfMemoryException before any bound was consulted —
        // MaxInputBytes cannot help, because a count of zero-byte messages stays "within" it.
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
            new CountLyingMessages(reportedCount), ReadOnlyMemory<byte>.Empty));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        bbs.SignCalls.Should().Be(0);
    }

    [Fact]
    public async Task AMessageListWithAnUnreadableCount_IsARequestArgumentFault()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
            new UnreadableCountMessages(), ReadOnlyMemory<byte>.Empty));

        var thrown = (await act.Should().ThrowAsync<ArgumentException>()).Which;
        thrown.ParamName.Should().Be("request");
        thrown.InnerException.Should().BeOfType<ObjectDisposedException>();
    }

    [Fact]
    public async Task TheMessageCountBound_IsInclusive()
    {
        // No BBS provider is intentional: reaching Unsupported proves the exact maximum passed
        // count validation on both native-present and no-native test legs.
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var exact = Enumerable.Repeat(ReadOnlyMemory<byte>.Empty,
            CapableInMemoryKeyStore.MaxBbsMessageCount).ToList();

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, exact, ReadOnlyMemory<byte>.Empty));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task BbsStopsReadingMessagesAsSoonAsTheByteBoundIsCrossed()
    {
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var messages = new BoundCrossingMessages(
            count: CapableInMemoryKeyStore.MaxBbsMessageCount,
            messageBytes: (CapableInMemoryKeyStore.MaxBbsInputBytes / 4) + 1);

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, messages, ReadOnlyMemory<byte>.Empty));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        messages.ReadCount.Should().Be(4, "the fourth message crosses the bound; later elements must not be read");
        bbs.SignCalls.Should().Be(0);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AnOversizedBbsHeader_IsRejectedBeforeAnyMessageIsRead()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: new HostileBbsProvider());
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);
        var messages = new BoundCrossingMessages(count: 1, messageBytes: 1);

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, messages,
            new byte[CapableInMemoryKeyStore.MaxBbsInputBytes + 1]));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        messages.ReadCount.Should().Be(0);
    }

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AMessageListThatCannotHonorItsCount_IsARequestArgumentFault()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: new HostileBbsProvider());
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
            new MissingIndexedMessage(), ReadOnlyMemory<byte>.Empty));

        var thrown = (await act.Should().ThrowAsync<ArgumentException>()).Which;
        thrown.ParamName.Should().Be("request");
        thrown.InnerException.Should().BeOfType<IndexOutOfRangeException>();
    }

    [Fact]
    public async Task AReentrantKeyGenerator_IsRefusedOnTheLegacyGeneratePathToo()
    {
        // PR #27 LGTM note 2: the legacy overload generated the key before entering the
        // operation scope, so a reentrant generator was caught on one path but not the other.
        // Issue #39: the refusal is raised inside the generator, so it is a generator failure, and
        // the legacy overload now reports it as the request overload does.
        using var backend = new InMemoryKeyStoreBackend();
        using var nestedPair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var nestedReturned = false;
        CapableInMemoryKeyStore store = null!;
        using var _ = store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"),
            new ReentrantKeyGenerator(() =>
            {
                // A mutation, so a nested call that got through would leave a trace.
                store.ImportAsync("nested", nestedPair).GetAwaiter().GetResult();
                nestedReturned = true;
            }),
            CapableStoreTestSupport.CryptoProvider);

        var act = () => store.GenerateAsync("k", KeyType.Ed25519);

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<InvalidOperationException>()
            .Which.Message.Should().Contain("re-entered");
        nestedReturned.Should().BeFalse("the nested call was refused");
        (await store.ListAsync()).Should().BeEmpty("neither the generated key nor the nested import was stored");
        nestedPair.Invoking(p => p.PublicKey).Should().NotThrow("a refused import leaves the caller's pair alone");
    }

    public static TheoryData<string> LegacyGenerateCallerFaults() => new(
        "null alias", "empty alias", "control-character alias", "undefined key type", "disposed store", "cancelled token");

    [Theory]
    [MemberData(nameof(LegacyGenerateCallerFaults))]
    public async Task LegacyGenerate_CallerFaults_AreReportedAheadOfAFailingGenerator(string fault)
    {
        // Issue #39: wrapping generator failures must not absorb the caller's own faults. Each is
        // reported as before, and before the generator runs, so a generator that would fail is
        // never reached.
        var generator = new ConfigurableFailingGenerator(new DllNotFoundException("the HSM driver is missing"));
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider);
        using var cts = new CancellationTokenSource();
        if (fault == "disposed store")
            store.Dispose();
        if (fault == "cancelled token")
            cts.Cancel();

        (Func<Task> Act, Type Expected, string? ParamName) call = fault switch
        {
            "null alias" => (Generate(null!, KeyType.Ed25519), typeof(ArgumentNullException), "alias"),
            "empty alias" => (Generate(string.Empty, KeyType.Ed25519), typeof(ArgumentException), "alias"),
            "control-character alias" => (Generate("a\nb", KeyType.Ed25519), typeof(ArgumentException), "alias"),
            "undefined key type" => (Generate("k", (KeyType)999), typeof(ArgumentException), "keyType"),
            "disposed store" => (Generate("k", KeyType.Ed25519), typeof(ObjectDisposedException), (string?)null),
            "cancelled token" => (Generate("k", KeyType.Ed25519), typeof(OperationCanceledException), (string?)null),
            _ => throw new ArgumentOutOfRangeException(nameof(fault), fault, "Not a caller fault this test makes."),
        };

        var thrown = (await call.Act.Should().ThrowAsync<Exception>()).Which;
        thrown.Should().BeOfType(call.Expected).And.NotBeAssignableTo<KeyStoreException>();
        if (call.ParamName is not null)
            ((ArgumentException)thrown).ParamName.Should().Be(call.ParamName);
        if (thrown is OperationCanceledException cancelled)
            cancelled.CancellationToken.Should().Be(cts.Token);
        generator.GenerateCalls.Should().Be(0, "the caller's fault is found before the generator runs");

        Func<Task> Generate(string alias, KeyType keyType) => () => store.GenerateAsync(alias, keyType, cts.Token);
    }

    [Fact]
    public async Task LegacyGenerate_DuplicateAlias_WipesTheKeyItGenerated_AndKeepsTheExistingKey()
    {
        var generator = new CountingKeyGenerator();
        var copies = new CopyRecorder();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider)
        {
            OwnedCopyCreated = copies.Record,
        };
        var original = await store.GenerateAsync("k", KeyType.Ed25519);

        var act = () => store.GenerateAsync("k", KeyType.Ed25519);

        await act.Should().ThrowExactlyAsync<InvalidOperationException>("a duplicate alias is the caller's fault");
        generator.Returned.Should().HaveCount(2, "the key is generated before the duplicate alias is found");
        copies.Copies.Should().HaveCount(2, "the store copies each generated pair before the lock");
        CapableStoreTestSupport.ShouldBeWiped(copies.Copies[1], "a copy the store did not keep is wiped");
        backend.Keys[("ns", "k")].KeyPair.Should().BeSameAs(copies.Copies[0], "the alias still holds the first copy");

        var current = await store.GetInfoAsync("k");
        current!.PublicKey.Should().Equal(original.PublicKey, "the alias still holds its original key");
        current.InstanceId.Should().Be(original.InstanceId);
        var signature = await store.SignAsync("k", Payload);
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, original.PublicKey, Payload, signature)
            .Should().BeTrue("the original key still signs");
    }

    [Fact]
    public async Task RequestGenerate_WhenTheTimeProviderThrows_WipesTheKeyItGenerated_AndStoresNothing()
    {
        // Issue #39 (F7): the receipt timestamp is read after the pair is validated and before it
        // is stored, so a failing clock used to orphan the pair unwiped.
        var generator = new CountingKeyGenerator();
        var copies = new CopyRecorder();
        var clock = new ThrowingTimeProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider,
            bbsProvider: null, timeProvider: clock)
        {
            OwnedCopyCreated = copies.Record,
        };
        var operationId = CapableStoreTestSupport.NewOperationId();

        var act = () => store.GenerateAsync(new KeyGenerateRequest(operationId, "k", KeyType.Ed25519));

        // Only that it throws. Which exception a failing clock surfaces as is a separate
        // follow-up, so the type is deliberately not pinned here.
        await act.Should().ThrowAsync<Exception>();
        clock.Calls.Should().Be(1, "the call got as far as reading the clock");
        generator.Returned.Should().ContainSingle("the store generated exactly one key");
        copies.Copies.Should().ContainSingle("the store made exactly one copy of it");
        CapableStoreTestSupport.ShouldBeWiped(copies.Copies[0], "a copy the store did not keep is wiped");

        using var observer = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"),
            CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
        (await observer.ListAsync()).Should().BeEmpty("the failed call stored nothing");
        (await observer.GetMutationOutcomeAsync(KeyMutationKind.Generate, operationId))
            .Should().BeNull("the failed call left no receipt");
    }

    [Fact]
    public async Task RequestImport_WhenTheTimeProviderThrows_WipesTheDerivedKey_AndStoresNothing()
    {
        // Issue #39 (F7): the same gap on import, for the pair derived from the material.
        var generator = new CountingKeyGenerator();
        var copies = new CopyRecorder();
        var clock = new ThrowingTimeProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), generator, CapableStoreTestSupport.CryptoProvider,
            bbsProvider: null, timeProvider: clock)
        {
            OwnedCopyCreated = copies.Record,
        };
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var material = TransferableKeyMaterial.FromKeyPair(source);
        var operationId = CapableStoreTestSupport.NewOperationId();

        var act = () => store.ImportAsync(new KeyImportRequest(operationId, "k", material));

        // As above: the exception type is not pinned.
        await act.Should().ThrowAsync<Exception>();
        clock.Calls.Should().Be(1, "the call got as far as reading the clock");
        material.IsConsumed.Should().BeTrue("the store accepted and read the material before the clock failed");
        generator.Returned.Should().ContainSingle("the store derived exactly one pair from the material");
        copies.Copies.Should().ContainSingle("the store made exactly one copy of it");
        CapableStoreTestSupport.ShouldBeWiped(copies.Copies[0], "a copy the store did not keep is wiped");

        using var observer = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"),
            CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider);
        (await observer.ListAsync()).Should().BeEmpty("the failed call stored nothing");
        (await observer.GetMutationOutcomeAsync(KeyMutationKind.Import, operationId))
            .Should().BeNull("the failed call left no receipt");
    }

    private sealed class BackendFailingGenerator : IKeyGenerator
    {
        public KeyPair Generate(KeyType keyType) => throw new DllNotFoundException("the HSM driver is missing");

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
            => throw new DllNotFoundException("the HSM driver is missing");

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => throw new DllNotFoundException("the HSM driver is missing");

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair)
            => throw new DllNotFoundException("the HSM driver is missing");

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => throw new DllNotFoundException("the HSM driver is missing");
    }

    private sealed class ConfigurableFailingGenerator(Exception failure) : IKeyGenerator
    {
        internal int GenerateCalls { get; private set; }

        public KeyPair Generate(KeyType keyType)
        {
            GenerateCalls++;
            throw failure;
        }

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey) => throw failure;

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey) => throw failure;

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair) => throw failure;

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => throw failure;
    }

    public enum InvalidGeneratorOutput
    {
        Null,
        WrongKeyType,
        Disposed,
        MalformedSameType,
    }

    private sealed class InvalidOutputGenerator(InvalidGeneratorOutput output) : IKeyGenerator
    {
        /// <summary>The last pair this generator returned, so a test can check it was wiped.</summary>
        internal KeyPair? Returned { get; private set; }

        public KeyPair Generate(KeyType keyType) => Returned = InvalidPair();

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey) => Returned = InvalidPair();

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => throw new NotSupportedException();

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair) => throw new NotSupportedException();

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => throw new NotSupportedException();

        private KeyPair InvalidPair()
        {
            if (output == InvalidGeneratorOutput.Null)
                return null!;

            if (output == InvalidGeneratorOutput.MalformedSameType)
                return new KeyPair
                {
                    KeyType = KeyType.Ed25519,
                    PublicKey = new byte[32],
                    PrivateKey = [0x01],
                };

            var pair = CapableStoreTestSupport.KeyGenerator.Generate(
                output == InvalidGeneratorOutput.WrongKeyType ? KeyType.P256 : KeyType.Ed25519);
            if (output == InvalidGeneratorOutput.Disposed)
                pair.Dispose();

            return pair;
        }
    }

    private sealed class MismatchedPairGenerator : IKeyGenerator
    {
        /// <summary>The last pair this generator returned, so a test can check it was wiped.</summary>
        internal KeyPair? Returned { get; private set; }

        public KeyPair Generate(KeyType keyType)
        {
            using var publicSource = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
            using var privateSource = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
            return Returned = Combine(publicSource.PublicKey, privateSource);
        }

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
        {
            using var publicSource = CapableStoreTestSupport.KeyGenerator.FromPrivateKey(keyType, privateKey);
            using var privateSource = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
            return Returned = Combine(publicSource.PublicKey, privateSource);
        }

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => throw new NotSupportedException();

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair) => throw new NotSupportedException();

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => throw new NotSupportedException();

        private static KeyPair Combine(byte[] publicKey, KeyPair privateSource) =>
            privateSource.WithPrivateKey(privateKey =>
            {
                var privateCopy = privateKey.ToArray();
                try
                {
                    return new KeyPair
                    {
                        KeyType = privateSource.KeyType,
                        PublicKey = publicKey,
                        PrivateKey = privateCopy,
                    };
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(privateCopy);
                }
            });
    }

    private sealed class ReentrantKeyGenerator(Action reenter) : IKeyGenerator
    {
        public KeyPair Generate(KeyType keyType)
        {
            reenter();
            return CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        }

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
            => CapableStoreTestSupport.KeyGenerator.FromPrivateKey(keyType, privateKey);

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => CapableStoreTestSupport.KeyGenerator.FromPublicKey(keyType, publicKey);

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair)
            => CapableStoreTestSupport.KeyGenerator.DeriveX25519FromEd25519(ed25519KeyPair);

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => CapableStoreTestSupport.KeyGenerator.DeriveX25519PublicKeyFromEd25519(ed25519PublicKey);
    }

    /// <summary>A list that lies about its Count; touching any element would be the failure.</summary>
    private sealed class CountLyingMessages(int reportedCount) : IReadOnlyList<ReadOnlyMemory<byte>>
    {
        public int Count => reportedCount;

        public ReadOnlyMemory<byte> this[int index] => ReadOnlyMemory<byte>.Empty;

        public IEnumerator<ReadOnlyMemory<byte>> GetEnumerator()
        {
            yield break;
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private sealed class BoundCrossingMessages(int count, int messageBytes)
        : IReadOnlyList<ReadOnlyMemory<byte>>
    {
        public int Count => count;

        internal int ReadCount { get; private set; }

        public ReadOnlyMemory<byte> this[int index]
        {
            get
            {
                ReadCount++;
                return new byte[messageBytes];
            }
        }

        public IEnumerator<ReadOnlyMemory<byte>> GetEnumerator()
        {
            yield break;
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private sealed class MissingIndexedMessage : IReadOnlyList<ReadOnlyMemory<byte>>
    {
        public int Count => 1;

        public ReadOnlyMemory<byte> this[int index] => throw new IndexOutOfRangeException();

        public IEnumerator<ReadOnlyMemory<byte>> GetEnumerator()
        {
            yield break;
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private sealed class UnreadableCountMessages : IReadOnlyList<ReadOnlyMemory<byte>>
    {
        public int Count => throw new ObjectDisposedException(nameof(UnreadableCountMessages));

        public ReadOnlyMemory<byte> this[int index] => throw new IndexOutOfRangeException();

        public IEnumerator<ReadOnlyMemory<byte>> GetEnumerator()
        {
            yield break;
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    // ---------------------------------------------------------- the fingerprint must be lossless

    // Built in-body rather than passed through [InlineData]: xUnit's theory-data serialization
    // rewrites a lone surrogate into U+FFFD, which is exactly the collision under test.
    private static IEnumerable<string> IllFormedAliases() =>
    [
        "\ud800",       // lone high surrogate
        "\udc00",       // lone low surrogate
        "a\ud800b",     // embedded
        "\ud800\ud800", // high followed by high
    ];

    [Fact]
    public async Task AnIllFormedAlias_IsRejectedRatherThanEncodedToTheReplacementCharacter()
    {
        // Encoding.UTF8 uses replacement fallback, so every unpaired surrogate — and U+FFFD
        // itself — encodes to the same three bytes (verified: "\ud800" → EF BF BD). Left
        // unchecked, two different requests share one mutation fingerprint and the second
        // silently replays the first, handing back a success receipt naming an alias the caller
        // never asked for while nothing exists at the alias they did ask for.
        using var store = CapableStoreTestSupport.NewStore();

        foreach (var alias in IllFormedAliases())
        {
            var act = () => store.GenerateAsync(
                new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), alias, KeyType.Ed25519));

            await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        }

        (await store.ListAsync()).Should().BeEmpty();
    }

    [Fact]
    public async Task AWellFormedSurrogatePairAlias_KeepsWorking()
    {
        // The guard must reject ill-formed UTF-16, not astral-plane text.
        using var store = CapableStoreTestSupport.NewStore();

        var created = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "wallet-😀-café", KeyType.Ed25519));

        created.Info.Alias.Should().Be("wallet-😀-café");
    }

    [Fact]
    public async Task DistinctAliasesThatCollideUnderReplacementFallback_DoNotReplayEachOther()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var operationId = CapableStoreTestSupport.NewOperationId();

        await store.GenerateAsync(new KeyGenerateRequest(operationId, "�", KeyType.Ed25519));

        // U+FFFD is a legal alias and encodes to the same bytes a lone surrogate would.
        var act = () => store.GenerateAsync(new KeyGenerateRequest(operationId, "\ud800", KeyType.Ed25519));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        (await store.ListAsync()).Should().ContainSingle().Which.Should().Be("�");
    }

    [Fact]
    public void AnIllFormedIdentifier_IsRejectedAtConstruction()
    {
        FluentActions.Invoking(() => new KeyOperationId("\ud800")).Should().Throw<ArgumentException>();
        FluentActions.Invoking(() => new KeyInstanceId("\udc00")).Should().Throw<ArgumentException>();
        FluentActions.Invoking(() => new KeyStoreNamespaceId("ns\ud800")).Should().Throw<ArgumentException>();

        // A well-formed surrogate PAIR is ordinary text and must keep working.
        FluentActions.Invoking(() => new KeyOperationId("😀")).Should().NotThrow();
        FluentActions.Invoking(() => new KeyOperationId("café")).Should().NotThrow();
    }

    [Fact]
    public async Task AnIllFormedInstanceId_CannotReplayADeleteThatNamedADifferentKey()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, _) = await store.SeedAsync("k", KeyType.Ed25519);
        var operationId = CapableStoreTestSupport.NewOperationId();

        var act = () => store.DeleteAsync(new KeyDeleteRequest(operationId, alias, new KeyInstanceId("x") with { Value = "x" }));
        await act.Should().NotThrowAsync();

        FluentActions.Invoking(() => new KeyInstanceId("\ud800")).Should().Throw<ArgumentException>();
    }

    // ---------------------------------------------------------- the bound must cover what is signed

    [Fact]
    [Trait("Category", "NativeFFI")]
    public async Task AMessageListWhoseEnumeratorAndIndexerDisagree_CannotSignPastTheBound()
    {
        // Messages is a caller-supplied IReadOnlyList, so its two read paths need not agree.
        // Bounding one and signing the other lets a hostile list sign far past the advertised
        // maximum — and defeats the deliberate long-accumulator overflow guard the same way.
        var bbs = new HostileBbsProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("issuer", KeyType.Bls12381G2);

        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.Bls12381G2, KeyStoreOperation.BbsSign, KeyStoreAlgorithms.BbsBls12381Sha256)!;
        var messages = new ShapeShiftingMessages(
            enumerated: new byte[1],
            indexed: new byte[capability.MaxInputBytes + 1]);

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, messages, ReadOnlyMemory<byte>.Empty));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        bbs.SignCalls.Should().Be(0, "the bound must be measured on the bytes that would actually be signed");
    }

    // ---------------------------------------------------------- import must not publish a lie

    [Fact]
    public async Task ImportingAPublicKeyThatDoesNotBelongToThePrivateKey_IsRejected()
    {
        // StoredKeyInfo.PublicKey is the verification identity downstream DID/VC code publishes.
        // An unchecked import lets it be set to a key unrelated to the one that will sign.
        using var real = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var decoy = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);

        var forged = real.WithPrivateKey(privateKey =>
            TransferableKeyMaterial.FromRawKey(KeyType.Ed25519, decoy.PublicKey, privateKey));

        using var store = CapableStoreTestSupport.NewStore();
        var act = () => store.ImportAsync(new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "forged", forged));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        (await store.ListAsync()).Should().BeEmpty("nothing may be committed under a mismatched identity");
        forged.IsConsumed.Should().BeTrue("the store saw the secret, so the transfer is spent either way");
    }

    [Fact]
    public async Task AnHonestImportStillRoundTrips()
    {
        // The mismatch guard must not break the ordinary path.
        using var source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.P256);
        var publicKey = source.PublicKey;
        var material = TransferableKeyMaterial.FromKeyPair(source);

        using var store = CapableStoreTestSupport.NewStore();
        var imported = await store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material));

        imported.Info.PublicKey.Should().Equal(publicKey);

        var signature = await store.SignAsync(
            new KeySignRequest("k", imported.InstanceId, KeyStoreAlgorithms.Es256P1363, Payload));
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.P256, publicKey, Payload, signature, EcdsaSignatureFormat.IeeeP1363)
            .Should().BeTrue();
    }

    [Theory]
    [InlineData(KeyType.Ed25519, 32, 31)]
    [InlineData(KeyType.Ed25519, 31, 32)]
    [InlineData(KeyType.P256, 33, 1)]
    [InlineData(KeyType.P256, 1, 32)]
    [InlineData(KeyType.P384, 49, 32)]
    [InlineData(KeyType.Bls12381G2, 96, 48)]
    public void WrongLengthKeyMaterial_IsRejectedAtTheEntryPoint(KeyType keyType, int publicLength, int privateLength)
    {
        // NFR-3: a wrong-length raw key must surface as a parameter-named ArgumentException at
        // the entry point. Deferring it to first use means the material has already crossed the
        // custody boundary and had its metadata published as a real key.
        var act = () => TransferableKeyMaterial.FromRawKey(
            keyType, new byte[publicLength], Enumerable.Repeat((byte)7, privateLength).ToArray());

        act.Should().Throw<ArgumentException>();
    }

    // ---------------------------------------------------------- reentrancy

    [Fact]
    public async Task AProviderThatCallsBackIntoTheStore_IsRefusedRatherThanLetThroughTheLock()
    {
        // Monitor is reentrant, so without a guard a provider callback walks straight through
        // the backend lock. A nested delete then zeroizes the pinned buffer that the in-flight
        // KeyPair.WithPrivateKey borrow is still reading from, and the store returns a signature
        // for a key it has just destroyed.
        var crypto = new ReentrantCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        crypto.OnSign = () => store.DeleteAsync(alias).GetAwaiter().GetResult();

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<InvalidOperationException>();
        (await store.GetInfoAsync(alias, instanceId)).Should().NotBeNull("the nested delete must not have happened");
    }

    [Fact]
    public async Task SequentialOperationsAreUnaffectedByTheReentrancyGuard()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        for (var i = 0; i < 5; i++)
            (await store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload)))
                .Should().HaveCount(64);

        var signer = await store.CreateSignerAsync(alias);
        (await signer.SignAsync(Payload)).Should().NotBeEmpty();
    }

    // ---------------------------------------------------------- one alias grammar per store

    [Theory]
    [InlineData("a\0b")]
    [InlineData("a\nb")]
    public async Task TheLegacyMembersRejectAliasesTheCapableMembersCouldNeverAddress(string alias)
    {
        using var store = CapableStoreTestSupport.NewStore();

        var act = () => store.GenerateAsync(alias, KeyType.Ed25519);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("alias");
    }

    [Fact]
    public async Task TheLegacyMembersRejectAnOverLongAlias()
    {
        using var store = CapableStoreTestSupport.NewStore();

        var act = () => store.GenerateAsync(new string('a', 100_000), KeyType.Ed25519);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("alias");
    }

    [Fact]
    public async Task TheLegacyGenerateNamesItsParameterForAnUndefinedKeyType()
    {
        using var store = CapableStoreTestSupport.NewStore();

        var act = () => store.GenerateAsync("k", (KeyType)999);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("keyType");
    }

    // ---------------------------------------------------------- honest parameter names

    [Fact]
    public async Task NullMembersOfARequest_AreBlamedOnTheRequestParameter()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Bls12381G2);

        await FluentActions.Awaiting(() => store.ImportAsync(
                new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k2", null!)))
            .Should().ThrowAsync<ArgumentNullException>().WithParameterName("request");

        await FluentActions.Awaiting(() => store.SignBbsAsync(new KeyBbsSignRequest(
                alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, null!, ReadOnlyMemory<byte>.Empty)))
            .Should().ThrowAsync<ArgumentNullException>().WithParameterName("request");
    }

    [Fact]
    public async Task AProviderInternalArgumentFault_IsNotBlamedOnTheCaller()
    {
        // Re-blaming the caller for a provider-internal bug points the operator at the wrong
        // side of the boundary, and tells the caller not to retry or fail over.
        var crypto = new HostileCryptoProvider
        {
            AgreeThrows = () => new ArgumentException("internal provider bug", "someInternalParam"),
        };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, new byte[32]));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    public async Task AProviderInventingACancellation_DoesNotMakeTheStoreClaimOneHappened()
    {
        var crypto = new HostileCryptoProvider { SignThrows = () => new OperationCanceledException() };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var act = () => store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, Payload), CancellationToken.None);

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    // ---------------------------------------------------------- doubles

    /// <summary>A list whose enumerator and indexer deliberately disagree.</summary>
    private sealed class ShapeShiftingMessages(byte[] enumerated, byte[] indexed) : IReadOnlyList<ReadOnlyMemory<byte>>
    {
        public int Count => 1;

        public ReadOnlyMemory<byte> this[int index] => indexed;

        public IEnumerator<ReadOnlyMemory<byte>> GetEnumerator()
        {
            yield return enumerated;
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    /// <summary>A provider that returns noise and then certifies it.</summary>
    private sealed class AlwaysAgreeableProvider : ICryptoProvider
    {
        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
            => Enumerable.Repeat((byte)0xCD, 64).ToArray();

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format)
            => Enumerable.Repeat((byte)0xCD, 64).ToArray();

        public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
            => true;

        public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, EcdsaSignatureFormat format)
            => true;

        public byte[] KeyAgreement(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey) => new byte[32];

        public byte[] DeriveSharedSecret(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
            => new byte[32];
    }

    /// <summary>A provider that calls back into the store from inside the signing call.</summary>
    private sealed class ReentrantCryptoProvider : ICryptoProvider
    {
        private readonly ICryptoProvider _inner = CapableStoreTestSupport.CryptoProvider;

        internal Action? OnSign { get; set; }

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
            => Sign(keyType, privateKey, data, EcdsaSignatureFormat.Der);

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format)
        {
            OnSign?.Invoke();
            return _inner.Sign(keyType, privateKey, data, format);
        }

        public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
            => _inner.Verify(keyType, publicKey, data, signature);

        public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, EcdsaSignatureFormat format)
            => _inner.Verify(keyType, publicKey, data, signature, format);

        public byte[] KeyAgreement(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
            => _inner.KeyAgreement(privateKey, publicKey);

        public byte[] DeriveSharedSecret(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
            => _inner.DeriveSharedSecret(keyType, privateKey, publicKey);
    }
}

/// <summary>A BBS provider that reports available, counts calls, and can return chosen bytes.</summary>
internal sealed class HostileBbsProvider : IBbsCryptoProvider
{
    private readonly IBbsCryptoProvider _inner = CapableStoreTestSupport.BbsProvider;

    internal Func<byte[]>? SignReturns { get; set; }

    internal Action<ReadOnlySpan<byte>>? ObserveKey { get; set; }

    internal Action<IReadOnlyList<byte[]>>? BeforeSign { get; set; }

    /// <summary>When set, the real provider signs this list instead of the one it was handed.</summary>
    internal Func<IReadOnlyList<byte[]>, IReadOnlyList<byte[]>>? SignsInstead { get; set; }

    /// <summary>The message count of the most recent <see cref="Sign"/> call.</summary>
    internal int? LastSignMessageCount { get; private set; }

    /// <summary>
    /// When set, written over the header buffer this provider was handed before it signs. The
    /// header arrives as a read-only span; turning it back into a writable one takes
    /// <see cref="System.Runtime.InteropServices.MemoryMarshal"/>, the same family of call that
    /// recovers the array behind a <see cref="ReadOnlyMemory{T}"/> (NFR-6.3).
    /// </summary>
    internal byte[]? OverwriteHeaderWith { get; set; }

    /// <summary>Returned instead of a real verification result, when set — a provider lying in both halves.</summary>
    internal Func<bool>? VerifyReturns { get; set; }

    internal int SignCalls { get; private set; }

    internal int VerifyCalls { get; private set; }

    public BbsCiphersuite Ciphersuite => _inner.Ciphersuite;

    public bool IsAvailable => true;

    public byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
    {
        SignCalls++;
        ObserveKey?.Invoke(privateKey);
        LastSignMessageCount = messages.Count;
        BeforeSign?.Invoke(messages);
        if (OverwriteHeaderWith is { } forged)
        {
            var writable = System.Runtime.InteropServices.MemoryMarshal.CreateSpan(
                ref System.Runtime.InteropServices.MemoryMarshal.GetReference(header), header.Length);
            forged.AsSpan(0, Math.Min(forged.Length, writable.Length)).CopyTo(writable);
        }

        if (SignReturns is { } producer)
            return producer();
        return _inner.Sign(privateKey, SignsInstead?.Invoke(messages) ?? messages, header);
    }

    public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
    {
        VerifyCalls++;
        return VerifyReturns is { } fabricated ? fabricated() : _inner.Verify(publicKey, signature, messages, header);
    }

    public byte[] DeriveProof(ReadOnlySpan<byte> publicKey, byte[] signature, IReadOnlyList<byte[]> messages,
        IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header = default)
        => _inner.DeriveProof(publicKey, signature, messages, revealedIndices, presentationHeader, header);

    public bool VerifyProof(ReadOnlySpan<byte> publicKey, byte[] proof, IReadOnlyList<byte[]> revealedMessages,
        IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader, ReadOnlySpan<byte> header = default)
        => _inner.VerifyProof(publicKey, proof, revealedMessages, revealedIndices, presentationHeader, header);
}
