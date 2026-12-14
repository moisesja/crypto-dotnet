using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #26 rules 6, 8, 9, 10 — cancellation, finite bounds, and the portable error taxonomy,
/// plus the NFR-6 return-path obligations every delegating type inherits: validate backend
/// output as strictly as backend input, and hold defensive copies in both directions.
/// </summary>
public class CapableKeyStoreBoundaryTests
{
    // ------------------------------------------------------------ rule 6: cancellation

    [Fact]
    public async Task CancellingBeforeAcceptance_CreatesNothing_AndLeavesNoReceipt()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var operationId = CapableStoreTestSupport.NewOperationId();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.GenerateAsync(new KeyGenerateRequest(operationId, "k", KeyType.Ed25519), cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        (await store.ListKeysAsync()).Should().BeEmpty("cancellation before acceptance means nothing happened");
        (await store.GetMutationOutcomeAsync(KeyMutationKind.Generate, operationId)).Should().BeNull();
    }

    [Fact]
    public async Task CancellingAnImportBeforeAcceptance_LeavesTheMaterialUsable()
    {
        using var store = CapableStoreTestSupport.NewStore();
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var material = TransferableKeyMaterial.FromKeyPair(pair);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.ImportAsync(
            new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "k", material), cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        material.IsConsumed.Should().BeFalse();
        material.ReadCount.Should().Be(0);
        (await store.ListKeysAsync()).Should().BeEmpty();
    }

    [Fact]
    public async Task CancellingADeleteBeforeAcceptance_DestroysNothing()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.DeleteAsync(
            new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), alias, instanceId), cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        (await store.GetInfoAsync(alias, instanceId)).Should().NotBeNull();
    }

    [Fact]
    public async Task ReplayIsAnsweredEvenWhenCancelled_BecauseNothingIsBeingMutated()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var operationId = CapableStoreTestSupport.NewOperationId();
        var created = await store.GenerateAsync(new KeyGenerateRequest(operationId, "k", KeyType.Ed25519));

        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        // The retry path is exactly what a caller runs after an ambiguous call; reporting
        // cancellation there would hide the fact that the key already exists.
        var replay = await store.GenerateAsync(new KeyGenerateRequest(operationId, "k", KeyType.Ed25519), cts.Token);

        replay.Replayed.Should().BeTrue();
        replay.Info.InstanceId.Should().Be(created.Info.InstanceId);
    }

    // ------------------------------------------------------------ rule 9: finite bounds

    [Fact]
    public async Task OversizeSignInput_FailsBeforeTheProviderIsTouched()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.P256, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es256P1363)!;
        var oversize = new byte[capability.MaxInputBytes + 1];

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, oversize));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        crypto.SignCalls.Should().Be(0);
    }

    [Fact]
    public async Task ExactlyTheAdvertisedBound_IsAccepted()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);
        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.P256, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es256P1363)!;

        var signature = await store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, new byte[capability.MaxInputBytes]));

        signature.Should().HaveCount(64, "the bound is inclusive");
    }

    [Fact]
    public async Task OversizePeerPublicKey_FailsBeforeTheProviderIsTouched()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);

        var capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.X25519, KeyStoreOperation.KeyAgreement, KeyStoreAlgorithms.EcdhX25519)!;

        var act = () => store.DeriveSharedSecretAsync(new KeyAgreementRequest(
            alias, instanceId, KeyStoreAlgorithms.EcdhX25519, new byte[capability.MaxInputBytes + 1]));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
        crypto.AgreeCalls.Should().Be(0);
    }

    // ------------------------------------------------------------ rule 10 / NFR-6: the boundary

    /// <summary>
    /// A genuine <c>Nethermind.Crypto.Bls.BlsException</c>, raised the way the backend really
    /// raises it — a hand-rolled stand-in would prove nothing about the real type.
    /// </summary>
    private static Exception RealBackendException()
    {
        try
        {
            new Nethermind.Crypto.Bls.SecretKey().FromBendian(new byte[3]);
        }
        catch (Exception ex)
        {
            return ex;
        }

        throw new InvalidOperationException("expected the BLS backend to reject a 3-byte scalar");
    }

    public enum ProviderFailure
    {
        Bls, MissingLibrary, IndexOutOfRange, NullReference, Format, Overflow, InvalidOperation,
        UnnamedArgument, PrivateKey, AccessDenied, Throttled, IdempotencyConflict, Unavailable,
        Unsupported, OutcomeUnknown, ObjectDisposed, Data, PublicKey, Messages, Header, Cryptographic,
    }

    public static TheoryData<ProviderFailure> BackendFailures() => new()
    {
        ProviderFailure.Bls,
        ProviderFailure.MissingLibrary,
        ProviderFailure.IndexOutOfRange,
        ProviderFailure.NullReference,
        ProviderFailure.Format,
        ProviderFailure.Overflow,
        ProviderFailure.InvalidOperation,
        ProviderFailure.UnnamedArgument,
        ProviderFailure.PrivateKey,
        ProviderFailure.AccessDenied,
        ProviderFailure.Throttled,
        ProviderFailure.IdempotencyConflict,
        ProviderFailure.Unavailable,
        ProviderFailure.Unsupported,
        ProviderFailure.OutcomeUnknown,
        // The store is alive in these tests, so a disposal claim is the provider's own failure.
        ProviderFailure.ObjectDisposed,
    };

    private static Exception CreateProviderException(ProviderFailure failure) => failure switch
    {
        ProviderFailure.Bls => RealBackendException(),
        ProviderFailure.MissingLibrary => new DllNotFoundException("libnative.so"),
        ProviderFailure.IndexOutOfRange => new IndexOutOfRangeException(),
        ProviderFailure.NullReference => new NullReferenceException(),
        ProviderFailure.Format => new FormatException(),
        ProviderFailure.Overflow => new OverflowException(),
        ProviderFailure.InvalidOperation => new InvalidOperationException(),
        ProviderFailure.UnnamedArgument => new ArgumentException("input unspecified"),
        ProviderFailure.PrivateKey => new ArgumentException("invalid stored key", "privateKey"),
        ProviderFailure.AccessDenied => new KeyStoreException(KeyStoreError.AccessDenied, "provider denied access"),
        ProviderFailure.Throttled => new KeyStoreException(KeyStoreError.Throttled, "provider throttled",
            TimeSpan.FromHours(6), innerException: null),
        ProviderFailure.IdempotencyConflict => new KeyStoreException(KeyStoreError.IdempotencyConflict, "provider conflict"),
        ProviderFailure.Unavailable => new KeyStoreException(KeyStoreError.Unavailable, "provider unavailable"),
        ProviderFailure.Unsupported => new KeyStoreException(KeyStoreError.Unsupported, "provider unsupported"),
        ProviderFailure.OutcomeUnknown => new KeyStoreException(KeyStoreError.OutcomeUnknown, "provider outcome unknown"),
        ProviderFailure.ObjectDisposed => new ObjectDisposedException("provider resource"),
        ProviderFailure.Data => new ArgumentException("provider rejected signing data", "data"),
        ProviderFailure.PublicKey => new ArgumentException("provider rejected public key", "publicKey"),
        ProviderFailure.Messages => new ArgumentException("provider rejected messages", "messages"),
        ProviderFailure.Header => new ArgumentException("provider rejected header", "header"),
        ProviderFailure.Cryptographic => new CryptographicException("provider crypto failure"),
        _ => throw new ArgumentOutOfRangeException(nameof(failure)),
    };

    [Theory]
    [MemberData(nameof(BackendFailures))]
    [InlineData(ProviderFailure.PublicKey)]
    [InlineData(ProviderFailure.Data)]
    [InlineData(ProviderFailure.Cryptographic)]
    public async Task ProviderFailuresAreWrappedAsUnavailableDuringSigning(ProviderFailure failure)
    {
        var original = CreateProviderException(failure);
        var crypto = new HostileCryptoProvider { SignThrows = () => original };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var act = () => store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, "x"u8.ToArray()));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeSameAs(original);
        thrown.RetryAfter.Should().BeNull();
        crypto.SignCalls.Should().Be(1);
    }

    [Theory]
    [MemberData(nameof(BackendFailures))]
    [InlineData(ProviderFailure.Data)]
    public async Task ProviderFailuresAreWrappedAsUnavailableDuringAgreement(ProviderFailure failure)
    {
        var original = CreateProviderException(failure);
        var crypto = new HostileCryptoProvider { AgreeThrows = () => original };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, peer.PublicKey));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeSameAs(original);
        thrown.RetryAfter.Should().BeNull();
        crypto.AgreeCalls.Should().Be(1);
    }

    [Theory]
    [Trait("Category", "NativeFFI")]
    [MemberData(nameof(BackendFailures))]
    [InlineData(ProviderFailure.Data)]
    [InlineData(ProviderFailure.PublicKey)]
    [InlineData(ProviderFailure.Messages)]
    [InlineData(ProviderFailure.Header)]
    [InlineData(ProviderFailure.Cryptographic)]
    public async Task ProviderFailuresAreWrappedAsUnavailableDuringBbsSigning(ProviderFailure failure)
    {
        var original = CreateProviderException(failure);
        var bbs = new HostileBbsProvider { BeforeSign = _ => throw original };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", bbs: bbs);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.Bls12381G2);

        var act = () => store.SignBbsAsync(
            new KeyBbsSignRequest(alias, instanceId, KeyStoreAlgorithms.BbsBls12381Sha256,
                ["message"u8.ToArray()], "header"u8.ToArray()));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeSameAs(original);
        thrown.RetryAfter.Should().BeNull();
        bbs.SignCalls.Should().Be(1);
    }

    [Fact]
    public async Task ACryptographicFailureDuringAgreement_IsACallerFault_NotARetryableOutage()
    {
        // The peer public key is caller-supplied key material, and an off-curve or low-order
        // point arrives as a CryptographicException. Reporting Unavailable would tell the caller
        // to retry bytes that can never work, and would read as a backend outage in monitoring.
        var crypto = new HostileCryptoProvider
        {
            AgreeThrows = () => new CryptographicException("point is not on the curve"),
        };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, new byte[32]));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
    }

    public static TheoryData<KeyType, byte[]> UnusablePeerKeys() => new()
    {
        // Structurally valid, semantically wrong — NFR-3 family (c), where the defects hide.
        { KeyType.X25519, new byte[32] },                                        // low-order point
        { KeyType.X25519, [0x01, .. new byte[31]] },                             // order-4 point
        { KeyType.P256, [0x04, .. Enumerable.Repeat((byte)0x11, 64)] },          // off-curve, non-zero
        { KeyType.P256, [0x04, .. new byte[64]] },                               // encoded identity
    };

    [Theory]
    [MemberData(nameof(UnusablePeerKeys))]
    public async Task AnUnusablePeerPoint_IsAParameterFault(KeyType keyType, byte[] peer)
    {
        // On invalid input a leaked platform CryptographicException is an NFR-3 contract violation.
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", keyType);
        var algorithm = keyType == KeyType.X25519 ? KeyStoreAlgorithms.EcdhX25519 : KeyStoreAlgorithms.EcdhP256;

        var act = () => store.DeriveSharedSecretAsync(new KeyAgreementRequest(alias, instanceId, algorithm, peer));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
    }

    [Fact]
    public async Task AProviderFaultNamingThePeerPublicKey_IsReportedAgainstTheRequest()
    {
        var original = new ArgumentException("bad point", "publicKey");
        var crypto = new HostileCryptoProvider { AgreeThrows = () => original };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, new byte[32]));

        var thrown = (await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request")).Which;
        thrown.InnerException.Should().BeSameAs(original);
    }

    [Fact]
    public async Task ShortStoredAgreementKey_IsUnavailableBeforeCallingTheProvider()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);
        var instanceId = PlantMalformed(backend, KeyType.X25519, peer.PublicKey, new byte[31]);

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest("k", instanceId, KeyStoreAlgorithms.EcdhX25519, peer.PublicKey));

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("privateKey");
        crypto.AgreeCalls.Should().Be(0);
    }

    [Theory]
    [InlineData(KeyType.P256, "es256-p1363", 32, byte.MaxValue)]
    [InlineData(KeyType.P384, "es384-p1363", 48, byte.MaxValue)]
    [InlineData(KeyType.Secp256k1, "es256k", 32, byte.MaxValue)]
    [InlineData(KeyType.Bls12381G1, "bls12381g1-basic", 32, byte.MaxValue)]
    [InlineData(KeyType.P256, "es256-p1363", 32, byte.MinValue)]
    [InlineData(KeyType.P384, "es384-p1363", 48, byte.MinValue)]
    [InlineData(KeyType.Secp256k1, "es256k", 32, byte.MinValue)]
    [InlineData(KeyType.Bls12381G1, "bls12381g1-basic", 32, byte.MinValue)]
    public async Task OutOfRangeStoredSigningKey_IsUnavailable(
        KeyType keyType, string algorithm, int privateKeyLength, byte fill)
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, Namespace);
        using var valid = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        var instanceId = PlantMalformed(backend, keyType, valid.PublicKey, OutOfRangeScalar(privateKeyLength, fill));

        var act = () => store.SignAsync(new KeySignRequest(
            "k", instanceId, new KeyStoreAlgorithmId(algorithm), "message"u8.ToArray()));

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("privateKey");
    }

    [Theory]
    [InlineData(KeyType.P256, "ecdh-p256", 32, byte.MaxValue)]
    [InlineData(KeyType.P521, "ecdh-p521", 66, byte.MaxValue)]
    [InlineData(KeyType.P256, "ecdh-p256", 32, byte.MinValue)]
    [InlineData(KeyType.P521, "ecdh-p521", 66, byte.MinValue)]
    public async Task OutOfRangeStoredAgreementKey_IsUnavailable(
        KeyType keyType, string algorithm, int privateKeyLength, byte fill)
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, Namespace);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        var instanceId = PlantMalformed(backend, keyType, peer.PublicKey, OutOfRangeScalar(privateKeyLength, fill));

        var act = () => store.DeriveSharedSecretAsync(new KeyAgreementRequest(
            "k", instanceId, new KeyStoreAlgorithmId(algorithm), peer.PublicKey));

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("privateKey");
    }

    [Theory]
    [Trait("Category", "NativeFFI")]
    [InlineData(byte.MaxValue)]
    [InlineData(byte.MinValue)]
    public async Task OutOfRangeStoredBbsKey_IsUnavailable(byte fill)
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, Namespace, bbs: CapableStoreTestSupport.BbsProvider);
        using var valid = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Bls12381G2);
        var instanceId = PlantMalformed(backend, valid.KeyType, valid.PublicKey, OutOfRangeScalar(32, fill));

        var act = () => store.SignBbsAsync(new KeyBbsSignRequest(
            "k", instanceId, KeyStoreAlgorithms.BbsBls12381Sha256, ["message"u8.ToArray()], default));

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        // The provider's own rejection is kept for diagnosis. Its type is not asserted: #47 changes it.
        thrown.InnerException.Should().NotBeNull();
    }

    // All-zero is below every valid scalar range; all-0xFF is above every supported group order.
    private static byte[] OutOfRangeScalar(int length, byte fill)
    {
        var scalar = new byte[length];
        Array.Fill(scalar, fill);
        return scalar;
    }

    private const string Namespace = "ns";

    /// <summary>
    /// Plants a pair with <paramref name="privateKey"/> under alias <c>k</c> in <see cref="Namespace"/>.
    /// Every public import validates the private key now (the alias-only import that stored a pair
    /// as given was removed, issue #118), so the store's defense against its own malformed state
    /// is reached by writing the backend directly.
    /// </summary>
    private static KeyInstanceId PlantMalformed(
        InMemoryKeyStoreBackend backend, KeyType keyType, byte[] publicKey, byte[] privateKey)
        => CapableStoreTestSupport.PlantUnchecked(backend, Namespace, "k", new KeyPair
        {
            KeyType = keyType, PublicKey = publicKey, PrivateKey = privateKey,
        });

    [Fact]
    public async Task AMalformedPeerKey_IsAParameterFault_NotABackendCondition()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, new byte[31]));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(63)]
    [InlineData(65)]
    public async Task AWronglySizedProviderResult_IsRejectedRatherThanPassedThrough(int length)
    {
        var crypto = new HostileCryptoProvider { SignReturns = () => new byte[length] };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var act = () => store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, "x"u8.ToArray()));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    [Fact]
    public async Task AnOversizedDerProviderResult_IsRefusedBeforeItIsCopied()
    {
        // PR #125 review finding 3: DER has no fixed length, and the store copied a DER result of
        // any size before verifying it. It now checks the DER upper bound first (L28).
        var oversized = new byte[16 * 1024 * 1024];
        var crypto = new HostileCryptoProvider { SignReturns = () => oversized };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);
        var request = new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256Der, "x"u8.ToArray());

        // Warm the path once so the measurement below sees only the call under test.
        await FluentActions.Awaiting(() => store.SignAsync(request)).Should().ThrowAsync<KeyStoreException>();

        var before = GC.GetAllocatedBytesForCurrentThread();
        Exception? thrown = null;
        try
        {
            await store.SignAsync(request);
        }
        catch (Exception ex)
        {
            thrown = ex;
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        thrown.Should().BeOfType<KeyStoreException>().Which.Error.Should().Be(KeyStoreError.Unavailable);
        allocated.Should().BeLessThan(64 * 1024, "an oversized result must be refused before it is copied");
        thrown!.Message.Should().Contain("at most 72 bytes");
    }

    [Theory]
    [InlineData(KeyType.P256, "es256-der", 72)]
    [InlineData(KeyType.P384, "es384-der", 104)]
    [InlineData(KeyType.P521, "es512-der", 141)]
    public async Task ADerProviderResultOneByteOverTheBound_IsRefusedBeforeVerification_AtTheBoundItIsVerified(
        KeyType keyType, string id, int bound)
    {
        var response = Array.Empty<byte>();
        var crypto = new HostileCryptoProvider { SignReturns = () => (byte[])response.Clone() };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", keyType);
        var request = new KeySignRequest(alias, instanceId, new KeyStoreAlgorithmId(id), "x"u8.ToArray());

        response = new byte[bound + 1];
        var over = await FluentActions.Awaiting(() => store.SignAsync(request)).Should().ThrowAsync<KeyStoreException>();
        over.Which.Error.Should().Be(KeyStoreError.Unavailable);
        over.Which.Message.Should().Contain($"at most {bound} bytes");

        // At the bound the length check admits it, so verification is what refuses these bytes.
        response = new byte[bound];
        var at = await FluentActions.Awaiting(() => store.SignAsync(request)).Should().ThrowAsync<KeyStoreException>();
        at.Which.Error.Should().Be(KeyStoreError.Unavailable);
        at.Which.Message.Should().NotContain("at most");
    }

    [Theory]
    [InlineData(KeyType.P256, "es256-der", 32)]
    [InlineData(KeyType.P384, "es384-der", 48)]
    public async Task TheLongestRealDerSignature_FromTheProvider_StillRoundTrips(KeyType keyType, string id, int coordinateLength)
    {
        var data = "x"u8.ToArray();
        using var key = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        var order = keyType == KeyType.P256 ? LongestDerSignature.P256Order : LongestDerSignature.P384Order;
        var longest = await LongestDerSignature.FromAsync(
            () => Task.FromResult(key.WithPrivateKey(privateKey => CapableStoreTestSupport.CryptoProvider.Sign(
                keyType, privateKey, data, EcdsaSignatureFormat.IeeeP1363))),
            coordinateLength, order);
        var crypto = new HostileCryptoProvider { SignReturns = () => (byte[])longest.Clone() };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.ImportPairAsync("k", key);

        var signature = await store.SignAsync(new KeySignRequest(alias, instanceId, new KeyStoreAlgorithmId(id), data));

        signature.Should().Equal(longest).And.HaveCount(2 + 2 * (3 + coordinateLength));
    }

    [Fact]
    public async Task A139ByteP521DerProviderResult_PassesTheLengthCheck_AndFailsVerification()
    {
        // 139 bytes is the longest a real P-521 DER signature can be: its values never need a
        // leading zero. A bound below it would refuse valid signatures by their length.
        var shaped = LongestDerSignature.ShapedLikeTheLongestP521();
        shaped.Should().HaveCount(139, "precondition: r and s with top byte 0x01 give 139 bytes of DER");
        var crypto = new HostileCryptoProvider { SignReturns = () => (byte[])shaped.Clone() };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P521);
        var request = new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es512Der, "x"u8.ToArray());

        var thrown = await FluentActions.Awaiting(() => store.SignAsync(request)).Should().ThrowExactlyAsync<KeyStoreException>();

        thrown.Which.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.Which.Message.Should().Contain("does not verify under the public key", "the length check admits it; verification refuses it");
        crypto.SignCalls.Should().Be(1);
    }

    [Theory]
    [MemberData(nameof(KeyInstanceSignerTests.SignAlgorithmsAndWhetherTheyAreNistDer), MemberType = typeof(KeyInstanceSignerTests))]
    public async Task AProviderSignatureUnderAnotherKey_NamesDerAsACause_OnlyForTheNistDerAlgorithms(
        string id, KeyType keyType, bool isNistDer)
    {
        // The provider returns a well-formed signature in the algorithm's own encoding, made by
        // another key of the same type, so verification fails on the key alone. The message may
        // name a non-canonical DER encoding as a cause only where the algorithm's encoding is DER.
        var data = "x"u8.ToArray();
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        var format = isNistDer ? EcdsaSignatureFormat.Der : EcdsaSignatureFormat.IeeeP1363;
        var byOther = other.WithPrivateKey(privateKey => CapableStoreTestSupport.CryptoProvider.Sign(
            keyType, privateKey, data, format));
        CapableStoreTestSupport.CryptoProvider.Verify(keyType, other.PublicKey, data, byOther, format)
            .Should().BeTrue("precondition: the signature is valid, in the algorithm's encoding, under the other key");
        var crypto = new HostileCryptoProvider { SignReturns = () => (byte[])byOther.Clone() };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", keyType);
        var request = new KeySignRequest(alias, instanceId, new KeyStoreAlgorithmId(id), data);

        var thrown = (await FluentActions.Awaiting(() => store.SignAsync(request))
            .Should().ThrowExactlyAsync<KeyStoreException>()).Which;

        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeNull("a signature that simply does not verify carries no inner exception");
        crypto.SignCalls.Should().Be(1);
        thrown.Message.Should().Contain("does not verify");
        const string cause = "The cryptographic provider returned a signature that does not verify under the public " +
            "key this store advertises for alias 'k'. The provider may have signed with a different key";
        if (isNistDer)
        {
            thrown.Message.Should().Contain("non-canonical DER encoding", $"'{id}' signatures are DER");
            thrown.Message.Should().Be(cause + " or returned a non-canonical DER encoding.");
        }
        else
        {
            thrown.Message.Should().NotContain("DER", $"'{id}' signatures are not DER");
            thrown.Message.Should().Be(cause + ".");
        }
    }

    [Fact]
    public async Task AWronglySizedSharedSecret_IsRejected()
    {
        var crypto = new HostileCryptoProvider { AgreeReturns = () => new byte[16] };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);

        var act = () => store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, new byte[32]));

        (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    public static TheoryData<KeyType, string, int> AgreementAlgorithms() => new()
    {
        { KeyType.X25519, "ecdh-x25519", 32 },
        { KeyType.P256, "ecdh-p256", 32 },
        { KeyType.P384, "ecdh-p384", 48 },
        { KeyType.P521, "ecdh-p521", 66 },
    };

    [Theory]
    [MemberData(nameof(AgreementAlgorithms))]
    public async Task ASharedSecretOneByteOffItsCurvesLength_IsRejected_ForEveryAgreementAlgorithm(
        KeyType keyType, string algorithm, int length)
    {
        // Issue #78 moved the per-identifier length of Z into KeyStoreAlgorithmTable.SharedSecretLengthOf,
        // whose default throws. Each identifier's length is pinned here through the public method:
        // one byte short or long is refused, and the real provider's Z is returned.
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        foreach (var returned in new[] { length - 1, length + 1 })
        {
            var crypto = new HostileCryptoProvider { AgreeReturns = () => Enumerable.Repeat((byte)7, returned).ToArray() };
            using var backend = new InMemoryKeyStoreBackend();
            using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
            var (alias, instanceId) = await store.SeedAsync("k", keyType);

            var act = () => store.DeriveSharedSecretAsync(
                new KeyAgreementRequest(alias, instanceId, new KeyStoreAlgorithmId(algorithm), peer.PublicKey));

            var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which;
            thrown.Error.Should().Be(KeyStoreError.Unavailable);
            thrown.Message.Should().Contain($"produces {length} bytes", $"a {returned}-byte Z");
        }

        using var honest = CapableStoreTestSupport.NewStore();
        var seeded = await honest.SeedAsync("k", keyType);
        (await honest.DeriveSharedSecretAsync(
                new KeyAgreementRequest(seeded.Alias, seeded.InstanceId, new KeyStoreAlgorithmId(algorithm), peer.PublicKey)))
            .Should().HaveCount(length);
    }

    [Fact]
    public async Task AProviderRetainingItsResultBuffer_CannotMutateWhatTheCallerGot()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var signature = await store.SignAsync(
            new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256P1363, "x"u8.ToArray()));
        var snapshot = (byte[])signature.Clone();

        // The provider still holds the array it returned and scribbles on it afterwards.
        crypto.LastReturnedBuffer.Should().NotBeNull();
        Array.Fill(crypto.LastReturnedBuffer!, (byte)0xAA);

        signature.Should().Equal(snapshot, "only a private verified copy is handed to the caller");
    }

    [Fact]
    public async Task AProviderRetainingItsAgreementBuffer_CannotMutateWhatTheCallerGot()
    {
        var crypto = new HostileCryptoProvider();
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.X25519);
        using var peer = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.X25519);

        var z = await store.DeriveSharedSecretAsync(
            new KeyAgreementRequest(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, peer.PublicKey));
        var snapshot = (byte[])z.Clone();

        Array.Fill(crypto.LastReturnedBuffer!, (byte)0xAA);

        z.Should().Equal(snapshot);
    }

    [Fact]
    public async Task AFailingKeyGenerator_SurfacesAsUnavailable_NotAsALeakedBackendType()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), new ThrowingKeyGenerator(), CapableStoreTestSupport.CryptoProvider);

        var act = () => store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.Ed25519));

        var thrown = (await act.Should().ThrowAsync<KeyStoreException>()).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.InnerException.Should().BeOfType<DllNotFoundException>();
        (await store.ListKeysAsync()).Should().BeEmpty("a failed generate leaves no partial state");
    }

    [Fact]
    public void RetryAfter_MustNotBeNegative()
    {
        var act = () => new KeyStoreException(KeyStoreError.Throttled, "slow down", TimeSpan.FromSeconds(-1), null);

        act.Should().Throw<ArgumentOutOfRangeException>().WithParameterName("retryAfter");
    }

    [Fact]
    public void RetryAfter_IsCarriedThrough()
    {
        var exception = new KeyStoreException(KeyStoreError.Throttled, "slow down", TimeSpan.FromSeconds(3), null);

        exception.Error.Should().Be(KeyStoreError.Throttled);
        exception.RetryAfter.Should().Be(TimeSpan.FromSeconds(3));
        new KeyStoreException(KeyStoreError.Unsupported, "no").RetryAfter.Should().BeNull();
    }

    private sealed class ThrowingKeyGenerator : IKeyGenerator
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
}
