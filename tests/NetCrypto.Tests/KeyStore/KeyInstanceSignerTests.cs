using System.Globalization;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #117 — <see cref="ICapableKeyStore.CreateSignerAsync(string, KeyInstanceId, KeyStoreAlgorithmId, CancellationToken)"/>
/// and <see cref="KeyInstanceSigner"/>: a signer bound to one key instance and one
/// <see cref="KeyStoreOperation.Sign"/> algorithm, which treats its store as untrusted (NFR-6)
/// and fails with <see cref="KeyNotFoundException"/> once its alias is rebound (L9).
/// </summary>
public class KeyInstanceSignerTests
{
    private static readonly byte[] Payload = "the statement being signed"u8.ToArray();
    private static readonly byte[] Digest = SHA256.HashData("the digest the caller computed"u8);

    /// <summary>
    /// The <see cref="KeyStoreOperation.Sign"/> capability <see cref="CapableInMemoryKeyStore"/>
    /// advertises for a key type and algorithm, as a store author passes it to the constructor.
    /// </summary>
    private static KeyStoreCapability SignCapability(KeyType keyType, KeyStoreAlgorithmId algorithm) =>
        new(keyType, KeyStoreOperation.Sign, algorithm, CapableInMemoryKeyStore.MaxSignInputBytes);

    /// <summary>Written out by hand, as in <see cref="CapabilityHonestyTests"/>, so it pins the table.</summary>
    public static TheoryData<string, KeyType> SignAlgorithms() => new()
    {
        { "ed25519", KeyType.Ed25519 },
        { "es256-der", KeyType.P256 },
        { "es256-p1363", KeyType.P256 },
        { "es384-der", KeyType.P384 },
        { "es384-p1363", KeyType.P384 },
        { "es512-der", KeyType.P521 },
        { "es512-p1363", KeyType.P521 },
        { "es256k", KeyType.Secp256k1 },
        { "bls12381g1-basic", KeyType.Bls12381G1 },
        { "bls12381g2-basic", KeyType.Bls12381G2 },
    };

    // ------------------------------------------------------------ round trips

    [Theory]
    [MemberData(nameof(SignAlgorithms))]
    public async Task CreateSignerAsync_EverySignAlgorithm_SignsInThatEncoding_UnderTheInstanceKey(string id, KeyType keyType)
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync($"k-{id}", keyType);
        var info = (await store.GetInfoAsync(alias, instanceId))!;

        var signer = await store.CreateSignerAsync(alias, instanceId, new KeyStoreAlgorithmId(id));

        signer.Should().BeOfType<KeyInstanceSigner>();
        signer.KeyType.Should().Be(keyType);
        signer.PublicKey.ToArray().Should().Equal(info.PublicKey);
        signer.MultibasePublicKey.Should().Be(info.MultibasePublicKey);

        var signature = await signer.SignAsync(Payload);

        var format = id.EndsWith("-der", StringComparison.Ordinal) ? EcdsaSignatureFormat.Der : EcdsaSignatureFormat.IeeeP1363;
        CapableStoreTestSupport.CryptoProvider.Verify(keyType, info.PublicKey, Payload, signature, format)
            .Should().BeTrue("the signer's output must verify under its public key with the algorithm's encoding");
        if (id.EndsWith("-der", StringComparison.Ordinal) || id.EndsWith("-p1363", StringComparison.Ordinal))
        {
            var other = format == EcdsaSignatureFormat.Der ? EcdsaSignatureFormat.IeeeP1363 : EcdsaSignatureFormat.Der;
            CapableStoreTestSupport.CryptoProvider.Verify(keyType, info.PublicKey, Payload, signature, other)
                .Should().BeFalse("the identifier binds the encoding");
        }
    }

    [Fact]
    public async Task ASecp256k1Signer_IsARecoverableDigestSigner_MatchingTheRequestPath()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var created = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));

        var signer = await store.CreateSignerAsync("evm", created.Info.InstanceId, KeyStoreAlgorithms.Es256K);
        var recoverable = signer.Should().BeAssignableTo<IRecoverableDigestSigner>().Subject;

        var viaSigner = await recoverable.SignDigestAsync(Digest);
        var viaRequest = await store.SignDigestAsync(new KeySignDigestRequest("evm", created.Info.InstanceId, Digest));

        viaSigner.Signature64.Should().Equal(viaRequest.Signature64);
        viaSigner.RecoveryId.Should().Be(viaRequest.RecoveryId);
        Secp256k1Recoverable.RecoverPublicKey(Digest, viaSigner.Signature64, viaSigner.RecoveryId, compressed: true)
            .Should().Equal(recoverable.PublicKey.ToArray());
    }

    [Fact]
    public async Task ANonSecp256k1Signer_SignDigestAsync_IsNotSupported_WithoutTouchingTheStore()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await inner.SeedAsync("ed", KeyType.Ed25519);
        var info = (await inner.GetInfoAsync(alias, instanceId))!;
        var store = new HostileCapableStore(inner);
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Ed25519, KeyStoreAlgorithms.Ed25519));

        var act = () => signer.SignDigestAsync(Digest);

        await act.Should().ThrowExactlyAsync<NotSupportedException>().WithMessage($"*{KeyType.Ed25519}*");
        store.Calls.Should().Be(0, "the signer already knows its key type cannot recover");
    }

    [Theory]
    [InlineData(KeyType.Secp256k1, 0)]
    [InlineData(KeyType.Secp256k1, 31)]
    [InlineData(KeyType.Secp256k1, 33)]
    [InlineData(KeyType.Ed25519, 31)]
    public async Task SignDigestAsync_WrongDigestLength_IsAnArgumentFault_BeforeTheStore(KeyType keyType, int length)
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await inner.SeedAsync("k", keyType);
        var info = (await inner.GetInfoAsync(alias, instanceId))!;
        var store = new HostileCapableStore(inner);
        var algorithm = keyType == KeyType.Secp256k1 ? KeyStoreAlgorithms.Es256K : KeyStoreAlgorithms.Ed25519;
        var signer = new KeyInstanceSigner(store, info, SignCapability(keyType, algorithm));

        var act = () => signer.SignDigestAsync(new byte[length]);

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("digest32");
        store.Calls.Should().Be(0);
    }

    [Fact]
    public async Task SignAsync_DataOverTheCapabilityBound_IsRefusedNamingData_BeforeTheStoreOrAnyCopy()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        var store = new HostileCapableStore(inner);
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Ed25519, KeyStoreAlgorithms.Ed25519));
        var oversized = new byte[16 * 1024 * 1024];

        // Warm the path once so the measurement below sees only the call under test.
        await FluentActions.Awaiting(() => signer.SignAsync(new byte[CapableInMemoryKeyStore.MaxSignInputBytes + 1]))
            .Should().ThrowExactlyAsync<ArgumentException>();

        var before = GC.GetAllocatedBytesForCurrentThread();
        Exception? thrown = null;
        try
        {
            _ = signer.SignAsync(oversized);
        }
        catch (Exception ex)
        {
            thrown = ex;
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        thrown.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("data");
        thrown!.InnerException.Should().BeNull("the signer refuses the data itself; the store was never asked");
        store.Calls.Should().Be(0);
        allocated.Should().BeLessThan(64 * 1024, "a refused input must not be copied (L28)");
    }

    [Fact]
    public async Task SignAsync_UsesTheCapabilitysBound_NotTheStoresOwnCheck()
    {
        // A capability with a smaller bound than the store's: the signer enforces the one it was
        // given, so 17 bytes are refused although the store itself would sign them.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        var store = new HostileCapableStore(inner);
        var signer = new KeyInstanceSigner(
            store, info, new KeyStoreCapability(KeyType.Ed25519, KeyStoreOperation.Sign, KeyStoreAlgorithms.Ed25519, 16));

        await FluentActions.Awaiting(() => signer.SignAsync(new byte[17]))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("data");
        store.Calls.Should().Be(0);

        (await signer.SignAsync(new byte[16])).Should().HaveCount(64, "exactly the bound is accepted");
        store.Calls.Should().Be(1);
    }

    [Fact]
    public async Task CreateSignerAsync_SignerCarriesTheStoresAdvertisedBound()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        var signer = await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Ed25519);

        var act = () => signer.SignAsync(new byte[CapableInMemoryKeyStore.MaxSignInputBytes + 1]);

        var thrown = await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("data");
        thrown.Which.InnerException.Should().BeNull("the signer refused it before calling the store");
        (await signer.SignAsync(new byte[CapableInMemoryKeyStore.MaxSignInputBytes]))
            .Should().HaveCount(64, "exactly the bound is accepted");
    }

    // ------------------------------------------------------------ what the store throws (FR-7b rule 10)

    [Fact]
    public async Task AnArgumentFaultFromTheStore_IsUnavailable_NeverAFaultOfTheCallersArguments()
    {
        // An info whose alias is longer than this store allows: the constructor does not know a
        // store's bound, so the store is the one that refuses it, on both paths.
        using var store = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(store, KeyType.Secp256k1);
        var signer = new KeyInstanceSigner(
            store, info with { Alias = new string('a', CapableInMemoryKeyStore.MaxAliasBytes + 1) },
            SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        ordinary.Which.Error.Should().Be(KeyStoreError.Unavailable);
        ordinary.Which.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("request");

        var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        recoverable.Which.Error.Should().Be(KeyStoreError.Unavailable);
        recoverable.Which.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("request");
    }

    [Fact]
    public async Task AStoreThatBlamesTheCallersInput_IsUnavailable_OnBothPaths()
    {
        // A store that reports a valid input as an argument fault, under the signer's own
        // parameter names: the signer has already checked that input, so it does not repeat the
        // store's claim as if it were the caller's fault.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) => throw new ArgumentException("not this data", "data"),
            SignDigest = (_, _) => Task.FromException<RecoverableSignature>(new ArgumentException("not this digest", "digest32")),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<KeyStoreException>();
        ordinary.Which.Error.Should().Be(KeyStoreError.Unavailable);
        ordinary.Which.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("data");
        var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<KeyStoreException>();
        recoverable.Which.Error.Should().Be(KeyStoreError.Unavailable);
        recoverable.Which.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("digest32");
    }

    private static readonly string[] Deliveries = ["sync", "faulted", "yield"];

    /// <summary>Everything a store can throw that the signer must report as <see cref="KeyStoreError.Unavailable"/>.</summary>
    private static readonly string[] UnavailableStoreFaults =
    [
        nameof(ArgumentException),
        nameof(ArgumentNullException),
        nameof(ArgumentOutOfRangeException),
        nameof(DuplicateWaitObjectException),
        nameof(OperationCanceledException),
        "OperationCanceledException carrying another, cancelled token",
        nameof(TaskCanceledException),
        nameof(ObjectDisposedException),
        nameof(NullReferenceException),
        nameof(NotSupportedException),
        nameof(InvalidOperationException),
        nameof(AggregateException),
    ];

    public static TheoryData<string, string> StoreFaultsReportedAsUnavailable()
    {
        var data = new TheoryData<string, string>();
        foreach (var delivery in Deliveries)
            foreach (var kind in UnavailableStoreFaults)
                data.Add(delivery, kind);
        return data;
    }

    [Theory]
    [MemberData(nameof(StoreFaultsReportedAsUnavailable))]
    public async Task AnyOtherStoreFault_HoweverDelivered_IsUnavailable_WithThatFaultInside(string delivery, string kind)
    {
        // Owner decisions Q4/Q5 (PR #125): the signer classifies what its store throws by where it
        // came from. With the caller's token live, a cancellation is the store's invention, and a
        // disposal the signer cannot see is only a claim; neither is the caller's to retry.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var signFault = NewStoreFault(kind);
        var digestFault = NewStoreFault(kind);
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) => Deliver<byte[]>(delivery, signFault),
            SignDigest = (_, _) => Deliver<RecoverableSignature>(delivery, digestFault),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));
        using var live = new CancellationTokenSource();

        var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload, live.Token))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        ordinary.Which.Error.Should().Be(KeyStoreError.Unavailable);
        ordinary.Which.InnerException.Should().BeSameAs(signFault);
        ordinary.Which.RetryAfter.Should().BeNull();

        var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, live.Token))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        recoverable.Which.Error.Should().Be(KeyStoreError.Unavailable);
        recoverable.Which.InnerException.Should().BeSameAs(digestFault);
        recoverable.Which.RetryAfter.Should().BeNull();
    }

    [Fact]
    public async Task ACancelledTaskFromTheStore_WithTheCallersTokenLive_IsUnavailable()
    {
        // A task in the Canceled state, rather than one faulted with a cancellation exception: the
        // await raises a TaskCanceledException the store never constructed.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) => Task.FromCanceled<byte[]>(new CancellationToken(canceled: true)),
            SignDigest = (_, _) => Task.FromCanceled<RecoverableSignature>(new CancellationToken(canceled: true)),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<KeyStoreException>();
        ordinary.Which.Error.Should().Be(KeyStoreError.Unavailable);
        ordinary.Which.InnerException.Should().BeOfType<TaskCanceledException>();
        var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<KeyStoreException>();
        recoverable.Which.Error.Should().Be(KeyStoreError.Unavailable);
        recoverable.Which.InnerException.Should().BeOfType<TaskCanceledException>();
    }

    public static TheoryData<string, string> StoreSignals()
    {
        var data = new TheoryData<string, string>();
        foreach (var delivery in Deliveries)
        {
            data.Add(delivery, nameof(KeyStoreException));
            data.Add(delivery, nameof(KeyNotFoundException));
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(StoreSignals))]
    public async Task TheStoresDocumentedSignals_HoweverDelivered_PassThroughAsTheSameInstance(string delivery, string kind)
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        Exception Signal() => kind == nameof(KeyStoreException)
            ? new KeyStoreException(KeyStoreError.Throttled, "slow down", TimeSpan.FromSeconds(3), null)
            : new KeyNotFoundException("the alias no longer holds this instance");
        var signSignal = Signal();
        var digestSignal = Signal();
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) => Deliver<byte[]>(delivery, signSignal),
            SignDigest = (_, _) => Deliver<RecoverableSignature>(delivery, digestSignal),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowAsync<Exception>();
        ordinary.Which.Should().BeSameAs(signSignal);
        var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowAsync<Exception>();
        recoverable.Which.Should().BeSameAs(digestSignal);
        if (kind == nameof(KeyStoreException))
        {
            ((KeyStoreException)ordinary.Which).RetryAfter.Should().Be(TimeSpan.FromSeconds(3));
            ((KeyStoreException)recoverable.Which).RetryAfter.Should().Be(TimeSpan.FromSeconds(3));
        }
    }

    public static TheoryData<string, string> CallerCancellations()
    {
        var data = new TheoryData<string, string>();
        foreach (var delivery in Deliveries)
        {
            data.Add(delivery, "no token");
            data.Add(delivery, "the caller's token");
            data.Add(delivery, "another, cancelled token");
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(CallerCancellations))]
    public async Task AStoreCancellation_AfterTheCallerCancelled_PassesThrough_WhateverTokenItCarries(
        string delivery, string carried)
    {
        // The filter asks whether the caller cancelled, not which token the exception names: the
        // store saw the caller's cancellation (here it makes it, to fix the order) and reports it.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        using var signCts = new CancellationTokenSource();
        using var digestCts = new CancellationTokenSource();
        OperationCanceledException Cancellation(CancellationTokenSource caller) => carried switch
        {
            "no token" => new OperationCanceledException("cancelled"),
            "the caller's token" => new OperationCanceledException("cancelled", caller.Token),
            _ => new OperationCanceledException("cancelled", new CancellationToken(canceled: true)),
        };
        OperationCanceledException? signCancellation = null;
        OperationCanceledException? digestCancellation = null;
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) =>
            {
                signCts.Cancel();
                return Deliver<byte[]>(delivery, signCancellation = Cancellation(signCts));
            },
            SignDigest = (_, _) =>
            {
                digestCts.Cancel();
                return Deliver<RecoverableSignature>(delivery, digestCancellation = Cancellation(digestCts));
            },
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        (await FluentActions.Awaiting(() => signer.SignAsync(Payload, signCts.Token))
            .Should().ThrowExactlyAsync<OperationCanceledException>()).Which.Should().BeSameAs(signCancellation);
        (await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, digestCts.Token))
            .Should().ThrowExactlyAsync<OperationCanceledException>()).Which.Should().BeSameAs(digestCancellation);
    }

    [Fact]
    public async Task ACancelledTaskFromTheStore_AfterTheCallerCancelled_PassesThrough()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        using var cts = new CancellationTokenSource();
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, ct) =>
            {
                cts.Cancel();
                return Task.FromCanceled<byte[]>(ct);
            },
            SignDigest = (_, ct) => Task.FromCanceled<RecoverableSignature>(ct),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        (await FluentActions.Awaiting(() => signer.SignAsync(Payload, cts.Token))
            .Should().ThrowExactlyAsync<TaskCanceledException>()).Which.CancellationToken.Should().Be(cts.Token);
        (await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, cts.Token))
            .Should().ThrowExactlyAsync<TaskCanceledException>()).Which.CancellationToken.Should().Be(cts.Token);
    }

    [Fact]
    public async Task ADisposalReportedByAStoreTheSignerCannotSeeInto_IsUnavailable_EvenWhenItIsTrue()
    {
        // The double wraps a disposed in-memory store, so the disposal it reports really happened.
        // The signer cannot see inside the double, so it cannot tell that from a store that only
        // claims to be disposed; the doc says so.
        var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner);
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));
        inner.Dispose();

        var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<KeyStoreException>();
        ordinary.Which.Error.Should().Be(KeyStoreError.Unavailable);
        ordinary.Which.InnerException.Should().BeOfType<ObjectDisposedException>();
        var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<KeyStoreException>();
        recoverable.Which.Error.Should().Be(KeyStoreError.Unavailable);
        recoverable.Which.InnerException.Should().BeOfType<ObjectDisposedException>();
        store.Calls.Should().Be(2, "both calls reached the double, which reported the disposal");
    }

    [Fact]
    public async Task ADisposalReportedByAStoreTheSignerCannotSeeInto_WithTheCallersTokenCancelled_IsUnavailable()
    {
        // The store's order (disposal ahead of cancellation) reaches the caller only from a
        // CapableInMemoryKeyStore. From any other store the disposal it reports first is a claim
        // the signer cannot confirm, so neither the disposal nor the caller's cancellation does.
        var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner);
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));
        inner.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload, cts.Token))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        ordinary.Which.Error.Should().Be(KeyStoreError.Unavailable);
        ordinary.Which.InnerException.Should().BeOfType<ObjectDisposedException>();
        var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, cts.Token))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        recoverable.Which.Error.Should().Be(KeyStoreError.Unavailable);
        recoverable.Which.InnerException.Should().BeOfType<ObjectDisposedException>();
    }

    public static TheoryData<string> DeliveryModes()
    {
        var data = new TheoryData<string>();
        foreach (var delivery in Deliveries)
            data.Add(delivery);
        return data;
    }

    [Theory]
    [MemberData(nameof(DeliveryModes))]
    public async Task ACancellationOnATokenLinkedToTheCallers_WithTheCallersTokenLive_IsUnavailable(string delivery)
    {
        // A token linked to the caller's is cancelled whenever the caller's is, but cancelling it
        // leaves the caller's live: the store made this cancellation up, whatever token it names.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var linkedSources = new List<CancellationTokenSource>();
        OperationCanceledException CancelALinkedToken(CancellationToken ct)
        {
            var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linkedSources.Add(linked);
            linked.Cancel();
            return new OperationCanceledException("cancelled on a token linked to the caller's", linked.Token);
        }

        OperationCanceledException? signCancellation = null;
        OperationCanceledException? digestCancellation = null;
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, ct) => Deliver<byte[]>(delivery, signCancellation = CancelALinkedToken(ct)),
            SignDigest = (_, ct) => Deliver<RecoverableSignature>(delivery, digestCancellation = CancelALinkedToken(ct)),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));
        using var live = new CancellationTokenSource();

        try
        {
            var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload, live.Token))
                .Should().ThrowExactlyAsync<KeyStoreException>();
            ordinary.Which.Error.Should().Be(KeyStoreError.Unavailable);
            ordinary.Which.InnerException.Should().BeSameAs(signCancellation);
            var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, live.Token))
                .Should().ThrowExactlyAsync<KeyStoreException>();
            recoverable.Which.Error.Should().Be(KeyStoreError.Unavailable);
            recoverable.Which.InnerException.Should().BeSameAs(digestCancellation);
            linkedSources.Should().HaveCount(2).And.OnlyContain(source => source.IsCancellationRequested);
            live.IsCancellationRequested.Should().BeFalse("precondition: cancelling a linked token leaves the caller's live");
        }
        finally
        {
            foreach (var source in linkedSources)
                source.Dispose();
        }
    }

    [Fact]
    public async Task ATaskTheStoreCancelsThroughACompletionSource_WithTheCallersTokenLive_IsUnavailable()
    {
        // TaskCompletionSource.SetCanceled records no token and no exception, so the await raises
        // a TaskCanceledException for the store's task; it carries that task.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        Task<byte[]>? signTask = null;
        Task<RecoverableSignature>? digestTask = null;
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) => signTask = CancelledThroughACompletionSource<byte[]>(),
            SignDigest = (_, _) => digestTask = CancelledThroughACompletionSource<RecoverableSignature>(),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));
        using var live = new CancellationTokenSource();

        var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload, live.Token))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        ordinary.Which.Error.Should().Be(KeyStoreError.Unavailable);
        ordinary.Which.InnerException.Should().BeOfType<TaskCanceledException>().Which.Task.Should().BeSameAs(signTask);
        var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, live.Token))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        recoverable.Which.Error.Should().Be(KeyStoreError.Unavailable);
        recoverable.Which.InnerException.Should().BeOfType<TaskCanceledException>().Which.Task.Should().BeSameAs(digestTask);
    }

    private static Task<T> CancelledThroughACompletionSource<T>()
    {
        var source = new TaskCompletionSource<T>();
        source.SetCanceled();
        return source.Task;
    }

    private sealed class StaleInstanceException(string message) : KeyNotFoundException(message);

    [Theory]
    [MemberData(nameof(DeliveryModes))]
    public async Task AKeyNotFoundExceptionSubclassFromTheStore_PassesThroughAsTheSameInstance(string delivery)
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var signStale = new StaleInstanceException("the alias holds another instance");
        var digestStale = new StaleInstanceException("the alias holds another instance");
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) => Deliver<byte[]>(delivery, signStale),
            SignDigest = (_, _) => Deliver<RecoverableSignature>(delivery, digestStale),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        (await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<StaleInstanceException>())
            .Which.Should().BeSameAs(signStale);
        (await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<StaleInstanceException>())
            .Which.Should().BeSameAs(digestStale);
    }

    [Theory]
    [MemberData(nameof(DeliveryModes))]
    public async Task AnAggregateExceptionHoldingTheCallersCancellation_AfterTheCallerCancelled_IsUnavailable_NotUnwrapped(string delivery)
    {
        // What .Wait() or .Result throws for a cancelled operation. The signer passes a cancellation
        // only when the store throws the OperationCanceledException itself.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        AggregateException? signWrapped = null;
        AggregateException? digestWrapped = null;
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, ct) => Deliver<byte[]>(delivery, signWrapped = new AggregateException(new OperationCanceledException(ct))),
            SignDigest = (_, ct) => Deliver<RecoverableSignature>(
                delivery, digestWrapped = new AggregateException(new OperationCanceledException(ct))),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload, cts.Token))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        ordinary.Which.Error.Should().Be(KeyStoreError.Unavailable);
        ordinary.Which.InnerException.Should().BeSameAs(signWrapped);
        ordinary.Which.RetryAfter.Should().BeNull();
        var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, cts.Token))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        recoverable.Which.Error.Should().Be(KeyStoreError.Unavailable);
        recoverable.Which.InnerException.Should().BeSameAs(digestWrapped);
        ((OperationCanceledException)signWrapped!.InnerException!).CancellationToken.Should().Be(cts.Token,
            "precondition: the wrapped cancellation is the caller's own");
    }

    [Fact]
    public async Task HostileStore_Ordinary_HighSSecp256k1Twin_IsReturnedAsProduced_LikeTheLibrarysVerify()
    {
        // FR-3: ordinary secp256k1 verification accepts a valid high-S signature for RFC 8812
        // interoperability. The signer's check is verification under its key, so the twin passes
        // and is returned unchanged; low-S is required on the recoverable path only.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            Sign = async (request, ct) => HighSTwin(await inner.SignAsync(request, ct)),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        var signature = await signer.SignAsync(Payload);

        new System.Numerics.BigInteger(signature.AsSpan(32, 32), isUnsigned: true, isBigEndian: true)
            .Should().BeGreaterThan(Secp256k1HalfOrder);
        CapableStoreTestSupport.CryptoProvider.Verify(
            KeyType.Secp256k1, info.PublicKey, Payload, signature, EcdsaSignatureFormat.IeeeP1363).Should().BeTrue();
    }

    private static readonly System.Numerics.BigInteger Secp256k1Order = System.Numerics.BigInteger.Parse(
        "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", System.Globalization.NumberStyles.HexNumber);

    private static readonly System.Numerics.BigInteger Secp256k1HalfOrder = Secp256k1Order / 2;

    private static byte[] HighSTwin(byte[] compact)
    {
        var s = new System.Numerics.BigInteger(compact.AsSpan(32, 32), isUnsigned: true, isBigEndian: true);
        var twin = (byte[])compact.Clone();
        var high = (Secp256k1Order - s).ToByteArray(isUnsigned: true, isBigEndian: true);
        Array.Clear(twin, 32, 32);
        high.CopyTo(twin, 64 - high.Length);
        return twin;
    }

    // ------------------------------------------------------------ validity, not identical bytes

    [Fact]
    public async Task AStoreThatChoosesARandomNonceOnEveryCall_IsAccepted_EachValidSignatureAsProduced()
    {
        // Review finding 2 (PR #125): IRecoverableDigestSigner promises a valid low-S signature
        // that recovers to PublicKey, not the same bytes for a repeated digest, because an HSM or
        // KMS may randomize its nonce. The signer must accept such a store.
        using var inner = CapableStoreTestSupport.NewStore();
        using var key = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var privateKey = key.PrivateKey;
        var info = new StoredKeyInfo
        {
            Alias = "hsm",
            KeyType = KeyType.Secp256k1,
            PublicKey = key.PublicKey,
            InstanceId = new KeyInstanceId("hsm-instance"),
        };

        var selfCheck = SignWithARandomNonce(privateKey, Digest);
        Secp256k1Recoverable.RecoverPublicKey(Digest, selfCheck.Signature64, selfCheck.RecoveryId, compressed: true)
            .Should().Equal(key.PublicKey, "precondition: the test's own signer produces valid recoverable signatures");

        var store = new HostileCapableStore(inner)
        {
            SignDigest = (request, _) => Task.FromResult(SignWithARandomNonce(privateKey, request.Digest32.Span)),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        var first = await signer.SignDigestAsync(Digest);
        var second = await signer.SignDigestAsync(Digest);

        second.Signature64.Should().NotEqual(first.Signature64, "the store chose a different nonce");
        foreach (var signature in new[] { first, second })
        {
            new BigInteger(signature.Signature64.AsSpan(32, 32), isUnsigned: true, isBigEndian: true)
                .Should().BeLessThanOrEqualTo(Secp256k1HalfOrder);
            Secp256k1Recoverable.RecoverPublicKey(Digest, signature.Signature64, signature.RecoveryId, compressed: true)
                .Should().Equal(signer.PublicKey.ToArray());
        }
    }

    /// <summary>
    /// ECDSA over secp256k1 with a fresh random nonce, low-S normalized, as an HSM may sign:
    /// <c>R = k·G</c> is the public key of the scalar <c>k</c>, <c>r = R.x</c>,
    /// <c>s = k⁻¹(e + r·d) mod n</c>, and the recovery id is <c>R.y</c>'s parity, flipped when
    /// <c>s</c> is replaced by <c>n − s</c>. Nonces whose <c>R.x</c> is not below <c>n</c> are
    /// skipped, so the recovery id is always 0 or 1.
    /// </summary>
    private static RecoverableSignature SignWithARandomNonce(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> digest32)
    {
        var d = new BigInteger(privateKey, isUnsigned: true, isBigEndian: true);
        var e = new BigInteger(digest32, isUnsigned: true, isBigEndian: true);
        while (true)
        {
            var nonce = RandomNumberGenerator.GetBytes(32);
            var k = new BigInteger(nonce, isUnsigned: true, isBigEndian: true);
            if (k.IsZero || k >= Secp256k1Order)
                continue;

            byte[] point;
            using (var noncePair = CapableStoreTestSupport.KeyGenerator.FromPrivateKey(KeyType.Secp256k1, nonce))
                point = noncePair.PublicKey;

            var r = new BigInteger(point.AsSpan(1, 32), isUnsigned: true, isBigEndian: true);
            if (r.IsZero || r >= Secp256k1Order)
                continue;

            var recoveryId = point[0] == 0x03 ? 1 : 0;
            var kInverse = BigInteger.ModPow(k, Secp256k1Order - 2, Secp256k1Order);
            var s = kInverse * ((e + r * d) % Secp256k1Order) % Secp256k1Order;
            if (s.IsZero)
                continue;
            if (s > Secp256k1HalfOrder)
            {
                s = Secp256k1Order - s;
                recoveryId ^= 1;
            }

            var signature = new byte[64];
            var rBytes = r.ToByteArray(isUnsigned: true, isBigEndian: true);
            var sBytes = s.ToByteArray(isUnsigned: true, isBigEndian: true);
            rBytes.CopyTo(signature, 32 - rBytes.Length);
            sBytes.CopyTo(signature, 64 - sBytes.Length);
            return new RecoverableSignature(signature, recoveryId);
        }
    }

    // ------------------------------------------------------------ rebinding (L9)

    [Fact]
    public async Task AStaleSigner_AfterRequestDeleteAndRecreate_FailsWithKeyNotFound_OnBothPaths()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var first = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));
        var stale = (KeyInstanceSigner)await store.CreateSignerAsync("evm", first.Info.InstanceId, KeyStoreAlgorithms.Es256K);

        await store.DeleteAsync(new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), "evm", first.Info.InstanceId));
        var second = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));

        await FluentActions.Awaiting(() => stale.SignAsync(Payload))
            .Should().ThrowExactlyAsync<KeyNotFoundException>("the store refuses the stale instance before signing with the new key");
        await FluentActions.Awaiting(() => stale.SignDigestAsync(Digest))
            .Should().ThrowExactlyAsync<KeyNotFoundException>();

        await AssertSignsUnderAsync(
            (KeyInstanceSigner)await store.CreateSignerAsync("evm", second.Info.InstanceId, KeyStoreAlgorithms.Es256K),
            second.Info.PublicKey);
    }

    [Fact]
    public async Task AStaleSigner_AfterDeletingWhatTheAliasHoldsAndRecreating_FailsWithKeyNotFound_OnBothPaths()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (_, firstInstance) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var stale = (KeyInstanceSigner)await store.CreateSignerAsync("evm", firstInstance, KeyStoreAlgorithms.Es256K);

        (await store.DeleteAliasAsync("evm")).Should().BeTrue();
        var (_, secondInstance) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var second = (await store.GetInfoAsync("evm", secondInstance))!;

        await FluentActions.Awaiting(() => stale.SignAsync(Payload)).Should().ThrowExactlyAsync<KeyNotFoundException>();
        await FluentActions.Awaiting(() => stale.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<KeyNotFoundException>();

        await AssertSignsUnderAsync(
            (KeyInstanceSigner)await store.CreateSignerAsync("evm", second.InstanceId, KeyStoreAlgorithms.Es256K),
            second.PublicKey);
    }

    // ------------------------------------------------------------ disposal and cancellation through the signer

    [Fact]
    public async Task ASignerOverADisposedStore_ReportsDisposal_EvenWithACancelledToken()
    {
        var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var signer = (KeyInstanceSigner)await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256K);
        store.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => signer.SignAsync(Payload, cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>("the signer adds no token check ahead of the store's disposal check");
        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task ASignerOverAStoreWhoseSharedBackendIsDisposed_ReportsDisposal_EvenWithACancelledToken()
    {
        // The store itself is live; only its backend is disposed. The signer sees both.
        var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns");
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var signer = (KeyInstanceSigner)await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256K);
        backend.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => signer.SignAsync(Payload, cts.Token)).Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, cts.Token)).Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task ASignerOverALiveStore_ReportsTheCallersCancellation()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var signer = (KeyInstanceSigner)await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256K);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        (await FluentActions.Awaiting(() => signer.SignAsync(Payload, cts.Token))
            .Should().ThrowExactlyAsync<OperationCanceledException>()).Which.CancellationToken.Should().Be(cts.Token);
        (await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest, cts.Token))
            .Should().ThrowExactlyAsync<OperationCanceledException>()).Which.CancellationToken.Should().Be(cts.Token);
    }

    [Fact]
    public async Task ASignerOverACapableInMemoryKeyStore_WhoseProducerDisposesTheStoreAndThrowsObjectDisposed_PassesItThrough()
    {
        // The disposal really happened, inside the call: the store lets its producer's
        // ObjectDisposedException through (rule 10), and the signer can see the store is disposed.
        using var backend = new InMemoryKeyStoreBackend();
        var ordinaryDisposal = new ObjectDisposedException("the provider's session");
        var digestDisposal = new ObjectDisposedException("the producer's session");
        var (ordinaryStore, ordinarySigner) = await StoreWhoseProducersThrowAsync(backend, "ordinary", store =>
        {
            store.Dispose();
            return ordinaryDisposal;
        });
        var (digestStore, digestSigner) = await StoreWhoseProducersThrowAsync(backend, "digest", store =>
        {
            store.Dispose();
            return digestDisposal;
        });

        (await FluentActions.Awaiting(() => ordinarySigner.SignAsync(Payload)).Should().ThrowExactlyAsync<ObjectDisposedException>())
            .Which.Should().BeSameAs(ordinaryDisposal);
        (await FluentActions.Awaiting(() => digestSigner.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<ObjectDisposedException>())
            .Which.Should().BeSameAs(digestDisposal);
        ordinaryStore.IsDisposed.Should().BeTrue();
        digestStore.IsDisposed.Should().BeTrue();
    }

    [Fact]
    public async Task ASignerOverALiveCapableInMemoryKeyStore_WhoseProducerThrowsObjectDisposed_GetsTheStoresUnavailable()
    {
        // The store is live, so it reports its producer's disposal claim as Unavailable (rule 10),
        // and the signer passes the store's KeyStoreException through as the same instance.
        using var backend = new InMemoryKeyStoreBackend();
        var disposal = new ObjectDisposedException("a session the store does not own");
        var (store, signer) = await StoreWhoseProducersThrowAsync(backend, "live", _ => disposal);

        var ordinary = await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<KeyStoreException>();
        ordinary.Which.Error.Should().Be(KeyStoreError.Unavailable);
        ordinary.Which.InnerException.Should().BeSameAs(disposal);
        var recoverable = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<KeyStoreException>();
        recoverable.Which.Error.Should().Be(KeyStoreError.Unavailable);
        recoverable.Which.InnerException.Should().BeSameAs(disposal);
        store.IsDisposed.Should().BeFalse();
        store.Dispose();
    }

    /// <summary>
    /// A <see cref="CapableInMemoryKeyStore"/> over <paramref name="backend"/>, which it does not
    /// own, whose injected crypto provider (the ordinary path) and recoverable producer (the
    /// recoverable path) both throw what <paramref name="fault"/> returns, and a signer from its
    /// own <see cref="CapableInMemoryKeyStore.CreateSignerAsync(string, KeyInstanceId, KeyStoreAlgorithmId, CancellationToken)"/>
    /// for a secp256k1 key in namespace <paramref name="ns"/>.
    /// </summary>
    private static async Task<(CapableInMemoryKeyStore Store, KeyInstanceSigner Signer)> StoreWhoseProducersThrowAsync(
        InMemoryKeyStoreBackend backend, string ns, Func<CapableInMemoryKeyStore, Exception> fault)
    {
        CapableInMemoryKeyStore? self = null;
        var provider = new HostileCryptoProvider();
        var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId(ns), CapableStoreTestSupport.KeyGenerator, provider)
        {
            RecoverableSignOverride = (_, _) => throw fault(self!),
        };
        self = store;
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var signer = (KeyInstanceSigner)await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256K);
        provider.SignThrows = () => fault(store);
        return (store, signer);
    }

    [Fact]
    public async Task ASigner_PassesTheStoresExceptionsThroughUnchanged()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await inner.SeedAsync("evm", KeyType.Secp256k1);
        var info = (await inner.GetInfoAsync(alias, instanceId))!;
        var throttled = new KeyStoreException(KeyStoreError.Throttled, "slow down", TimeSpan.FromSeconds(3), null);
        var missing = new KeyNotFoundException("not here");
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) => throw missing,
            SignDigest = (_, _) => throw throttled,
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        (await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<KeyStoreException>())
            .Which.Should().BeSameAs(throttled);
        (await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<KeyNotFoundException>())
            .Which.Should().BeSameAs(missing);
    }

    // ------------------------------------------------------------ CreateSignerAsync: NFR-3

    [Fact]
    public async Task CreateSignerAsync_NullAlias_IsArgumentNull()
    {
        using var store = CapableStoreTestSupport.NewStore();

        await FluentActions.Awaiting(() => store.CreateSignerAsync(null!, NewInstanceId(), KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<ArgumentNullException>().WithParameterName("alias");
    }

    [Fact]
    public async Task CreateSignerAsync_MalformedAlias_IsAnArgumentFault()
    {
        using var store = CapableStoreTestSupport.NewStore();

        for (var i = 0; i < RecoverableDigestRequestTests.MalformedAliases.Length; i++)
        {
            var alias = RecoverableDigestRequestTests.MalformedAliases[i];
            await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, NewInstanceId(), KeyStoreAlgorithms.Ed25519))
                .Should().ThrowExactlyAsync<ArgumentException>($"malformed alias #{i} must be refused").WithParameterName("alias");
        }
    }

    [Fact]
    public async Task CreateSignerAsync_DefaultIdentifiers_AreArgumentFaults_NamingTheirParameter()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);

        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, default(KeyInstanceId), KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("instanceId");
        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, instanceId, default(KeyStoreAlgorithmId)))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("algorithm");
    }

    public static TheoryData<string> UnadvertisedSignerAlgorithms() => new()
    {
        "ecdh-x25519",          // an agreement id
        "bbs-bls12381-sha256",  // the BBS id is not a plain signing algorithm
        "rs256",                // well formed, but nothing this store knows
        "ED25519",              // identifiers are case-sensitive
    };

    [Theory]
    [MemberData(nameof(UnadvertisedSignerAlgorithms))]
    public async Task CreateSignerAsync_AlgorithmThatIsNotAnAdvertisedSignAlgorithm_IsUnsupported(string id)
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);

        var act = () => store.CreateSignerAsync(alias, instanceId, new KeyStoreAlgorithmId(id));

        (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    public async Task CreateSignerAsync_AlgorithmForAnotherKeyType_IsUnsupported()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("p256", KeyType.P256);

        var act = () => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es384P1363);

        (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    public async Task CreateSignerAsync_UnknownAliasOrStaleInstance_IsKeyNotFound()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var first = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "ed", KeyType.Ed25519));
        await store.DeleteAsync(new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), "ed", first.Info.InstanceId));
        await store.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "ed", KeyType.Ed25519));

        await FluentActions.Awaiting(() => store.CreateSignerAsync("missing", NewInstanceId(), KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<KeyNotFoundException>();
        await FluentActions.Awaiting(() => store.CreateSignerAsync("ed", first.Info.InstanceId, KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<KeyNotFoundException>();
    }

    [Fact]
    public async Task CreateSignerAsync_FromANeighbourNamespace_IsKeyNotFound()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var tenantA = CapableStoreTestSupport.NewStore(backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(backend, "tenant-b");
        var (alias, instanceId) = await tenantA.SeedAsync("ed", KeyType.Ed25519);

        await FluentActions.Awaiting(() => tenantB.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<KeyNotFoundException>();
    }

    [Fact]
    public async Task CreateSignerAsync_StoredKeyWhosePublicKeyIsNotAValidPoint_IsUnavailable_NotAFaultOfTheCaller()
    {
        // Every import derives and checks the public key, so the malformed one is planted in the
        // backend directly: 0x04 followed by 64 zero bytes has the shape of an uncompressed
        // secp256k1 key but is not a point on the curve, so the signer cannot verify against it.
        // That is the store's state, not an argument.
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, CapableStoreTestSupport.DefaultNamespace);
        var notAPoint = new byte[65];
        notAPoint[0] = 0x04;
        var instanceId = CapableStoreTestSupport.PlantUnchecked(
            backend, CapableStoreTestSupport.DefaultNamespace, "odd",
            CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1), publicKeyOverride: notAPoint);

        var act = () => store.CreateSignerAsync("odd", instanceId, KeyStoreAlgorithms.Es256K);

        var thrown = await act.Should().ThrowExactlyAsync<KeyStoreException>();
        thrown.Which.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.Which.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("info");
    }

    [Fact]
    public async Task CreateSignerAsync_StoredUncompressedSecp256k1Key_SignsOnBothPaths_InTheStoredForm()
    {
        // Review finding 1 (PR #125): the store signs with such a key through both request paths,
        // so the signer it returns must too, and must keep the 65-byte form the store advertises.
        // Since 2.0.0 generate and import store only the compressed key they derive (issue #118),
        // so the uncompressed form is planted in the backend directly.
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, CapableStoreTestSupport.DefaultNamespace);
        using var key = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var uncompressed = KeyType.Secp256k1.ToUncompressed(key.PublicKey);
        var instanceId = CapableStoreTestSupport.PlantUnchecked(
            backend, CapableStoreTestSupport.DefaultNamespace, "u",
            CapableStoreTestSupport.KeyGenerator.FromPrivateKey(KeyType.Secp256k1, key.PrivateKey),
            publicKeyOverride: uncompressed);
        var info = (await store.GetInfoAsync("u", instanceId))!;
        info.PublicKey.Should().HaveCount(65, "precondition: the stored info carries the uncompressed key");

        var signer = (KeyInstanceSigner)await store.CreateSignerAsync("u", info.InstanceId, KeyStoreAlgorithms.Es256K);

        signer.PublicKey.ToArray().Should().Equal(uncompressed);
        signer.MultibasePublicKey.Should().Be(info.MultibasePublicKey);
        var signature = await signer.SignAsync(Payload);
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.Secp256k1, uncompressed, Payload, signature, EcdsaSignatureFormat.IeeeP1363)
            .Should().BeTrue();
        var recoverable = await signer.SignDigestAsync(Digest);
        Secp256k1Recoverable.RecoverPublicKey(Digest, recoverable.Signature64, recoverable.RecoveryId, compressed: false)
            .Should().Equal(uncompressed);
        var viaRequest = await store.SignDigestAsync(new KeySignDigestRequest("u", info.InstanceId, Digest));
        recoverable.Signature64.Should().Equal(viaRequest.Signature64, "the signer returns what the store produced");
    }

    public static TheoryData<string, KeyType> NistSignAlgorithms() => new()
    {
        { "es256-p1363", KeyType.P256 },
        { "es256-der", KeyType.P256 },
        { "es384-p1363", KeyType.P384 },
        { "es384-der", KeyType.P384 },
        { "es512-p1363", KeyType.P521 },
        { "es512-der", KeyType.P521 },
    };

    [Theory]
    [MemberData(nameof(NistSignAlgorithms))]
    public async Task CreateSignerAsync_StoredUncompressedNistKey_Signs_InTheStoredForm(string id, KeyType keyType)
    {
        // As above: the uncompressed form is planted, because no public path stores it (issue #118).
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, CapableStoreTestSupport.DefaultNamespace);
        using var key = CapableStoreTestSupport.KeyGenerator.Generate(keyType);
        var uncompressed = keyType.ToUncompressed(key.PublicKey);
        var instanceId = CapableStoreTestSupport.PlantUnchecked(
            backend, CapableStoreTestSupport.DefaultNamespace, "u",
            CapableStoreTestSupport.KeyGenerator.FromPrivateKey(keyType, key.PrivateKey),
            publicKeyOverride: uncompressed);
        var info = (await store.GetInfoAsync("u", instanceId))!;
        info.PublicKey.Should().HaveCount(uncompressed.Length, "precondition: the stored info carries the uncompressed key");

        var signer = await store.CreateSignerAsync("u", info.InstanceId, new KeyStoreAlgorithmId(id));

        signer.PublicKey.ToArray().Should().Equal(uncompressed);
        signer.MultibasePublicKey.Should().Be(info.MultibasePublicKey);
        var signature = await signer.SignAsync(Payload);
        var format = id.EndsWith("-der", StringComparison.Ordinal) ? EcdsaSignatureFormat.Der : EcdsaSignatureFormat.IeeeP1363;
        CapableStoreTestSupport.CryptoProvider.Verify(keyType, uncompressed, Payload, signature, format).Should().BeTrue();
    }

    [Fact]
    public async Task Constructor_UncompressedInfo_ForAKeyTheStoreHoldsCompressed_SignsOnBothPaths()
    {
        // The signer verifies by point, not by encoding: an info that carries the uncompressed form
        // of the key the store holds is the same key.
        using var store = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(store, KeyType.Secp256k1);
        var uncompressed = KeyType.Secp256k1.ToUncompressed(info.PublicKey);

        var signer = new KeyInstanceSigner(
            store, info with { PublicKey = uncompressed }, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        signer.PublicKey.ToArray().Should().Equal(uncompressed);
        var signature = await signer.SignAsync(Payload);
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.Secp256k1, uncompressed, Payload, signature, EcdsaSignatureFormat.IeeeP1363)
            .Should().BeTrue();
        var recoverable = await signer.SignDigestAsync(Digest);
        Secp256k1Recoverable.RecoverPublicKey(Digest, recoverable.Signature64, recoverable.RecoveryId, compressed: false)
            .Should().Equal(uncompressed);
    }

    [Fact]
    public async Task Constructor_PublicKeyThatIsNotAValidSec1Point_IsAnArgumentFault_NamingInfo()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var secp = await SeedInfoAsync(store, KeyType.Secp256k1);
        var p256 = await SeedInfoAsync(store, KeyType.P256);
        var secpUncompressed = KeyType.Secp256k1.ToUncompressed(secp.PublicKey);
        var hybrid = (byte[])secpUncompressed.Clone();
        hybrid[0] = (byte)((secpUncompressed[64] & 1) == 0 ? 0x06 : 0x07); // SEC1 hybrid: the point, with Y's parity
        var compressedPrefixOn65 = (byte[])secpUncompressed.Clone();
        compressedPrefixOn65[0] = 0x02;

        foreach (var (name, info, keyType) in new (string, StoredKeyInfo, KeyType)[]
                 {
                     ("off-curve compressed secp256k1", secp with { PublicKey = OffCurveCompressed(Secp256k1Curve, 32) }, KeyType.Secp256k1),
                     ("off-curve compressed P-256", p256 with { PublicKey = OffCurveCompressed(P256Curve, 32) }, KeyType.P256),
                     ("hybrid secp256k1 encoding of a valid point", secp with { PublicKey = hybrid }, KeyType.Secp256k1),
                     ("65 bytes behind a compressed prefix", secp with { PublicKey = compressedPrefixOn65 }, KeyType.Secp256k1),
                     ("0x04 and 64 zero bytes", secp with { PublicKey = [0x04, .. new byte[64]] }, KeyType.Secp256k1),
                 })
        {
            var algorithm = keyType == KeyType.Secp256k1 ? KeyStoreAlgorithms.Es256K : KeyStoreAlgorithms.Es256P1363;
            FluentActions.Invoking(() => new KeyInstanceSigner(store, info, SignCapability(keyType, algorithm)))
                .Should().ThrowExactly<ArgumentException>(name).WithParameterName("info");
        }
    }

    private static readonly (BigInteger P, BigInteger A, BigInteger B) Secp256k1Curve = (
        BigInteger.Parse("0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", NumberStyles.HexNumber),
        BigInteger.Zero,
        new BigInteger(7));

    private static readonly (BigInteger P, BigInteger A, BigInteger B) P256Curve = (
        BigInteger.Parse("0FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", NumberStyles.HexNumber),
        BigInteger.Parse("0FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", NumberStyles.HexNumber),
        BigInteger.Parse("05AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", NumberStyles.HexNumber));

    /// <summary>
    /// A well-shaped compressed key (<c>0x02 ‖ X</c>) whose <c>X</c> is on no point of the curve:
    /// the smallest <c>X</c> for which <c>X³ + aX + b</c> is a quadratic non-residue mod <c>p</c>
    /// (Euler's criterion), found without the library's own point code.
    /// </summary>
    private static byte[] OffCurveCompressed((BigInteger P, BigInteger A, BigInteger B) curve, int coordinateLength)
    {
        for (var x = BigInteger.One; ; x++)
        {
            var rhs = (BigInteger.ModPow(x, 3, curve.P) + curve.A * x + curve.B) % curve.P;
            if (BigInteger.ModPow(rhs, (curve.P - 1) / 2, curve.P) != curve.P - 1)
                continue;

            var key = new byte[1 + coordinateLength];
            key[0] = 0x02;
            var xBytes = x.ToByteArray(isUnsigned: true, isBigEndian: true);
            xBytes.CopyTo(key, key.Length - xBytes.Length);
            return key;
        }
    }

    private static readonly (BigInteger P, BigInteger A, BigInteger B) P384Curve = (
        BigInteger.Parse(
            "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
            NumberStyles.HexNumber),
        BigInteger.Parse(
            "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC",
            NumberStyles.HexNumber),
        BigInteger.Parse(
            "0B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF",
            NumberStyles.HexNumber));

    private static readonly (BigInteger P, BigInteger A, BigInteger B) P521Curve = (
        (BigInteger.One << 521) - 1,
        (BigInteger.One << 521) - 4,
        BigInteger.Parse(
            "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00",
            NumberStyles.HexNumber));

    /// <summary>
    /// The point with the smallest <c>X ≥ 1</c> on the curve: the first <c>X</c> for which
    /// <c>X³ + aX + b</c> is a nonzero quadratic residue mod <c>p</c> (Euler's criterion), with
    /// <c>Y</c> its square root by the <c>p ≡ 3 (mod 4)</c> formula, which holds for all four
    /// curves here. Found without the library's own point code.
    /// </summary>
    private static (BigInteger X, BigInteger Y) SmallestXPoint((BigInteger P, BigInteger A, BigInteger B) curve)
    {
        for (var x = BigInteger.One; ; x++)
        {
            var rhs = (BigInteger.ModPow(x, 3, curve.P) + curve.A * x + curve.B) % curve.P;
            if (rhs.IsZero || BigInteger.ModPow(rhs, (curve.P - 1) / 2, curve.P) != BigInteger.One)
                continue;

            return (x, BigInteger.ModPow(rhs, (curve.P + 1) / 4, curve.P));
        }
    }

    private static bool SatisfiesCurve((BigInteger P, BigInteger A, BigInteger B) curve, BigInteger x, BigInteger y) =>
        BigInteger.ModPow(y, 2, curve.P) == (BigInteger.ModPow(x, 3, curve.P) + curve.A * x + curve.B) % curve.P;

    /// <summary><paramref name="value"/> big-endian in exactly <paramref name="length"/> bytes; it must fit.</summary>
    private static byte[] FixedWidth(BigInteger value, int length)
    {
        var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        bytes.Length.Should().BeLessThanOrEqualTo(length, "precondition: the value fits the coordinate width");
        var fixedWidth = new byte[length];
        bytes.CopyTo(fixedWidth, length - bytes.Length);
        return fixedWidth;
    }

    private static byte[] UncompressedSec1(BigInteger x, BigInteger y, int length) =>
        [0x04, .. FixedWidth(x, length), .. FixedWidth(y, length)];

    private static byte[] CompressedSec1(BigInteger x, BigInteger y, int length) =>
        [y.IsEven ? (byte)0x02 : (byte)0x03, .. FixedWidth(x, length)];

    [Fact]
    public async Task Constructor_EcPublicKeyWhoseXIsNotBelowTheFieldPrime_IsAnArgumentFault_NamingInfo()
    {
        // SEC1 requires 0 ≤ X < p. X + p is the same X modulo p, so a decoder that reduced it would
        // accept a second encoding of a valid point. For secp256k1 the smallest X on the curve is
        // 1, so the alias is p + 1; for P-521, X + p is at least 2^521, so its top byte is 0x02.
        using var store = CapableStoreTestSupport.NewStore();

        foreach (var (keyType, curve, length, algorithm) in new[]
                 {
                     (KeyType.Secp256k1, Secp256k1Curve, 32, KeyStoreAlgorithms.Es256K),
                     (KeyType.P256, P256Curve, 32, KeyStoreAlgorithms.Es256P1363),
                     (KeyType.P521, P521Curve, 66, KeyStoreAlgorithms.Es512P1363),
                 })
        {
            var info = await SeedInfoAsync(store, keyType);
            var capability = SignCapability(keyType, algorithm);
            var (x, y) = SmallestXPoint(curve);

            // Precondition: the canonical encodings of the same point are accepted, so only the
            // range of X is what the constructor refuses below.
            _ = new KeyInstanceSigner(store, info with { PublicKey = UncompressedSec1(x, y, length) }, capability);
            _ = new KeyInstanceSigner(store, info with { PublicKey = CompressedSec1(x, y, length) }, capability);

            var aliasX = x + curve.P;
            if (keyType == KeyType.Secp256k1)
                aliasX.Should().Be(curve.P + 1, "precondition: X = 1 is on secp256k1");
            if (keyType == KeyType.P521)
                FixedWidth(aliasX, length)[0].Should().Be(0x02, "precondition: X + p is at least 2^521");

            foreach (var (form, key) in new[]
                     {
                         ("uncompressed", UncompressedSec1(aliasX, y, length)),
                         ("compressed", CompressedSec1(aliasX, y, length)),
                     })
            {
                FluentActions.Invoking(() => new KeyInstanceSigner(store, info with { PublicKey = key }, capability))
                    .Should().ThrowExactly<ArgumentException>($"{keyType} {form} with X + p").WithParameterName("info");
            }
        }
    }

    [Theory]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    public async Task Constructor_MalformedP384OrP521PublicKey_IsAnArgumentFault_NamingInfo(KeyType keyType)
    {
        using var store = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(store, keyType);
        var (curve, length, algorithm) = keyType == KeyType.P384
            ? (P384Curve, 48, KeyStoreAlgorithms.Es384P1363)
            : (P521Curve, 66, KeyStoreAlgorithms.Es512P1363);
        var capability = SignCapability(keyType, algorithm);
        var uncompressed = keyType.ToUncompressed(info.PublicKey);
        var x = new BigInteger(uncompressed.AsSpan(1, length), isUnsigned: true, isBigEndian: true);
        var y = new BigInteger(uncompressed.AsSpan(1 + length, length), isUnsigned: true, isBigEndian: true);

        // Preconditions: the test's curve constants describe the stored key, and both of its SEC1
        // forms are accepted.
        SatisfiesCurve(curve, x, y).Should().BeTrue();
        _ = new KeyInstanceSigner(store, info with { PublicKey = uncompressed }, capability);
        _ = new KeyInstanceSigner(store, info, capability);

        var offCurve = (byte[])uncompressed.Clone();
        offCurve[^1] ^= 0x01;
        SatisfiesCurve(curve, x, y ^ BigInteger.One).Should().BeFalse("precondition: Y with its low bit flipped is off the curve");

        foreach (var (name, key) in new (string, byte[])[]
                 {
                     ("hybrid encoding of the point, with Y's parity", [y.IsEven ? (byte)0x06 : (byte)0x07, .. uncompressed[1..]]),
                     ("hybrid encoding of the point, with the other parity", [y.IsEven ? (byte)0x07 : (byte)0x06, .. uncompressed[1..]]),
                     ("uncompressed, Y off the curve", offCurve),
                     ("compressed, X with no point", OffCurveCompressed(curve, length)),
                     ("the point at infinity (0x00)", [0x00]),
                     ("0x04 and zero coordinates", [0x04, .. new byte[2 * length]]),
                     ("uncompressed point and a trailing byte", [.. uncompressed, 0x00]),
                     ("compressed point and a trailing byte", [.. info.PublicKey, 0x00]),
                 })
        {
            FluentActions.Invoking(() => new KeyInstanceSigner(store, info with { PublicKey = key }, capability))
                .Should().ThrowExactly<ArgumentException>(name).WithParameterName("info");
        }
    }

    [Fact]
    public async Task ASignerWhoseInfoNamesAnotherValidKey_FailsClosedOnUse_OnBothPaths()
    {
        // The constructor can check that a public key is a point, never that it is the store's key:
        // a valid point of another key is accepted there and fails at the first signature.
        using var store = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(store, KeyType.Secp256k1);
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);

        var signer = new KeyInstanceSigner(
            store, info with { PublicKey = other.PublicKey }, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        await FluentActions.Awaiting(() => signer.SignAsync(Payload))
            .Should().ThrowExactlyAsync<CryptographicException>().WithMessage("*does not verify*");
        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest))
            .Should().ThrowExactlyAsync<CryptographicException>().WithMessage("*does not recover*");
    }

    // ------------------------------------------------------------ CreateSignerAsync: precedence

    [Fact]
    public async Task CreateSignerAsync_ArgumentFaults_AreReportedAheadOfDisposal()
    {
        var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        store.Dispose();

        await FluentActions.Awaiting(() => store.CreateSignerAsync("", instanceId, KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("alias");
        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, default(KeyInstanceId), KeyStoreAlgorithms.Ed25519))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("instanceId");
        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, instanceId, default(KeyStoreAlgorithmId)))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("algorithm");
    }

    [Fact]
    public async Task CreateSignerAsync_Disposal_IsReportedAheadOfAnUnadvertisedAlgorithmAndOfCancellation()
    {
        var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        store.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Ed25519, cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.EcdhX25519))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task CreateSignerAsync_DisposedSharedBackend_IsReportedAheadOfCancellation()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns");
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        backend.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await FluentActions.Awaiting(() => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Ed25519, cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task CreateSignerAsync_UnadvertisedAlgorithm_IsReportedAheadOfCancellation()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = () => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.EcdhX25519, cts.Token);

        (await act.Should().ThrowExactlyAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unsupported);
    }

    [Fact]
    public async Task CreateSignerAsync_Cancellation_IsReportedAheadOfWhatOnlyTheStoredKeyReveals()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("p256", KeyType.P256);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        foreach (var call in new Func<Task<ISigner>>[]
                 {
                     () => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256P1363, cts.Token),
                     () => store.CreateSignerAsync("missing", NewInstanceId(), KeyStoreAlgorithms.Es256P1363, cts.Token),
                     () => store.CreateSignerAsync(alias, NewInstanceId(), KeyStoreAlgorithms.Es256P1363, cts.Token),
                     // ES384 is advertised, but only the stored key shows it does not match.
                     () => store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es384P1363, cts.Token),
                 })
        {
            (await FluentActions.Awaiting(call).Should().ThrowExactlyAsync<OperationCanceledException>())
                .Which.CancellationToken.Should().Be(cts.Token);
        }
    }

    // ------------------------------------------------------------ the constructor: NFR-3

    [Fact]
    public async Task Constructor_NullStoreOrInfo_IsArgumentNull()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(store, KeyType.Secp256k1);

        var capability = SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K);
        FluentActions.Invoking(() => new KeyInstanceSigner(null!, info, capability))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("store");
        FluentActions.Invoking(() => new KeyInstanceSigner(store, null!, capability))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("info");
        FluentActions.Invoking(() => new KeyInstanceSigner(store, info, null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("capability");
    }

    [Fact]
    public async Task Constructor_MalformedInfo_IsAnArgumentFault_NamingInfo()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(store, KeyType.Secp256k1);

        var malformed = new (string Case, StoredKeyInfo Info)[]
        {
            ("empty alias", info with { Alias = "" }),
            ("control character in the alias", info with { Alias = "a\u0000" }),
            ("lone high surrogate alias", info with { Alias = "\uD800" }),
            ("lone low surrogate alias", info with { Alias = "x\uDC00" }),
            ("32-byte secp256k1 public key", info with { PublicKey = new byte[32] }),
            ("65-byte secp256k1 public key", info with { PublicKey = new byte[65] }),
            ("empty public key", info with { PublicKey = [] }),
            ("33-byte key relabelled Ed25519", info with { KeyType = KeyType.Ed25519 }),
        };

        foreach (var (name, bad) in malformed)
        {
            FluentActions.Invoking(() => new KeyInstanceSigner(store, bad, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K)))
                .Should().ThrowExactly<ArgumentException>(name).WithParameterName("info");
        }

        FluentActions.Invoking(() => new KeyInstanceSigner(store, info with { Alias = null! }, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K)))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("info");

        // An undefined key type has no valid public-key length either; the message shows the
        // key-type check, not the length check, is the one that refused it.
        FluentActions.Invoking(() => new KeyInstanceSigner(store, info with { KeyType = (KeyType)999 }, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K)))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("info").WithMessage("*999 is not a defined KeyType*");
    }

    [Fact]
    public async Task Constructor_CapabilityTheSignerCannotVerify_IsAnArgumentFault_NamingCapability()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(store, KeyType.Secp256k1);

        foreach (var (name, capability) in new (string, KeyStoreCapability)[]
                 {
                     // A Sign id for another key type, under the info's key type.
                     ("ed25519 under secp256k1", SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Ed25519)),
                     ("es256-p1363 under secp256k1", SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256P1363)),
                     // Ids of other operations, presented as Sign.
                     ("ecdh-p256 as Sign", SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.EcdhP256)),
                     ("bbs as Sign", SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.BbsBls12381Sha256)),
                     // Well formed, not in the table.
                     ("es256k-der", SignCapability(KeyType.Secp256k1, new KeyStoreAlgorithmId("es256k-der"))),
                     ("vendor-es256k", SignCapability(KeyType.Secp256k1, new KeyStoreAlgorithmId("vendor-es256k"))),
                     ("ES256K", SignCapability(KeyType.Secp256k1, new KeyStoreAlgorithmId("ES256K"))),
                     // The right id, advertised for another key type than the info's.
                     ("es256k advertised for P-256", SignCapability(KeyType.P256, KeyStoreAlgorithms.Es256K)),
                     // Not a Sign capability at all.
                     ("SignDigest", new KeyStoreCapability(KeyType.Secp256k1, KeyStoreOperation.SignDigest, null, 32)),
                     ("Generate", new KeyStoreCapability(KeyType.Secp256k1, KeyStoreOperation.Generate, null, 512)),
                     // A matching Sign id under another operation: only the operation check refuses it.
                     ("es256k as KeyAgreement", new KeyStoreCapability(KeyType.Secp256k1, KeyStoreOperation.KeyAgreement, KeyStoreAlgorithms.Es256K, 256)),
                     ("es256k as BbsSign", new KeyStoreCapability(KeyType.Secp256k1, KeyStoreOperation.BbsSign, KeyStoreAlgorithms.Es256K, 1024)),
                 })
        {
            FluentActions.Invoking(() => new KeyInstanceSigner(store, info, capability))
                .Should().ThrowExactly<ArgumentException>(name).WithParameterName("capability");
        }
    }

    [Fact]
    public async Task Constructor_IdThatMatchesTheKeyTypeButIsNotASignAlgorithm_IsAnArgumentFault_NamingCapability()
    {
        // Each id's key type matches the info and the capability claims Sign, so only the table's
        // operation check can refuse it.
        using var store = CapableStoreTestSupport.NewStore();

        foreach (var (keyType, algorithm) in new[]
                 {
                     (KeyType.P256, KeyStoreAlgorithms.EcdhP256),
                     (KeyType.X25519, KeyStoreAlgorithms.EcdhX25519),
                     (KeyType.Bls12381G2, KeyStoreAlgorithms.BbsBls12381Sha256),
                 })
        {
            var info = await SeedInfoAsync(store, keyType);
            FluentActions.Invoking(() => new KeyInstanceSigner(store, info, SignCapability(keyType, algorithm)))
                .Should().ThrowExactly<ArgumentException>(algorithm.Value).WithParameterName("capability");
        }
    }

    [Fact]
    public async Task Constructor_DoesNotCallTheStore()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        var store = new HostileCapableStore(inner);

        _ = new KeyInstanceSigner(store, info, SignCapability(KeyType.Ed25519, KeyStoreAlgorithms.Ed25519));

        store.Calls.Should().Be(0);
    }

    // ------------------------------------------------------------ who refuses: the store's check or the signer's

    [Fact]
    public async Task AWrongKeyRecoverableSignature_TheStoreRefuses_ReachesTheCaller_AsTheStoresUnavailable_WithTheCryptographicExceptionInside()
    {
        // PR #125, found while porting for #118: through KeyInstanceSigner over
        // CapableInMemoryKeyStore, the store's own recovery check refuses a wrong-key producer
        // first, so the caller sees the store's KeyStoreException, not a CryptographicException.
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var otherPrivateKey = other.PrivateKey;
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = (_, digest) => Secp256k1Recoverable.Sign(otherPrivateKey, digest),
        };
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var signer = (IRecoverableDigestSigner)await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es256K);

        var thrown = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        thrown.Which.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.Which.InnerException.Should().BeOfType<CryptographicException>();
    }

    [Fact]
    public async Task AWrongKeyOrdinarySignature_TheStoreRefuses_ReachesTheCaller_AsTheStoresUnavailable()
    {
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var crypto = new HostileCryptoProvider
        {
            SignReturns = () => other.WithPrivateKey(privateKey =>
                CapableStoreTestSupport.CryptoProvider.Sign(KeyType.Ed25519, privateKey, Payload)),
        };
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, crypto);
        var (alias, instanceId) = await store.SeedAsync("ed", KeyType.Ed25519);
        var signer = await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Ed25519);

        var thrown = await FluentActions.Awaiting(() => signer.SignAsync(Payload))
            .Should().ThrowExactlyAsync<KeyStoreException>();
        thrown.Which.Error.Should().Be(KeyStoreError.Unavailable);
    }

    // The signer's own check refusing what a store returned is CryptographicException on both
    // paths: HostileStore_Recoverable_SignatureUnderAnotherKey_IsRejected and
    // HostileStore_Ordinary_SignatureUnderAnotherKey_IsRejected below.

    // ------------------------------------------------------------ a hostile store: the recoverable path

    [Fact]
    public async Task HostileStore_Recoverable_SignatureUnderAnotherKey_IsRejected()
    {
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        await AssertRecoverableRejectedAsync(
            (request, _) => Task.FromResult(Sign(other, request.Digest32.Span)));
    }

    public static TheoryData<int?> MalformedLengths() => new() { null, 0, 63, 65 };

    [Theory]
    [MemberData(nameof(MalformedLengths))]
    public async Task HostileStore_Recoverable_SignatureNot64Bytes_IsRejected(int? length)
    {
        await AssertRecoverableRejectedAsync(async (request, ct) =>
        {
            var honest = await request.Inner.SignDigestAsync(request.Request, ct);
            if (length is not { } n)
                return new RecoverableSignature(null!, honest.RecoveryId);

            var resized = new byte[n];
            honest.Signature64.AsSpan(0, Math.Min(n, 64)).CopyTo(resized);
            return new RecoverableSignature(resized, honest.RecoveryId);
        });
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(4)]
    public async Task HostileStore_Recoverable_RecoveryIdOutside0To3_IsRejected(int recoveryId)
    {
        // Recovery would refuse these too; the message shows the shape check refused them first.
        await AssertRecoverableRejectedAsync(async (request, ct) =>
            (await request.Inner.SignDigestAsync(request.Request, ct)) with { RecoveryId = recoveryId },
            expectedMessageFragment: "malformed");
    }

    [Fact]
    public async Task HostileStore_Recoverable_HighSTwin_IsRejected()
    {
        await AssertRecoverableRejectedAsync(async (request, ct) =>
        {
            var honest = await request.Inner.SignDigestAsync(request.Request, ct);
            var (twin, twinId) = RecoverableDigestRequestTests.HighSTwin(honest.Signature64, honest.RecoveryId);
            return new RecoverableSignature(twin, twinId);
        }, expectedMessageFragment: "low-S");
    }

    [Fact]
    public async Task HostileStore_Recoverable_ThatKeepsAndRewritesItsResult_CannotChangeWhatWasReturned()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        byte[]? retained = null;
        var store = new HostileCapableStore(inner)
        {
            SignDigest = async (request, ct) =>
            {
                var honest = await inner.SignDigestAsync(request, ct);
                retained = honest.Signature64;
                return honest;
            },
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        var result = await signer.SignDigestAsync(Digest);
        var returned = (byte[])result.Signature64.Clone();
        Array.Fill(retained!, (byte)0x5A);

        result.Signature64.Should().Equal(returned);
        result.Signature64.Should().NotBeSameAs(retained);
        Secp256k1Recoverable.RecoverPublicKey(Digest, result.Signature64, result.RecoveryId, compressed: true)
            .Should().Equal(info.PublicKey);
    }

    [Fact]
    public async Task HostileStore_Recoverable_ThatRewritesTheDigestItWasHanded_IsRejected_AndTheCallersBufferIsUntouched()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var rewrite = SHA256.HashData("another statement"u8);
        var store = new HostileCapableStore(inner)
        {
            SignDigest = (request, ct) =>
            {
                // The request's ReadOnlyMemory still exposes the array behind it. Rewrite it and
                // have the honest store sign the rewrite with the right key.
                MemoryMarshal.TryGetArray(request.Digest32, out var segment).Should().BeTrue();
                rewrite.CopyTo(segment.Array!, segment.Offset);
                return inner.SignDigestAsync(request, ct);
            },
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));
        var callerDigest = (byte[])Digest.Clone();

        var act = () => signer.SignDigestAsync(callerDigest);

        await act.Should().ThrowExactlyAsync<CryptographicException>(
            "the signer checks against its own digest copy, not the one it handed the store");
        callerDigest.Should().Equal(Digest, "the store never receives the caller's array");
    }

    [Fact]
    public async Task HostileStore_Recoverable_ThatLiesInBothSignAndInfo_IsStillRejected()
    {
        // The store signs with key B and reports key B as the instance's public key everywhere it
        // can. The signer never re-reads the key: its identity is the construction-time snapshot.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        using var keyB = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            SignDigest = (request, _) => Task.FromResult(Sign(keyB, request.Digest32.Span)),
            InfoLie = lied => lied with { PublicKey = keyB.PublicKey },
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        (await store.GetInfoAsync(info.Alias, info.InstanceId))!.PublicKey.Should().Equal(keyB.PublicKey,
            "precondition: the store's info really does lie");
        (await store.ListKeysAsync()).Single().PublicKey.Should().Equal(keyB.PublicKey);

        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<CryptographicException>();
        signer.PublicKey.ToArray().Should().Equal(info.PublicKey);
    }

    [Fact]
    public async Task HostileStore_RewritingTheSignersExposedPublicKey_CannotChangeItsIdentity()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        using var keyB = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            SignDigest = (request, _) => Task.FromResult(Sign(keyB, request.Digest32.Span)),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));
        MemoryMarshal.TryGetArray(signer.PublicKey, out var exposed).Should().BeTrue();

        keyB.PublicKey.CopyTo(exposed.Array!, exposed.Offset);

        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<CryptographicException>();
        signer.PublicKey.ToArray().Should().Equal(info.PublicKey);
    }

    [Fact]
    public async Task HostileStore_ThatReturnsANullTask_IsRejected_OnBothPaths()
    {
        // The interface promises a task; a store that hands back null must not surface as a
        // NullReferenceException from the signer.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            Sign = (_, _) => null!,
            SignDigest = (_, _) => null!,
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<CryptographicException>();
        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<CryptographicException>();
    }

    [Fact]
    public async Task WellBehavedDouble_StillRoundTrips_OnBothPaths()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner);
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        await AssertSignsUnderAsync(signer, info.PublicKey);
        store.Calls.Should().Be(2);
    }

    // ------------------------------------------------------------ a hostile store: the ordinary path

    [Fact]
    public async Task HostileStore_Ordinary_SignatureUnderAnotherKey_IsRejected()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        var (otherAlias, otherInstance) = await inner.SeedAsync("other", KeyType.Ed25519);
        var store = new HostileCapableStore(inner)
        {
            Sign = (request, ct) => inner.SignAsync(request with { Alias = otherAlias, InstanceId = otherInstance }, ct),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Ed25519, KeyStoreAlgorithms.Ed25519));

        await FluentActions.Awaiting(() => signer.SignAsync(Payload))
            .Should().ThrowExactlyAsync<CryptographicException>().WithMessage("*does not verify*");
    }

    /// <summary>
    /// Every <see cref="KeyStoreOperation.Sign"/> identifier, and whether it is one of the three
    /// NIST-curve DER identifiers, the only ones for which a signature that does not verify is
    /// reported with a non-canonical DER encoding as a possible cause (PR #146 review, issue #83).
    /// Written out by hand so it pins the predicate in both directions; the store's seam test
    /// (<see cref="CapableKeyStoreBoundaryTests"/>) reads the same rows.
    /// </summary>
    public static TheoryData<string, KeyType, bool> SignAlgorithmsAndWhetherTheyAreNistDer() => new()
    {
        { "ed25519", KeyType.Ed25519, false },
        { "es256-der", KeyType.P256, true },
        { "es256-p1363", KeyType.P256, false },
        { "es384-der", KeyType.P384, true },
        { "es384-p1363", KeyType.P384, false },
        { "es512-der", KeyType.P521, true },
        { "es512-p1363", KeyType.P521, false },
        { "es256k", KeyType.Secp256k1, false },
        { "bls12381g1-basic", KeyType.Bls12381G1, false },
        { "bls12381g2-basic", KeyType.Bls12381G2, false },
    };

    [Theory]
    [MemberData(nameof(SignAlgorithmsAndWhetherTheyAreNistDer))]
    public async Task HostileStore_Ordinary_SignatureUnderAnotherKey_NamesDerAsACause_OnlyForTheNistDerAlgorithms(
        string id, KeyType keyType, bool isNistDer)
    {
        // A well-formed signature in the algorithm's own encoding, made by another key of the same
        // type, so verification fails on the key alone. The message may name a non-canonical DER
        // encoding as a cause only where the algorithm's encoding is DER.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, keyType);
        var other = (await inner.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "other", keyType))).Info;
        byte[]? produced = null;
        var store = new HostileCapableStore(inner)
        {
            Sign = async (request, ct) =>
                produced = await inner.SignAsync(request with { Alias = other.Alias, InstanceId = other.InstanceId }, ct),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(keyType, new KeyStoreAlgorithmId(id)));

        var message = (await FluentActions.Awaiting(() => signer.SignAsync(Payload))
            .Should().ThrowExactlyAsync<CryptographicException>()).Which.Message;

        var format = isNistDer ? EcdsaSignatureFormat.Der : EcdsaSignatureFormat.IeeeP1363;
        CapableStoreTestSupport.CryptoProvider.Verify(keyType, other.PublicKey, Payload, produced!, format)
            .Should().BeTrue("precondition: the store's signature is valid, in the algorithm's encoding, under the other key");
        message.Should().Contain("does not verify");
        const string cause = "The key store returned a signature that does not verify under this signer's public key; " +
            "the store may have signed with a different key";
        if (isNistDer)
        {
            message.Should().Contain("non-canonical DER encoding", $"'{id}' signatures are DER");
            message.Should().Be(cause + " or returned a non-canonical DER encoding.");
        }
        else
        {
            message.Should().NotContain("DER", $"'{id}' signatures are not DER");
            message.Should().Be(cause + ".");
        }
    }

    [Fact]
    public async Task HostileStore_Ordinary_ThatLiesInBothSignAndInfo_IsStillRejected()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        var other = await inner.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "other", KeyType.Ed25519));
        var store = new HostileCapableStore(inner)
        {
            Sign = (request, ct) => inner.SignAsync(request with { Alias = "other", InstanceId = other.Info.InstanceId }, ct),
            InfoLie = lied => lied with { PublicKey = other.Info.PublicKey },
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Ed25519, KeyStoreAlgorithms.Ed25519));

        (await store.GetInfoAsync(info.Alias, info.InstanceId))!.PublicKey.Should().Equal(other.Info.PublicKey,
            "precondition: the store's info really does lie");

        await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<CryptographicException>();
    }

    public static TheoryData<string, string> MeaninglessSignatures() => new()
    {
        { "es256-der", "null" },
        { "es256-der", "empty" },
        { "es256-der", "300602010102010" + "1" },       // DER for (R = 1, S = 1)
        { "es256-der", "DE" },                          // a single byte
        { "es256-p1363", "00" + new string('A', 124) }, // 63 bytes
        { "ed25519", new string('0', 128) },            // 64 zero bytes
        { "es256k", new string('F', 128) },             // R, S ≥ n
    };

    [Theory]
    [MemberData(nameof(MeaninglessSignatures))]
    public async Task HostileStore_Ordinary_MalformedOrMeaninglessSignature_IsRejected(string id, string hex)
    {
        var algorithm = new KeyStoreAlgorithmId(id);
        var keyType = id switch { "ed25519" => KeyType.Ed25519, "es256k" => KeyType.Secp256k1, _ => KeyType.P256 };
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, keyType);
        byte[]? returned = hex switch { "null" => null, "empty" => [], _ => Convert.FromHexString(hex) };
        var store = new HostileCapableStore(inner) { Sign = (_, _) => Task.FromResult(returned!) };
        var signer = new KeyInstanceSigner(store, info, SignCapability(keyType, algorithm));

        await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<CryptographicException>();
    }

    [Fact]
    public async Task HostileStore_Ordinary_ThatKeepsAndRewritesItsResult_CannotChangeWhatWasReturned()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        byte[]? retained = null;
        var store = new HostileCapableStore(inner)
        {
            Sign = async (request, ct) => retained = await inner.SignAsync(request, ct),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Ed25519, KeyStoreAlgorithms.Ed25519));

        var signature = await signer.SignAsync(Payload);
        var returned = (byte[])signature.Clone();
        Array.Fill(retained!, (byte)0x5A);

        signature.Should().Equal(returned);
        signature.Should().NotBeSameAs(retained);
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, info.PublicKey, Payload, signature).Should().BeTrue();
    }

    [Fact]
    public async Task HostileStore_Ordinary_ThatRewritesTheDataItWasHanded_IsRejected_AndTheCallersBufferIsUntouched()
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Ed25519);
        var store = new HostileCapableStore(inner)
        {
            Sign = (request, ct) =>
            {
                MemoryMarshal.TryGetArray(request.Data, out var segment).Should().BeTrue();
                Array.Fill(segment.Array!, (byte)'X', segment.Offset, segment.Count);
                return inner.SignAsync(request, ct);
            },
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Ed25519, KeyStoreAlgorithms.Ed25519));
        var callerData = (byte[])Payload.Clone();

        var act = () => signer.SignAsync(callerData);

        await act.Should().ThrowExactlyAsync<CryptographicException>(
            "the signer verifies against its own copy of the data, not the one it handed the store");
        callerData.Should().Equal(Payload, "the store never receives the caller's array");
    }

    // ------------------------------------------------------------ a hostile store: the size of what it returns

    [Theory]
    [InlineData("ed25519", KeyType.Ed25519, "exactly 64 bytes")]
    [InlineData("es256-der", KeyType.P256, "at most 72 bytes")]
    public async Task HostileStore_Ordinary_OversizedSignature_IsRefusedBeforeItIsCopied(string id, KeyType keyType, string expected)
    {
        // Review finding 3 (PR #125): the signer copied whatever the store returned before it
        // checked anything, so a 16 MiB response cost a 16 MiB copy (L28).
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, keyType);
        var oversized = new byte[16 * 1024 * 1024];
        var store = new HostileCapableStore(inner) { Sign = (_, _) => Task.FromResult(oversized) };
        var signer = new KeyInstanceSigner(store, info, SignCapability(keyType, new KeyStoreAlgorithmId(id)));

        // Warm the path once so the measurement below sees only the call under test.
        await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<CryptographicException>();

        var before = GC.GetAllocatedBytesForCurrentThread();
        Exception? thrown = null;
        try
        {
            await signer.SignAsync(Payload);
        }
        catch (Exception ex)
        {
            thrown = ex;
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        thrown.Should().BeOfType<CryptographicException>();
        allocated.Should().BeLessThan(64 * 1024, "an oversized signature must be refused before it is copied");
        thrown!.Message.Should().Contain(expected);
    }

    public static TheoryData<string, KeyType, int> DerBounds() => new()
    {
        { "es256-der", KeyType.P256, 72 },
        { "es384-der", KeyType.P384, 104 },
        { "es512-der", KeyType.P521, 141 },
    };

    [Theory]
    [MemberData(nameof(DerBounds))]
    public async Task HostileStore_Ordinary_DerOneByteOverTheBound_IsRefusedBeforeVerification_AtTheBoundItIsVerified(
        string id, KeyType keyType, int bound)
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, keyType);
        var response = Array.Empty<byte>();
        var store = new HostileCapableStore(inner) { Sign = (_, _) => Task.FromResult((byte[])response.Clone()) };
        var signer = new KeyInstanceSigner(store, info, SignCapability(keyType, new KeyStoreAlgorithmId(id)));

        response = new byte[bound + 1];
        (await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<CryptographicException>())
            .Which.Message.Should().Contain($"at most {bound} bytes");

        // At the bound the length check admits it, so the verifier is what refuses these bytes.
        response = new byte[bound];
        (await FluentActions.Awaiting(() => signer.SignAsync(Payload)).Should().ThrowExactlyAsync<CryptographicException>())
            .Which.Message.Should().NotContain("at most");
    }

    [Theory]
    [InlineData("es256-der", KeyType.P256, 32)]
    [InlineData("es384-der", KeyType.P384, 48)]
    public async Task HostileStore_Ordinary_TheLongestRealDerSignature_StillRoundTrips(string id, KeyType keyType, int coordinateLength)
    {
        // Both INTEGERs carry a leading zero: 72 bytes for P-256 and 104 for P-384, exactly the
        // bound. A bound one byte too tight would refuse a valid signature.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, keyType);
        var p1363 = keyType == KeyType.P256 ? KeyStoreAlgorithms.Es256P1363 : KeyStoreAlgorithms.Es384P1363;
        var order = keyType == KeyType.P256 ? LongestDerSignature.P256Order : LongestDerSignature.P384Order;
        var store = new HostileCapableStore(inner)
        {
            Sign = (request, ct) => LongestDerSignature.FromAsync(
                () => inner.SignAsync(request with { Algorithm = p1363 }, ct), coordinateLength, order),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(keyType, new KeyStoreAlgorithmId(id)));

        var signature = await signer.SignAsync(Payload);

        signature.Should().HaveCount(2 + 2 * (3 + coordinateLength));
        CapableStoreTestSupport.CryptoProvider.Verify(keyType, info.PublicKey, Payload, signature, EcdsaSignatureFormat.Der)
            .Should().BeTrue();
    }

    [Fact]
    public async Task HostileStore_Ordinary_A139ByteP521DerSignature_PassesTheLengthCheck_AndFailsVerification()
    {
        // 139 bytes is the longest a real P-521 DER signature can be: its values never need a
        // leading zero. A bound below it would refuse valid signatures by their length.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.P521);
        var shaped = LongestDerSignature.ShapedLikeTheLongestP521();
        shaped.Should().HaveCount(139, "precondition: r and s with top byte 0x01 give 139 bytes of DER");
        var store = new HostileCapableStore(inner) { Sign = (_, _) => Task.FromResult((byte[])shaped.Clone()) };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.P521, KeyStoreAlgorithms.Es512Der));

        await FluentActions.Awaiting(() => signer.SignAsync(Payload))
            .Should().ThrowExactlyAsync<CryptographicException>()
            .WithMessage("*does not verify under this signer's public key*", "the length check admits it; verification refuses it");
    }

    [Fact]
    public async Task RealP521DerSignatures_PassBothLengthChecks_UpToTheLongest139Bytes()
    {
        // 200 real ES512 DER signatures from the platform's ECDSA, the implementation
        // DefaultCryptoProvider signs with, over one key object: the provider imports the private
        // key on every call, which for P-521 takes seconds. About one in four has both r and s at
        // or above 2^520, which is 139 bytes of DER, so the chance that none is that long is
        // (3/4)^200, below 10^-24. Through CreateSignerAsync each passes the store's length check
        // and verification, then the signer's.
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        var parameters = ecdsa.ExportParameters(includePrivateParameters: true);
        byte[] publicKey = [(byte)(0x02 | (parameters.Q.Y![^1] & 1)), .. parameters.Q.X!];
        var signatures = Enumerable.Range(0, 200)
            .Select(_ => ecdsa.SignData(Payload, HashAlgorithmName.SHA512, DSASignatureFormat.Rfc3279DerSequence))
            .ToArray();
        signatures.Max(signature => signature.Length).Should().Be(139, "precondition: the longest real P-521 DER signature is among them");

        var next = 0;
        var crypto = new HostileCryptoProvider { SignReturns = () => (byte[])signatures[next++].Clone() };
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", crypto);
        using var pair = new KeyPair { KeyType = KeyType.P521, PublicKey = publicKey, PrivateKey = parameters.D! };
        var (alias, instanceId) = await store.ImportPairAsync("p521", pair);
        var signer = await store.CreateSignerAsync(alias, instanceId, KeyStoreAlgorithms.Es512Der);

        foreach (var expected in signatures)
        {
            var signature = await signer.SignAsync(Payload);

            signature.Should().Equal(expected, "neither the store nor the signer refuses a real signature by its length");
            CapableStoreTestSupport.CryptoProvider
                .Verify(KeyType.P521, publicKey, Payload, signature, EcdsaSignatureFormat.Der)
                .Should().BeTrue();
        }

        crypto.SignCalls.Should().Be(signatures.Length);
    }

    [Fact]
    public async Task HostileStore_Recoverable_OversizedSignature_IsRefusedBeforeItIsCopied()
    {
        // The recoverable path's counterpart to the ordinary one above: the 64-byte length is
        // checked before the signature is copied, so a 16 MiB response costs no 16 MiB copy.
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var oversized = new byte[16 * 1024 * 1024];
        var store = new HostileCapableStore(inner)
        {
            SignDigest = (_, _) => Task.FromResult(new RecoverableSignature(oversized, 0)),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        // Warm the path once so the measurement below sees only the call under test.
        await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest)).Should().ThrowExactlyAsync<CryptographicException>();

        var before = GC.GetAllocatedBytesForCurrentThread();
        Exception? thrown = null;
        try
        {
            await signer.SignDigestAsync(Digest);
        }
        catch (Exception ex)
        {
            thrown = ex;
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        thrown.Should().BeOfType<CryptographicException>().Which.Message.Should().Contain("expected a 64-byte R‖S");
        allocated.Should().BeLessThan(64 * 1024, "an oversized signature must be refused before it is copied");
    }

    // ------------------------------------------------------------ helpers

    private static KeyInstanceId NewInstanceId() => RecoverableDigestRequestTests.NewInstanceId();

    /// <summary>
    /// How a store double reports <paramref name="fault"/>: thrown from the call itself
    /// (<c>sync</c>), as an already-faulted task (<c>faulted</c>), or thrown by the task after it
    /// yields (<c>yield</c>).
    /// </summary>
    private static Task<T> Deliver<T>(string delivery, Exception fault) => delivery switch
    {
        "sync" => throw fault,
        "faulted" => Task.FromException<T>(fault),
        "yield" => ThrowAfterYieldingAsync<T>(fault),
        _ => throw new ArgumentOutOfRangeException(nameof(delivery), delivery, null),
    };

    private static async Task<T> ThrowAfterYieldingAsync<T>(Exception fault)
    {
        await Task.Yield();
        throw fault;
    }

    private static Exception NewStoreFault(string kind) => kind switch
    {
        nameof(ArgumentException) => new ArgumentException("refused", "request"),
        nameof(ArgumentNullException) => new ArgumentNullException("request"),
        nameof(ArgumentOutOfRangeException) => new ArgumentOutOfRangeException("request"),
        nameof(DuplicateWaitObjectException) => new DuplicateWaitObjectException("request"),
        nameof(OperationCanceledException) => new OperationCanceledException("a cancellation nobody asked for"),
        "OperationCanceledException carrying another, cancelled token" =>
            new OperationCanceledException("a cancellation of something else", new CancellationToken(canceled: true)),
        nameof(TaskCanceledException) => new TaskCanceledException("a cancellation nobody asked for"),
        nameof(ObjectDisposedException) => new ObjectDisposedException("a session the signer cannot see"),
        nameof(NullReferenceException) => new NullReferenceException(),
        nameof(NotSupportedException) => new NotSupportedException(),
        nameof(InvalidOperationException) => new InvalidOperationException(),
        // Not unwrapped: a KeyStoreException inside one is not the store's signal.
        nameof(AggregateException) => new AggregateException(
            new KeyStoreException(KeyStoreError.Throttled, "inside", TimeSpan.FromSeconds(3), null)),
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null),
    };

    private static async Task<StoredKeyInfo> SeedInfoAsync(CapableInMemoryKeyStore store, KeyType keyType)
    {
        var result = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), $"k-{keyType}", keyType));
        return result.Info;
    }

    private static RecoverableSignature Sign(KeyPair keyPair, ReadOnlySpan<byte> digest)
    {
        var digestCopy = digest.ToArray();
        var (signature, recoveryId) = keyPair.WithPrivateKey(privateKey => Secp256k1Recoverable.Sign(privateKey, digestCopy));
        return new RecoverableSignature(signature, recoveryId);
    }

    private static async Task AssertSignsUnderAsync(KeyInstanceSigner signer, byte[] publicKey)
    {
        var signature = await signer.SignAsync(Payload);
        CapableStoreTestSupport.CryptoProvider
            .Verify(KeyType.Secp256k1, publicKey, Payload, signature, EcdsaSignatureFormat.IeeeP1363)
            .Should().BeTrue();
        var recoverable = await signer.SignDigestAsync(Digest);
        Secp256k1Recoverable.RecoverPublicKey(Digest, recoverable.Signature64, recoverable.RecoveryId, compressed: true)
            .Should().Equal(publicKey);
    }

    /// <summary>A store call and the honest store behind it, for overrides that start from an honest result.</summary>
    private sealed record DigestCall(KeySignDigestRequest Request, CapableInMemoryKeyStore Inner);

    private static async Task AssertRecoverableRejectedAsync(
        Func<DigestCall, CancellationToken, Task<RecoverableSignature>> produce, string? expectedMessageFragment = null)
    {
        using var inner = CapableStoreTestSupport.NewStore();
        var info = await SeedInfoAsync(inner, KeyType.Secp256k1);
        var store = new HostileCapableStore(inner)
        {
            SignDigest = (request, ct) => produce(new DigestCall(request, inner), ct),
        };
        var signer = new KeyInstanceSigner(store, info, SignCapability(KeyType.Secp256k1, KeyStoreAlgorithms.Es256K));

        var thrown = await FluentActions.Awaiting(() => signer.SignDigestAsync(Digest))
            .Should().ThrowExactlyAsync<CryptographicException>();
        if (expectedMessageFragment is not null)
            thrown.Which.Message.Should().Contain(expectedMessageFragment);
    }

    private static Task AssertRecoverableRejectedAsync(
        Func<KeySignDigestRequest, CancellationToken, Task<RecoverableSignature>> produce)
        => AssertRecoverableRejectedAsync((call, ct) => produce(call.Request, ct));
}

/// <summary>
/// An <see cref="ICapableKeyStore"/> that delegates every member to a real
/// <see cref="CapableInMemoryKeyStore"/>, except where a test overrides the two signing members or
/// rewrites the infos it reports. It counts every call, so a test can assert the signer did not
/// reach the store at all.
/// </summary>
internal sealed class HostileCapableStore(CapableInMemoryKeyStore inner) : ICapableKeyStore
{
    private int _calls;

    /// <summary>Replaces <see cref="SignAsync(KeySignRequest, CancellationToken)"/>, when set.</summary>
    internal Func<KeySignRequest, CancellationToken, Task<byte[]>>? Sign { get; init; }

    /// <summary>Replaces <see cref="SignDigestAsync(KeySignDigestRequest, CancellationToken)"/>, when set.</summary>
    internal Func<KeySignDigestRequest, CancellationToken, Task<RecoverableSignature>>? SignDigest { get; init; }

    /// <summary>Rewrites every info the query members report, when set.</summary>
    internal Func<StoredKeyInfo, StoredKeyInfo>? InfoLie { get; init; }

    internal int Calls => Volatile.Read(ref _calls);

    public KeyStoreNamespaceId NamespaceId => Count(inner.NamespaceId);

    public Task<KeyStoreCapabilitySet> GetCapabilitiesAsync(CancellationToken ct = default) => Count(inner.GetCapabilitiesAsync(ct));

    public Task<KeyMutationResult> GenerateAsync(KeyGenerateRequest request, CancellationToken ct = default) => Count(inner.GenerateAsync(request, ct));

    public Task<KeyMutationResult> ImportAsync(KeyImportRequest request, CancellationToken ct = default) => Count(inner.ImportAsync(request, ct));

    public Task<KeyDeleteResult> DeleteAsync(KeyDeleteRequest request, CancellationToken ct = default) => Count(inner.DeleteAsync(request, ct));

    public Task<KeyMutationOutcome?> GetMutationOutcomeAsync(KeyMutationKind kind, KeyOperationId operationId, CancellationToken ct = default)
        => Count(inner.GetMutationOutcomeAsync(kind, operationId, ct));

    public async Task<StoredKeyInfo?> GetInfoAsync(string alias, KeyInstanceId instanceId, CancellationToken ct = default)
    {
        Count(0);
        var info = await inner.GetInfoAsync(alias, instanceId, ct);
        return info is null || InfoLie is null ? info : InfoLie(info);
    }

    public async Task<IReadOnlyList<StoredKeyInfo>> ListKeysAsync(CancellationToken ct = default)
    {
        Count(0);
        var infos = await inner.ListKeysAsync(ct);
        return InfoLie is null ? infos : infos.Select(InfoLie).ToArray();
    }

    public Task<byte[]> SignAsync(KeySignRequest request, CancellationToken ct = default)
    {
        Count(0);
        return Sign is { } sign ? sign(request, ct) : inner.SignAsync(request, ct);
    }

    public Task<RecoverableSignature> SignDigestAsync(KeySignDigestRequest request, CancellationToken ct = default)
    {
        Count(0);
        return SignDigest is { } signDigest ? signDigest(request, ct) : inner.SignDigestAsync(request, ct);
    }

    public Task<ISigner> CreateSignerAsync(string alias, KeyInstanceId instanceId, KeyStoreAlgorithmId algorithm, CancellationToken ct = default)
        => Count(inner.CreateSignerAsync(alias, instanceId, algorithm, ct));

    public Task<byte[]> SignBbsAsync(KeyBbsSignRequest request, CancellationToken ct = default) => Count(inner.SignBbsAsync(request, ct));

    public Task<byte[]> DeriveSharedSecretAsync(KeyAgreementRequest request, CancellationToken ct = default)
        => Count(inner.DeriveSharedSecretAsync(request, ct));

    public Task<StoredKeyInfo?> GetInfoAsync(string alias, CancellationToken ct = default) => Count(inner.GetInfoAsync(alias, ct));

    private T Count<T>(T value)
    {
        Interlocked.Increment(ref _calls);
        return value;
    }
}
