using System.Globalization;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #117 — <see cref="ICapableKeyStore.SignDigestAsync(KeySignDigestRequest, CancellationToken)"/>
/// on the reference store: the request-based replacement for the alias-only
/// <c>IKeyStore.SignDigestAsync</c> removed in 2.0.0 (issue #118). The digest is signed as-is, the result is a 64-byte
/// low-S <c>R‖S</c> plus the raw recovery id, and the store checks every result (shape, low-S,
/// recovery to the instance's advertised public key) before returning it (FR-7b rule 11).
/// </summary>
/// <remarks>
/// The store's producer is the library's own <see cref="Secp256k1Recoverable.Sign"/>, which never
/// returns a bad signature. The hostile-producer cases therefore run through the store's internal
/// <c>RecoverableSignOverride</c> seam, so they exercise the real check rather than a copy of it.
/// </remarks>
public class RecoverableDigestRequestTests
{
    // secp256k1 group order n, per SEC 2 §2.4.1.
    internal static readonly BigInteger CurveOrderN = BigInteger.Parse(
        "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        NumberStyles.HexNumber);

    private static readonly byte[] Digest = SHA256.HashData("the digest the caller computed"u8);

    // ------------------------------------------------------------ the operation itself

    [Fact]
    public async Task SignDigestAsync_RecoversToTheInstancePublicKey_LowS_AndDeterministic()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var created = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));

        var first = await store.SignDigestAsync(new KeySignDigestRequest("evm", created.Info.InstanceId, Digest));
        var second = await store.SignDigestAsync(new KeySignDigestRequest("evm", created.Info.InstanceId, Digest));

        first.Signature64.Should().HaveCount(64);
        first.RecoveryId.Should().BeInRange(0, 3);
        Secp256k1Recoverable.RecoverPublicKey(Digest, first.Signature64, first.RecoveryId, compressed: true)
            .Should().Equal(created.Info.PublicKey, "the signature must speak for the instance's advertised key");
        SValue(first.Signature64).Should().BeLessThanOrEqualTo(CurveOrderN / 2, "the result is low-S normalized");
        second.Signature64.Should().Equal(first.Signature64, "the reference store signs with RFC 6979 nonces");
        second.RecoveryId.Should().Be(first.RecoveryId);
    }

    [Fact]
    public async Task SignDigestAsync_Eip155ExampleTransaction_MatchesThePublishedVector_ThroughTheRequestPath()
    {
        // EIP-155 "Example" (https://eips.ethereum.org/EIPS/eip-155): the example transaction's
        // signing hash, signed with private key 0x4646…46, yields r and s below and v = 37 on
        // chain id 1, so the raw recovery id is 37 - 35 - 2·1 = 0. Pinned against the published
        // values, imported through the request-based path.
        var privateKey = Convert.FromHexString("4646464646464646464646464646464646464646464646464646464646464646");
        var signingHash = Convert.FromHexString("daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53");
        var expectedR = ToBigEndian32(BigInteger.Parse(
            "18515461264373351373200002665853028612451056578545711640558177340181847433846"));
        var expectedS = ToBigEndian32(BigInteger.Parse(
            "46948507304638947509940763649030358759909902576025900602547168820602576006531"));
        using var keyPair = CapableStoreTestSupport.KeyGenerator.FromPrivateKey(KeyType.Secp256k1, privateKey);

        using var store = CapableStoreTestSupport.NewStore();
        var imported = await store.ImportAsync(new KeyImportRequest(
            CapableStoreTestSupport.NewOperationId(), "eip155",
            TransferableKeyMaterial.FromRawKey(KeyType.Secp256k1, keyPair.PublicKey, privateKey)));

        var signature = await store.SignDigestAsync(
            new KeySignDigestRequest("eip155", imported.Info.InstanceId, signingHash));

        signature.Signature64.AsSpan(0, 32).ToArray().Should().Equal(expectedR);
        signature.Signature64.AsSpan(32, 32).ToArray().Should().Equal(expectedS);
        signature.RecoveryId.Should().Be(0);
    }

    [Fact]
    public async Task SignDigestAsync_AllZeroDigest_IsSigned()
    {
        // The digest is opaque: an all-zero digest is valid ECDSA input, not an argument fault.
        using var store = CapableStoreTestSupport.NewStore();
        var created = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));
        var zero = new byte[32];

        var signature = await store.SignDigestAsync(new KeySignDigestRequest("evm", created.Info.InstanceId, zero));

        Secp256k1Recoverable.RecoverPublicKey(zero, signature.Signature64, signature.RecoveryId, compressed: true)
            .Should().Equal(created.Info.PublicKey);
    }

    [Fact]
    public async Task SignDigestAsync_SignsTheBytesAtCallTime_NotALaterRewriteOfTheCallersArray()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var created = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));
        var callerDigest = (byte[])Digest.Clone();

        var signature = await store.SignDigestAsync(new KeySignDigestRequest("evm", created.Info.InstanceId, callerDigest));
        Array.Clear(callerDigest);

        Secp256k1Recoverable.RecoverPublicKey(Digest, signature.Signature64, signature.RecoveryId, compressed: true)
            .Should().Equal(created.Info.PublicKey);
    }

    // ------------------------------------------------------------ discovery honesty

    [Fact]
    public async Task SignDigest_IsAdvertisedForSecp256k1Only_WithNoAlgorithm_AndA32ByteBound()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var capabilities = await store.GetCapabilitiesAsync();

        var capability = capabilities.Find(KeyType.Secp256k1, KeyStoreOperation.SignDigest);
        capability.Should().NotBeNull();
        capability!.Algorithm.Should().BeNull("digest signing selects no algorithm identifier");
        capability.MaxInputBytes.Should().Be(32, "the bound measures the digest, which is always 32 bytes");

        foreach (var keyType in Enum.GetValues<KeyType>().Where(t => t != KeyType.Secp256k1))
            capabilities.Find(keyType, KeyStoreOperation.SignDigest).Should().BeNull($"{keyType} has no recovery id");
        capabilities.Capabilities.Where(c => c.Operation == KeyStoreOperation.SignDigest)
            .Should().ContainSingle("digest signing is advertised exactly once");
    }

    [Fact]
    public void ASignDigestCapability_RejectsAnAlgorithm()
    {
        FluentActions.Invoking(() => new KeyStoreCapability(
                KeyType.Secp256k1, KeyStoreOperation.SignDigest, KeyStoreAlgorithms.Es256K, 32))
            .Should().ThrowExactly<ArgumentException>("SignDigest selects no algorithm, like Generate and Import");
        FluentActions.Invoking(() => new KeyStoreCapability(KeyType.Secp256k1, KeyStoreOperation.SignDigest, null, 32))
            .Should().NotThrow();
        var generate = new KeyStoreCapability(KeyType.Secp256k1, KeyStoreOperation.Generate, null, 32);
        FluentActions.Invoking(() => generate with { Operation = KeyStoreOperation.SignDigest }).Should().NotThrow();
        var sign = new KeyStoreCapability(KeyType.Secp256k1, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es256K, 32);
        FluentActions.Invoking(() => sign with { Operation = KeyStoreOperation.SignDigest })
            .Should().ThrowExactly<ArgumentException>("the Sign capability's algorithm would be left on a SignDigest one");
    }

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.X25519)]
    public async Task SignDigestAsync_KeyThatIsNotSecp256k1_IsUnsupported_AndTheProducerIsNotInvoked(KeyType keyType)
    {
        var calls = 0;
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = (privateKey, digest) =>
            {
                calls++;
                return Secp256k1Recoverable.Sign(privateKey, digest);
            },
        };
        var (alias, instanceId) = await store.SeedAsync("k", keyType);

        var act = () => store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, Digest));

        (await act.Should().ThrowExactlyAsync<KeyStoreException>())
            .Which.Error.Should().Be(KeyStoreError.Unsupported);
        calls.Should().Be(0, "an unadvertised combination is refused before anything is signed");
    }

    // ------------------------------------------------------------ instance identity and scoping

    [Fact]
    public async Task SignDigestAsync_UnknownAlias_IsKeyNotFound()
    {
        using var store = CapableStoreTestSupport.NewStore();

        var act = () => store.SignDigestAsync(new KeySignDigestRequest("missing", NewInstanceId(), Digest));

        await act.Should().ThrowExactlyAsync<KeyNotFoundException>();
    }

    [Fact]
    public async Task SignDigestAsync_StaleInstance_IsKeyNotFound_AndTheNewInstanceStillSigns()
    {
        using var store = CapableStoreTestSupport.NewStore();
        var stale = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));
        await store.DeleteAsync(new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), "evm", stale.Info.InstanceId));
        var current = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));

        var act = () => store.SignDigestAsync(new KeySignDigestRequest("evm", stale.Info.InstanceId, Digest));

        await act.Should().ThrowExactlyAsync<KeyNotFoundException>(
            "a stale instance must fail rather than sign under the key that now answers to the alias");
        var signature = await store.SignDigestAsync(new KeySignDigestRequest("evm", current.Info.InstanceId, Digest));
        Secp256k1Recoverable.RecoverPublicKey(Digest, signature.Signature64, signature.RecoveryId, compressed: true)
            .Should().Equal(current.Info.PublicKey);
    }

    [Fact]
    public async Task SignDigestAsync_FromANeighbourNamespace_IsKeyNotFound()
    {
        using var backend = new InMemoryKeyStoreBackend();
        using var tenantA = CapableStoreTestSupport.NewStore(backend, "tenant-a");
        using var tenantB = CapableStoreTestSupport.NewStore(backend, "tenant-b");
        var (alias, instanceId) = await tenantA.SeedAsync("evm", KeyType.Secp256k1);

        var act = () => tenantB.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, Digest));

        await act.Should().ThrowExactlyAsync<KeyNotFoundException>();
    }

    // ------------------------------------------------------------ NFR-3: the request

    [Fact]
    public async Task SignDigestAsync_NullRequest_IsArgumentNull()
    {
        using var store = CapableStoreTestSupport.NewStore();

        var act = () => store.SignDigestAsync((KeySignDigestRequest)null!);

        await act.Should().ThrowExactlyAsync<ArgumentNullException>().WithParameterName("request");
    }

    [Fact]
    public async Task SignDigestAsync_NullAlias_IsArgumentNull_NamingTheRequest()
    {
        using var store = CapableStoreTestSupport.NewStore();

        var act = () => store.SignDigestAsync(new KeySignDigestRequest(null!, NewInstanceId(), Digest));

        await act.Should().ThrowExactlyAsync<ArgumentNullException>().WithParameterName("request");
    }

    /// <summary>
    /// Malformed but non-null aliases. Iterated in the test body rather than passed as theory
    /// data: xUnit's theory-data serialization rewrites a lone surrogate into U+FFFD, a legal
    /// character, and the case would silently test nothing.
    /// </summary>
    internal static readonly string[] MalformedAliases =
    [
        "",
        "control\u0000char",
        "line\nbreak",
        "lone\uD800surrogate",
        "\uDC00",
        new string('中', 200), // 600 UTF-8 bytes against a 512-byte bound
    ];

    [Fact]
    public async Task SignDigestAsync_MalformedAlias_IsAnArgumentFault_NamingTheRequest()
    {
        using var store = CapableStoreTestSupport.NewStore();

        for (var i = 0; i < MalformedAliases.Length; i++)
        {
            var alias = MalformedAliases[i];
            var act = () => store.SignDigestAsync(new KeySignDigestRequest(alias, NewInstanceId(), Digest));

            await act.Should().ThrowExactlyAsync<ArgumentException>($"malformed alias #{i} must be refused")
                .WithParameterName("request");
        }
    }

    [Fact]
    public async Task SignDigestAsync_DefaultInstanceId_IsAnArgumentFault_NamingTheRequest()
    {
        using var store = CapableStoreTestSupport.NewStore();

        var act = () => store.SignDigestAsync(new KeySignDigestRequest("evm", default, Digest));

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public async Task SignDigestAsync_DigestNot32Bytes_IsAnArgumentFault_NamingTheRequest(int length)
    {
        var calls = 0;
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = (privateKey, digest) =>
            {
                calls++;
                return Secp256k1Recoverable.Sign(privateKey, digest);
            },
        };
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);

        var act = () => store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, new byte[length]));

        (await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request"))
            .WithMessage("*Digest32*");
        calls.Should().Be(0);
    }

    [Fact]
    public async Task SignDigestAsync_WithExpressions_CannotSmugglePastTheEntryChecks()
    {
        // The record validates nothing itself (like KeySignRequest), so `with` can build any
        // shape; the store's entry checks are what refuse it.
        using var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var valid = new KeySignDigestRequest(alias, instanceId, Digest);

        await FluentActions.Awaiting(() => store.SignDigestAsync(valid with { Digest32 = new byte[31] }))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
        await FluentActions.Awaiting(() => store.SignDigestAsync(valid with { InstanceId = default }))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
        await FluentActions.Awaiting(() => store.SignDigestAsync(valid with { Alias = "bad\u0001" }))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
        await FluentActions.Awaiting(() => store.SignDigestAsync(valid with { Alias = null! }))
            .Should().ThrowExactlyAsync<ArgumentNullException>().WithParameterName("request");
        (await store.SignDigestAsync(valid)).Signature64.Should().HaveCount(64, "the unmodified request still signs");
    }

    // ------------------------------------------------------------ precedence: arguments, disposal, cancellation

    [Fact]
    public async Task SignDigestAsync_ArgumentFault_IsReportedAheadOfDisposal()
    {
        var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        store.Dispose();

        var act = () => store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, new byte[31]));

        await act.Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
    }

    [Fact]
    public async Task SignDigestAsync_DisposedStore_IsObjectDisposed_AheadOfCancellation()
    {
        var store = CapableStoreTestSupport.NewStore();
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        store.Dispose();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await FluentActions.Awaiting(() => store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, Digest)))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, Digest), cts.Token))
            .Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task SignDigestAsync_PreCancelled_ThrowsBeforeTheProducer_AndAheadOfAMissingKeyOrAWrongKeyType()
    {
        var calls = 0;
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = (privateKey, digest) =>
            {
                calls++;
                return Secp256k1Recoverable.Sign(privateKey, digest);
            },
        };
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        var (p256Alias, p256Instance) = await store.SeedAsync("p256", KeyType.P256);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        foreach (var request in new[]
                 {
                     new KeySignDigestRequest(alias, instanceId, Digest),
                     new KeySignDigestRequest("missing", NewInstanceId(), Digest),
                     // Only the stored key reveals its type, so the cancellation wins here too.
                     new KeySignDigestRequest(p256Alias, p256Instance, Digest),
                 })
        {
            var thrown = await FluentActions.Awaiting(() => store.SignDigestAsync(request, cts.Token))
                .Should().ThrowExactlyAsync<OperationCanceledException>();
            thrown.Which.CancellationToken.Should().Be(cts.Token);
        }

        calls.Should().Be(0, "a token cancelled before the call stops it before the producer");
    }

    [Fact]
    public async Task SignDigestAsync_CancelledWhileTheProducerRuns_StillReturnsTheSignature()
    {
        using var cts = new CancellationTokenSource();
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = (privateKey, digest) =>
            {
                cts.Cancel();
                return Secp256k1Recoverable.Sign(privateKey, digest);
            },
        };
        var created = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));

        var signature = await store.SignDigestAsync(new KeySignDigestRequest("evm", created.Info.InstanceId, Digest), cts.Token);

        Secp256k1Recoverable.RecoverPublicKey(Digest, signature.Signature64, signature.RecoveryId, compressed: true)
            .Should().Equal(created.Info.PublicKey, "the producer takes no token; once invoked, cancellation does not stop it");
    }

    // ------------------------------------------------------------ hostile producer (rule 11, through the seam)

    [Fact]
    public async Task HostileProducer_SignatureUnderAnotherKey_IsUnavailable()
    {
        using var other = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var otherPrivateKey = other.PrivateKey;
        await AssertUnavailableAsync((_, digest) => Secp256k1Recoverable.Sign(otherPrivateKey, digest));
    }

    public static TheoryData<int?> MalformedSignatureLengths() => new() { null, 0, 63, 65 };

    [Theory]
    [MemberData(nameof(MalformedSignatureLengths))]
    public async Task HostileProducer_SignatureNot64Bytes_IsUnavailable(int? length)
    {
        await AssertUnavailableAsync((privateKey, digest) =>
        {
            var (signature, recoveryId) = Secp256k1Recoverable.Sign(privateKey, digest);
            if (length is not { } n)
                return (null!, recoveryId);

            var resized = new byte[n];
            signature.AsSpan(0, Math.Min(n, 64)).CopyTo(resized);
            return (resized, recoveryId);
        });
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(4)]
    [InlineData(27)]
    public async Task HostileProducer_RecoveryIdOutside0To3_IsUnavailable(int recoveryId)
    {
        var thrown = await AssertUnavailableAsync(
            (privateKey, digest) => (Secp256k1Recoverable.Sign(privateKey, digest).Signature64, recoveryId));

        // Recovery would refuse these too; the message shows the shape check refused them first.
        thrown.InnerException.Should().BeOfType<CryptographicException>().Which.Message.Should().Contain("malformed");
    }

    [Fact]
    public async Task HostileProducer_HighSTwinThatStillRecoversToTheRightKey_IsUnavailable()
    {
        (byte[], int) Twin(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> digest)
        {
            var (signature, recoveryId) = Secp256k1Recoverable.Sign(privateKey, digest);
            return HighSTwin(signature, recoveryId);
        }

        // Precondition: the twin really does recover to the stored key, so only the low-S rule
        // can refuse it.
        using var keyPair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var (twin, twinId) = keyPair.WithPrivateKey(privateKey => Twin(privateKey, Digest));
        Secp256k1Recoverable.RecoverPublicKey(Digest, twin, twinId, compressed: true).Should().Equal(keyPair.PublicKey);
        SValue(twin).Should().BeGreaterThan(CurveOrderN / 2);

        var thrown = await AssertUnavailableAsync(Twin);
        thrown.InnerException.Should().BeOfType<CryptographicException>().Which.Message.Should().Contain("low-S");
    }

    [Theory]
    [InlineData("R")]
    [InlineData("S")]
    public async Task HostileProducer_ZeroScalar_IsUnavailable(string scalar)
    {
        await AssertUnavailableAsync((privateKey, digest) =>
        {
            var (signature, recoveryId) = Secp256k1Recoverable.Sign(privateKey, digest);
            Array.Clear(signature, scalar == "R" ? 0 : 32, 32);
            return (signature, recoveryId);
        });
    }

    [Fact]
    public async Task HostileProducer_ThatKeepsAndLaterRewritesItsResult_CannotChangeWhatWasReturned()
    {
        byte[]? retained = null;
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = (privateKey, digest) =>
            {
                var produced = Secp256k1Recoverable.Sign(privateKey, digest);
                retained = produced.Signature64;
                return produced;
            },
        };
        var created = await store.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "evm", KeyType.Secp256k1));

        var signature = await store.SignDigestAsync(new KeySignDigestRequest("evm", created.Info.InstanceId, Digest));
        var returned = (byte[])signature.Signature64.Clone();
        Array.Fill(retained!, (byte)0xAB);

        signature.Signature64.Should().Equal(returned, "the store returns a copy the producer cannot reach");
        signature.Signature64.Should().NotBeSameAs(retained);
        Secp256k1Recoverable.RecoverPublicKey(Digest, signature.Signature64, signature.RecoveryId, compressed: true)
            .Should().Equal(created.Info.PublicKey);
    }

    [Fact]
    public async Task HostileProducer_ThatRewritesItsDigestCopyAndSignsTheRewrite_IsUnavailable_AndTheCallersDigestIsUntouched()
    {
        var rewrite = SHA256.HashData("a different statement"u8);
        var callerDigest = (byte[])Digest.Clone();
        var signedRewrite = false;

        var thrown = await AssertUnavailableAsync((privateKey, digest) =>
        {
            // A read-only span still points at a writable array.
            var writable = MemoryMarshal.CreateSpan(ref MemoryMarshal.GetReference(digest), digest.Length);
            rewrite.CopyTo(writable);
            signedRewrite = digest.SequenceEqual(rewrite);
            return Secp256k1Recoverable.Sign(privateKey, digest);
        }, callerDigest);

        signedRewrite.Should().BeTrue("the producer really did sign its rewrite");
        thrown.InnerException.Should().BeOfType<CryptographicException>(
            "the store checks against its own digest snapshot, not the producer's copy");
        callerDigest.Should().Equal(Digest, "the producer never sees the caller's array");
    }

    public static TheoryData<string> ProducerFaults() => new()
    {
        "ArgumentException(privateKey)", "CryptographicException", "KeyStoreException(Throttled)",
        "OperationCanceledException with a live token", "ObjectDisposedException with a live store",
        "InvalidOperationException",
    };

    [Theory]
    [MemberData(nameof(ProducerFaults))]
    public async Task HostileProducer_Exception_IsUnavailable_WithTheOriginalAsInner(string fault)
    {
        Exception original = fault switch
        {
            "ArgumentException(privateKey)" => new ArgumentException("bad scalar", "privateKey"),
            "CryptographicException" => new CryptographicException("backend"),
            "KeyStoreException(Throttled)" => new KeyStoreException(KeyStoreError.Throttled, "slow down", TimeSpan.FromSeconds(5), null),
            "OperationCanceledException with a live token" => new OperationCanceledException("invented"),
            "ObjectDisposedException with a live store" => new ObjectDisposedException("vendor session"),
            "InvalidOperationException" => new InvalidOperationException("anything else"),
            _ => throw new ArgumentOutOfRangeException(nameof(fault)),
        };

        var thrown = await AssertUnavailableAsync((_, _) => throw original);

        thrown.InnerException.Should().BeSameAs(original);
        thrown.RetryAfter.Should().BeNull("the producer's retry hint describes the producer, not the store");
    }

    [Fact]
    public async Task HostileProducer_CancellationTheCallerReallyRequested_PassesThrough()
    {
        using var cts = new CancellationTokenSource();
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = (_, _) =>
            {
                cts.Cancel();
                throw new OperationCanceledException(cts.Token);
            },
        };
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);

        var act = () => store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, Digest), cts.Token);

        (await act.Should().ThrowExactlyAsync<OperationCanceledException>())
            .Which.CancellationToken.Should().Be(cts.Token);
    }

    [Fact]
    public async Task HostileProducer_DisposalThatReallyHappened_PassesThrough()
    {
        using var backend = new InMemoryKeyStoreBackend();
        CapableInMemoryKeyStore? self = null;
        using var store = new CapableInMemoryKeyStore(
            backend, new KeyStoreNamespaceId("ns"), CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = (_, _) =>
            {
                self!.Dispose();
                throw new ObjectDisposedException(nameof(CapableInMemoryKeyStore));
            },
        };
        self = store;
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);

        var act = () => store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, Digest));

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task HostileProducer_ThatCallsBackIntoTheStore_IsRefused_AndReportedAsUnavailable()
    {
        CapableInMemoryKeyStore? self = null;
        KeyInstanceId seeded = default;
        Exception? nested = null;
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = (_, _) =>
            {
                // A nested delete would wipe the key this borrow is reading.
                nested = Record.Exception(() => self!.DeleteAsync(
                    new KeyDeleteRequest(CapableStoreTestSupport.NewOperationId(), "evm", seeded)).GetAwaiter().GetResult());
                throw nested ?? new InvalidOperationException("re-entry was not refused");
            },
        };
        self = store;
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);
        seeded = instanceId;

        var act = () => store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, Digest));

        var thrown = await act.Should().ThrowExactlyAsync<KeyStoreException>();
        thrown.Which.Error.Should().Be(KeyStoreError.Unavailable);
        nested.Should().BeOfType<InvalidOperationException>().Which.Message.Should().Contain("re-entered");
        (await store.GetInfoAsync(alias, instanceId)).Should().NotBeNull("the nested delete did not happen");
    }

    [Fact]
    public async Task StoredPairWhoseHalvesDoNotMatch_IsUnavailable()
    {
        // The advertised public key belongs to a different private key than the one that signs.
        // No public path stores such a pair any more (the removed alias-only import did; every
        // import now validates), so the pair is planted in the backend: the store's check on its
        // own state is what is under test, and it must still refuse.
        using var key = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        using var otherKey = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns");
        var instanceId = CapableStoreTestSupport.PlantUnchecked(backend, "ns", "mismatched", new KeyPair
        {
            KeyType = KeyType.Secp256k1,
            PublicKey = otherKey.PublicKey,
            PrivateKey = key.PrivateKey,
        });

        var act = () => store.SignDigestAsync(new KeySignDigestRequest("mismatched", instanceId, Digest));

        var thrown = await act.Should().ThrowExactlyAsync<KeyStoreException>();
        thrown.Which.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.Which.InnerException.Should().BeOfType<CryptographicException>();
    }

    [Fact]
    public async Task StoredPairWithAZeroScalar_IsUnavailable()
    {
        // Planted for the same reason as above: no public path stores an invalid scalar.
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns");
        using var key = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Secp256k1);
        var instanceId = CapableStoreTestSupport.PlantUnchecked(backend, "ns", "zero-scalar", new KeyPair
        {
            KeyType = KeyType.Secp256k1,
            PublicKey = key.PublicKey,
            PrivateKey = new byte[32],
        });

        var act = () => store.SignDigestAsync(new KeySignDigestRequest("zero-scalar", instanceId, Digest));

        var thrown = await act.Should().ThrowExactlyAsync<KeyStoreException>();
        thrown.Which.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.Which.InnerException.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("privateKey");
    }

    // ------------------------------------------------------------ helpers

    internal static KeyInstanceId NewInstanceId() => new(Guid.NewGuid().ToString("N"));

    internal static BigInteger SValue(byte[] signature64) =>
        new(signature64.AsSpan(32, 32), isUnsigned: true, isBigEndian: true);

    /// <summary>The malleated twin (R, n − S) with the recovery parity flipped: it recovers to the same key.</summary>
    internal static (byte[] Signature64, int RecoveryId) HighSTwin(byte[] signature64, int recoveryId)
    {
        var twin = (byte[])signature64.Clone();
        ToBigEndian32(CurveOrderN - SValue(signature64)).CopyTo(twin, 32);
        return (twin, recoveryId ^ 1);
    }

    internal static byte[] ToBigEndian32(BigInteger value)
    {
        var raw = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        raw.Length.Should().BeLessThanOrEqualTo(32);
        var padded = new byte[32];
        raw.CopyTo(padded, 32 - raw.Length);
        return padded;
    }

    /// <summary>
    /// Signs <paramref name="callerDigest"/> (or <see cref="Digest"/>) through a store whose producer is
    /// <paramref name="producer"/>, and asserts the result is refused as
    /// <see cref="KeyStoreError.Unavailable"/>. Returns the exception.
    /// </summary>
    private static async Task<KeyStoreException> AssertUnavailableAsync(
        Func<ReadOnlySpan<byte>, ReadOnlySpan<byte>, (byte[] Signature64, int RecoveryId)> producer,
        byte[]? callerDigest = null)
    {
        using var store = new CapableInMemoryKeyStore(CapableStoreTestSupport.KeyGenerator, CapableStoreTestSupport.CryptoProvider)
        {
            RecoverableSignOverride = producer,
        };
        var (alias, instanceId) = await store.SeedAsync("evm", KeyType.Secp256k1);

        var act = () => store.SignDigestAsync(new KeySignDigestRequest(alias, instanceId, callerDigest ?? Digest));

        var thrown = await act.Should().ThrowExactlyAsync<KeyStoreException>();
        thrown.Which.Error.Should().Be(KeyStoreError.Unavailable);
        return thrown.Which;
    }
}
