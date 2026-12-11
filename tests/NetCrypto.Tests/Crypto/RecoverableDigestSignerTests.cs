using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// FR-12b acceptance tests for <see cref="IRecoverableDigestSigner"/> /
/// <see cref="RecoverableSignature"/> through <see cref="KeyPairSigner"/>, the in-memory
/// implementation over <see cref="Secp256k1Recoverable"/> (issue #21).
/// The FR-12 boundary is unchanged: raw recovery id only, no keccak, no EVM v-encoding.
/// </summary>
/// <remarks>
/// The key-store paths live with the request-based surface that replaced the alias-only one
/// (issue #118): <see cref="ICapableKeyStore.SignDigestAsync(KeySignDigestRequest, CancellationToken)"/>
/// in <c>RecoverableDigestRequestTests</c>, and <see cref="KeyInstanceSigner"/>, the signer
/// <see cref="ICapableKeyStore.CreateSignerAsync(string, KeyInstanceId, KeyStoreAlgorithmId, CancellationToken)"/>
/// returns, in <c>KeyInstanceSignerTests</c> and <c>KeyInstanceSignerAcceptanceTests</c>.
/// </remarks>
public class RecoverableDigestSignerTests
{
    // secp256k1 group order n, per SEC 2 §2.4.1 ("Recommended Parameters secp256k1").
    private static readonly BigInteger CurveOrderN = BigInteger.Parse(
        "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        NumberStyles.HexNumber);

    private static readonly BigInteger HalfCurveOrder = CurveOrderN / 2;

    private readonly DefaultKeyGenerator _keyGen = new();
    private readonly DefaultCryptoProvider _crypto = new();

    // --- PR #125 re-review: KeyPairSigner must not break the interface's recovery guarantee ---

    [Fact]
    public async Task KeyPairSigner_ThroughTheInterface_MismatchedKeyPairHalves_AreRejected_NotSignedForAnotherKey()
    {
        // A KeyPair is caller-assembled: its public half can belong to another key. The interface
        // promises a signature that recovers to PublicKey, so the signer refuses rather than
        // return one that recovers to the private key's own public key.
        using var a = _keyGen.Generate(KeyType.Secp256k1);
        using var b = _keyGen.Generate(KeyType.Secp256k1);
        IRecoverableDigestSigner signer = new KeyPairSigner(
            new KeyPair { KeyType = KeyType.Secp256k1, PublicKey = b.PublicKey, PrivateKey = a.PrivateKey }, _crypto);
        var digest = SHA256.HashData("mismatched halves"u8);

        var act = () => signer.SignDigestAsync(digest);

        await act.Should().ThrowExactlyAsync<CryptographicException>().WithMessage("*does not recover to this signer's PublicKey*");
    }

    public static TheoryData<string> PublicHalvesThatAreNotTheKeyAsCompressedOrUncompressedSec1() => new()
    {
        "negated point, compressed (other parity prefix)",
        "negated point, uncompressed (y replaced by p - y)",
        "the right key in hybrid encoding (0x06/0x07)",
        "the right key as raw x||y (64 bytes)",
        "the right key, compressed, with a trailing byte",
    };

    [Theory]
    [MemberData(nameof(PublicHalvesThatAreNotTheKeyAsCompressedOrUncompressedSec1))]
    public async Task KeyPairSigner_ThroughTheInterface_APublicHalfThatIsNotTheKeyInCompressedOrUncompressedSec1_IsRejected(string variant)
    {
        // PR #125 adversarial round 4: the check is byte-for-byte against the advertised public
        // half, read as compressed SEC1 when it is 33 bytes and uncompressed otherwise. The negated
        // point is another key; the other encodings of the right key are not PublicKey's bytes.
        using var key = _keyGen.Generate(KeyType.Secp256k1);
        var compressed = key.PublicKey;
        var uncompressed = KeyType.Secp256k1.ToUncompressed(compressed);
        var p = BigInteger.Parse("0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", NumberStyles.HexNumber);
        var negatedY = new byte[32];
        var rawNegatedY = (p - new BigInteger(uncompressed.AsSpan(33), isUnsigned: true, isBigEndian: true))
            .ToByteArray(isUnsigned: true, isBigEndian: true);
        rawNegatedY.CopyTo(negatedY, 32 - rawNegatedY.Length);
        byte[] halfFor = variant switch
        {
            "negated point, compressed (other parity prefix)" =>
                [(byte)(compressed[0] ^ 0x01), .. compressed.AsSpan(1)],
            "negated point, uncompressed (y replaced by p - y)" =>
                [0x04, .. uncompressed.AsSpan(1, 32), .. negatedY],
            "the right key in hybrid encoding (0x06/0x07)" =>
                [(byte)((uncompressed[64] & 1) == 0 ? 0x06 : 0x07), .. uncompressed.AsSpan(1)],
            "the right key as raw x||y (64 bytes)" => uncompressed.AsSpan(1).ToArray(),
            _ => [.. compressed, 0x00],
        };
        IRecoverableDigestSigner signer = new KeyPairSigner(
            new KeyPair { KeyType = KeyType.Secp256k1, PublicKey = halfFor, PrivateKey = key.PrivateKey }, _crypto);

        var act = () => signer.SignDigestAsync(SHA256.HashData("not PublicKey's bytes"u8));

        await act.Should().ThrowExactlyAsync<CryptographicException>(variant);
    }

    [Fact]
    public void KeyPairSigner_DigestSigningInALoop_DoesNotHoldOffTheKeyPairsDispose()
    {
        // Adversarial round 6 on PR #125: with the recovery check run while the pair's lock was
        // held, threads signing in a loop took the lock back before a waiting KeyPair.Dispose
        // could, so the wipe waited for a gap in the signing (medians of 250-800 ms with four
        // signing threads, measured on macOS). The check now runs after the lock is released, which
        // leaves the waiting Dispose a gap on every call (medians of 2-7 ms). Median of five trials,
        // and a bound far from both, so scheduling noise does not decide the outcome.
        var latencies = new List<TimeSpan>();
        for (var trial = 0; trial < 5; trial++)
            latencies.Add(DisposeLatencyWhileSigning(signingThreads: 4));

        latencies.Sort();
        latencies[2].Should().BeLessThan(TimeSpan.FromMilliseconds(100),
            "threads signing on the pair must let Dispose take its lock between calls; trials: {0}",
            string.Join(", ", latencies.Select(l => $"{l.TotalMilliseconds:F1} ms")));
    }

    private TimeSpan DisposeLatencyWhileSigning(int signingThreads)
    {
        // Background threads and bounded joins, so a regression fails rather than hangs (L15).
        var pair = _keyGen.Generate(KeyType.Secp256k1);
        var signer = new KeyPairSigner(pair, _crypto, ownsKeyPair: false);
        var digest = SHA256.HashData("dispose while signing"u8);
        var stop = 0;
        var unexpected = new System.Collections.Concurrent.ConcurrentQueue<Exception>();
        using var signing = new CountdownEvent(signingThreads);
        var threads = Enumerable.Range(0, signingThreads).Select(_ => new Thread(() =>
        {
            var signalled = false;
            var clock = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                while (Volatile.Read(ref stop) == 0 && clock.ElapsedMilliseconds < 5000)
                {
                    try
                    {
                        signer.SignDigestAsync(digest).GetAwaiter().GetResult();
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }

                    if (!signalled)
                    {
                        signalled = true;
                        signing.Signal();
                    }
                }
            }
            catch (Exception ex)
            {
                unexpected.Enqueue(ex);
            }
        }) { IsBackground = true }).ToList();
        threads.ForEach(t => t.Start());

        signing.Wait(TimeSpan.FromSeconds(10)).Should().BeTrue("every loop signs at least once");
        Thread.Sleep(50);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        pair.Dispose();
        var latency = watch.Elapsed;
        Volatile.Write(ref stop, 1);

        threads.Should().OnlyContain(t => t.Join(TimeSpan.FromSeconds(10)));
        unexpected.Should().BeEmpty();
        return latency;
    }

    [Fact]
    public async Task KeyPairSigner_AnOversizedPublicHalf_IsRefused_WithoutCopyingIt()
    {
        // PR #125 re-review at 8d940a2: the check read KeyPair.PublicKey, which clones the whole
        // public half, on every call. A caller-assembled pair can carry a public half of any length.
        using var key = _keyGen.Generate(KeyType.Secp256k1);
        var huge = new byte[16 * 1024 * 1024];
        key.PublicKey.CopyTo(huge, 0);
        IRecoverableDigestSigner signer = new KeyPairSigner(
            new KeyPair { KeyType = KeyType.Secp256k1, PublicKey = huge, PrivateKey = key.PrivateKey }, _crypto);
        var digest = SHA256.HashData("oversized public half"u8);

        // Warm the path once, so the measurement sees only the call under test.
        await FluentActions.Awaiting(() => signer.SignDigestAsync(digest)).Should().ThrowExactlyAsync<CryptographicException>();

        var before = GC.GetAllocatedBytesForCurrentThread();
        Exception? thrown = null;
        try
        {
            await signer.SignDigestAsync(digest);
        }
        catch (Exception ex)
        {
            thrown = ex;
        }

        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        thrown.Should().BeOfType<CryptographicException>();
        allocated.Should().BeLessThan(64 * 1024, "the public half is read in place, never copied");
    }

    [Fact]
    public async Task KeyPairSigner_APublicHalfOfAnImpossibleLength_IsRefusedBeforeSigning()
    {
        // With a private scalar that signing would refuse (zero), the order is visible: a public
        // half that is neither 33 nor 65 bytes is refused first, so nothing is signed for it.
        using var key = _keyGen.Generate(KeyType.Secp256k1);
        IRecoverableDigestSigner signer = new KeyPairSigner(
            new KeyPair { KeyType = KeyType.Secp256k1, PublicKey = new byte[64], PrivateKey = new byte[32] }, _crypto);

        await FluentActions.Awaiting(() => signer.SignDigestAsync(new byte[32]))
            .Should().ThrowExactlyAsync<CryptographicException>().WithMessage("*64*");

        // A public half of a possible length with the same zero scalar reaches signing, which
        // refuses the scalar.
        IRecoverableDigestSigner reachesSigning = new KeyPairSigner(
            new KeyPair { KeyType = KeyType.Secp256k1, PublicKey = key.PublicKey, PrivateKey = new byte[32] }, _crypto);
        await FluentActions.Awaiting(() => reachesSigning.SignDigestAsync(new byte[32]))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("privateKey");
    }

    public static TheoryData<string> InvalidSecp256k1PrivateScalars() => new()
    {
        "zero", "n", "n+1", "all 0xFF", "31 bytes", "33 bytes", "empty",
    };

    [Theory]
    [MemberData(nameof(InvalidSecp256k1PrivateScalars))]
    public async Task KeyPairSigner_AnInvalidPrivateScalar_IsAnArgumentException_NamingPrivateKey(string variant)
    {
        // Pins the documented ArgumentException("privateKey") on SignDigestAsync (round 5 test gap).
        using var key = _keyGen.Generate(KeyType.Secp256k1);
        var n = CurveOrderN.ToByteArray(isUnsigned: true, isBigEndian: true);
        var nPlusOne = (CurveOrderN + 1).ToByteArray(isUnsigned: true, isBigEndian: true);
        byte[] scalar = variant switch
        {
            "zero" => new byte[32],
            "n" => n,
            "n+1" => nPlusOne,
            "all 0xFF" => Enumerable.Repeat((byte)0xFF, 32).ToArray(),
            "31 bytes" => new byte[31],
            "33 bytes" => new byte[33],
            _ => [],
        };
        IRecoverableDigestSigner signer = new KeyPairSigner(
            new KeyPair { KeyType = KeyType.Secp256k1, PublicKey = key.PublicKey, PrivateKey = scalar }, _crypto);

        await FluentActions.Awaiting(() => signer.SignDigestAsync(new byte[32]))
            .Should().ThrowExactlyAsync<ArgumentException>(variant).WithParameterName("privateKey");
    }

    [Fact]
    public async Task KeyPairSigner_MismatchedHalves_WithACancelledToken_ReportsTheCancellation_AndSignsNothing()
    {
        // The recovery check comes after signing, so it changes nothing about the order: a
        // cancelled token still stops the call before the private key is borrowed.
        using var a = _keyGen.Generate(KeyType.Secp256k1);
        using var b = _keyGen.Generate(KeyType.Secp256k1);
        IRecoverableDigestSigner signer = new KeyPairSigner(
            new KeyPair { KeyType = KeyType.Secp256k1, PublicKey = b.PublicKey, PrivateKey = a.PrivateKey }, _crypto);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await FluentActions.Awaiting(() => signer.SignDigestAsync(new byte[32], cts.Token))
            .Should().ThrowExactlyAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task KeyPairSigner_ADigestTheCallerRewritesDuringTheCall_IsSignedAndCheckedAsOneSnapshot()
    {
        // The check covers exactly the bytes that were signed: both use one snapshot of the
        // caller's digest. A signer that signed the caller's live buffer and checked a separate
        // copy would reject (or mis-sign) whenever the caller rewrote the buffer in between.
        using var key = _keyGen.Generate(KeyType.Secp256k1);
        using var signer = new KeyPairSigner(
            new KeyPair { KeyType = KeyType.Secp256k1, PublicKey = key.PublicKey, PrivateKey = key.PrivateKey }, _crypto);
        var buffer = new byte[32];
        var stop = 0;
        var mutator = new Thread(() =>
        {
            var rnd = new Random(1);
            while (Volatile.Read(ref stop) == 0)
                buffer[rnd.Next(32)] ^= (byte)rnd.Next(1, 256);
        }) { IsBackground = true };
        mutator.Start();

        var failures = new List<Exception>();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            while (sw.ElapsedMilliseconds < 1500 && failures.Count == 0)
            {
                try
                {
                    await ((IRecoverableDigestSigner)signer).SignDigestAsync(buffer);
                }
                catch (CryptographicException ex)
                {
                    failures.Add(ex);
                }
            }
        }
        finally
        {
            Volatile.Write(ref stop, 1);
            mutator.Join(TimeSpan.FromSeconds(5)).Should().BeTrue();
        }

        failures.Should().BeEmpty("the digest is snapshotted once, and that snapshot is what is signed and checked");
    }

    [Fact]
    public async Task KeyPairSigner_ThroughTheInterface_UncompressedPublicHalfOfTheSameKey_IsAccepted_AndRecoversInThatForm()
    {
        using var key = _keyGen.Generate(KeyType.Secp256k1);
        var uncompressed = KeyType.Secp256k1.ToUncompressed(key.PublicKey);
        IRecoverableDigestSigner signer = new KeyPairSigner(
            new KeyPair { KeyType = KeyType.Secp256k1, PublicKey = uncompressed, PrivateKey = key.PrivateKey }, _crypto);
        var digest = SHA256.HashData("uncompressed public half"u8);

        var (signature64, recoveryId) = await signer.SignDigestAsync(digest);

        Secp256k1Recoverable.RecoverPublicKey(digest, signature64, recoveryId, compressed: false)
            .Should().Equal(uncompressed).And.Equal(signer.PublicKey.ToArray());
    }

    [Fact]
    public async Task KeyPairSigner_ThroughTheInterface_ConsistentKeyPair_IsAccepted_AndRecoversToPublicKey()
    {
        using var key = _keyGen.Generate(KeyType.Secp256k1);
        IRecoverableDigestSigner signer = new KeyPairSigner(
            new KeyPair { KeyType = KeyType.Secp256k1, PublicKey = key.PublicKey, PrivateKey = key.PrivateKey }, _crypto);
        var digest = SHA256.HashData("consistent halves"u8);

        var (signature64, recoveryId) = await signer.SignDigestAsync(digest);

        Secp256k1Recoverable.RecoverPublicKey(digest, signature64, recoveryId, compressed: true)
            .Should().Equal(signer.PublicKey.ToArray());
    }

    // --- Round-trip through the in-repo oracle: recovered key == signer's public key ---

    [Fact]
    public async Task KeyPairSigner_SignDigestAsync_RecoversToSignerPublicKey()
    {
        var rng = new Random(42);
        for (var i = 0; i < 20; i++)
        {
            using var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);
            var digest = new byte[32];
            rng.NextBytes(digest);

            var (signature64, recoveryId) = await signer.SignDigestAsync(digest);

            signature64.Should().HaveCount(64, "iteration {0}", i);
            recoveryId.Should().BeInRange(0, 3, "iteration {0}", i);
            Secp256k1Recoverable.RecoverPublicKey(digest, signature64, recoveryId, compressed: true)
                .Should().Equal(signer.PublicKey.ToArray(), "iteration {0}", i);
        }
    }

    // --- Low-S and RFC 6979 determinism ---

    [Fact]
    public async Task SignDigestAsync_AlwaysProducesLowS()
    {
        var rng = new Random(2026);
        using var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);

        for (var i = 0; i < 50; i++)
        {
            var digest = new byte[32];
            rng.NextBytes(digest);

            var (signature64, _) = await signer.SignDigestAsync(digest);

            var s = new BigInteger(signature64.AsSpan(32, 32), isUnsigned: true, isBigEndian: true);
            s.Should().BeGreaterThan(BigInteger.Zero, "iteration {0}", i);
            (s <= HalfCurveOrder).Should().BeTrue("low-S normalization requires S <= n/2 (iteration {0})", i);
        }
    }

    [Fact]
    public async Task SignDigestAsync_IsDeterministic_SameDigestSameSignatureAndRecid()
    {
        using var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);
        var digest = new byte[32];
        new Random(1337).NextBytes(digest);

        var first = await signer.SignDigestAsync(digest);
        var second = await signer.SignDigestAsync(digest);

        second.Signature64.Should().Equal(first.Signature64, "RFC 6979 nonces make signing deterministic");
        second.RecoveryId.Should().Be(first.RecoveryId);
    }

    // --- External known-good vector (EIP-155 example) through the abstraction ---

    [Fact]
    public async Task SignDigestAsync_Eip155ExampleTransaction_MatchesPublishedVector()
    {
        // Known vector from EIP-155 "Example" (https://eips.ethereum.org/EIPS/eip-155): the
        // example transaction's signing hash, signed with private key 0x4646…46, yields
        // (v, r, s) = (37, 18515461264373351373200002665853028612451056578545711640558177340181847433846,
        // 46948507304638947509940763649030358759909902576025900602547168820602576006531);
        // v = 37 on chain id 1 ⇒ raw recid = v - 35 - 2·chainId = 0. The abstraction must return
        // the same bytes as the FR-12 primitive — pinned against the published values, not
        // writer/reader parity. The key-store path reproduces the same vector through the request
        // member: RecoverableDigestRequestTests.SignDigestAsync_Eip155ExampleTransaction_MatchesThePublishedVector_ThroughTheRequestPath.
        var privateKey = Convert.FromHexString("4646464646464646464646464646464646464646464646464646464646464646");
        var signingHash = Convert.FromHexString("daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53");
        var expectedR = ToBigEndian32(BigInteger.Parse(
            "18515461264373351373200002665853028612451056578545711640558177340181847433846"));
        var expectedS = ToBigEndian32(BigInteger.Parse(
            "46948507304638947509940763649030358759909902576025900602547168820602576006531"));

        using var signer = new KeyPairSigner(_keyGen.FromPrivateKey(KeyType.Secp256k1, privateKey), _crypto);
        var direct = await signer.SignDigestAsync(signingHash);

        direct.Signature64.AsSpan(0, 32).ToArray().Should().Equal(expectedR);
        direct.Signature64.AsSpan(32, 32).ToArray().Should().Equal(expectedS);
        direct.RecoveryId.Should().Be(0);
    }

    // --- Negative matrix: digest length (NFR-3 — parameter-named, before any crypto op) ---

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public async Task KeyPairSigner_SignDigestAsync_WrongDigestLength_ThrowsArgumentException(int length)
    {
        using var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);

        var act = () => signer.SignDigestAsync(new byte[length]);

        (await act.Should().ThrowAsync<ArgumentException>()).WithParameterName("digest32");
    }

    // --- Negative matrix: key type and disposal ---

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.P256)]
    public async Task KeyPairSigner_SignDigestAsync_NonSecp256k1_ThrowsNotSupported(KeyType keyType)
    {
        using var signer = new KeyPairSigner(_keyGen.Generate(keyType), _crypto);

        var act = () => signer.SignDigestAsync(new byte[32]);

        (await act.Should().ThrowAsync<NotSupportedException>())
            .WithMessage($"*{keyType}*", "the message must name the offending key type");
    }

    [Fact]
    public async Task KeyPairSigner_SignDigestAsync_Disposed_ThrowsObjectDisposed()
    {
        var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);
        signer.Dispose();

        var act = () => signer.SignDigestAsync(new byte[32]);

        await act.Should().ThrowAsync<ObjectDisposedException>();
    }

    // --- Digest content is opaque: an all-zero digest is a valid ECDSA input ---

    [Fact]
    public async Task SignDigestAsync_AllZeroDigest_SignsAndRecovers()
    {
        using var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);
        var digest = new byte[32];

        var (signature64, recoveryId) = await signer.SignDigestAsync(digest);

        Secp256k1Recoverable.RecoverPublicKey(digest, signature64, recoveryId, compressed: true)
            .Should().Equal(signer.PublicKey.ToArray());
    }

    /// <summary>Converts a non-negative BigInteger to exactly 32 big-endian bytes.</summary>
    private static byte[] ToBigEndian32(BigInteger value)
    {
        var raw = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        raw.Length.Should().BeLessThanOrEqualTo(32);
        var padded = new byte[32];
        raw.CopyTo(padded, 32 - raw.Length);
        return padded;
    }
}
