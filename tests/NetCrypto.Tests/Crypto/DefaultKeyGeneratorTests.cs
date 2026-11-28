using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

public class DefaultKeyGeneratorTests
{
    private readonly DefaultKeyGenerator _generator = new();

    [Fact]
    public void Generate_Ed25519_ProducesValidKeyPair()
    {
        var keyPair = _generator.Generate(KeyType.Ed25519);

        keyPair.KeyType.Should().Be(KeyType.Ed25519);
        keyPair.PublicKey.Should().HaveCount(32);
        keyPair.PrivateKey.Should().NotBeEmpty();
    }

    [Fact]
    public void Generate_X25519_ProducesValidKeyPair()
    {
        var keyPair = _generator.Generate(KeyType.X25519);

        keyPair.KeyType.Should().Be(KeyType.X25519);
        keyPair.PublicKey.Should().HaveCount(32);
        keyPair.PrivateKey.Should().HaveCount(32);
    }

    [Fact]
    public void Generate_P256_ProducesValidKeyPair()
    {
        var keyPair = _generator.Generate(KeyType.P256);

        keyPair.KeyType.Should().Be(KeyType.P256);
        keyPair.PublicKey.Should().HaveCount(33); // compressed SEC1 point
        keyPair.PublicKey[0].Should().BeOneOf(0x02, 0x03);
        keyPair.PrivateKey.Should().HaveCount(32);
    }

    [Fact]
    public void Generate_P384_ProducesValidKeyPair()
    {
        var keyPair = _generator.Generate(KeyType.P384);

        keyPair.KeyType.Should().Be(KeyType.P384);
        keyPair.PublicKey.Should().HaveCount(49); // compressed SEC1 point
        keyPair.PublicKey[0].Should().BeOneOf(0x02, 0x03);
        keyPair.PrivateKey.Should().HaveCount(48);
    }

    [Fact]
    public void Generate_Secp256k1_ProducesValidKeyPair()
    {
        var keyPair = _generator.Generate(KeyType.Secp256k1);

        keyPair.KeyType.Should().Be(KeyType.Secp256k1);
        keyPair.PublicKey.Should().HaveCount(33); // compressed SEC1 point
        keyPair.PublicKey[0].Should().BeOneOf(0x02, 0x03);
        keyPair.PrivateKey.Should().HaveCount(32);
    }

    [Fact]
    public void FromPrivateKey_Ed25519_RestoresPublicKey()
    {
        var original = _generator.Generate(KeyType.Ed25519);
        var restored = _generator.FromPrivateKey(KeyType.Ed25519, original.PrivateKey);

        restored.PublicKey.Should().Equal(original.PublicKey);
    }

    [Fact]
    public void FromPrivateKey_Secp256k1_RestoresPublicKey()
    {
        var original = _generator.Generate(KeyType.Secp256k1);
        var restored = _generator.FromPrivateKey(KeyType.Secp256k1, original.PrivateKey);

        restored.PublicKey.Should().Equal(original.PublicKey);
    }

    [Fact]
    public void FromPublicKey_WrapsCorrectly()
    {
        var keyPair = _generator.Generate(KeyType.Ed25519);
        var pubRef = _generator.FromPublicKey(KeyType.Ed25519, keyPair.PublicKey);

        pubRef.KeyType.Should().Be(KeyType.Ed25519);
        pubRef.PublicKey.Should().Equal(keyPair.PublicKey);
    }

    [Fact]
    public void DeriveX25519FromEd25519_ProducesValidX25519KeyPair()
    {
        var ed25519 = _generator.Generate(KeyType.Ed25519);
        var x25519 = _generator.DeriveX25519FromEd25519(ed25519);

        x25519.KeyType.Should().Be(KeyType.X25519);
        x25519.PublicKey.Should().HaveCount(32);
        x25519.PrivateKey.Should().HaveCount(32);
    }

    [Fact]
    public void DeriveX25519FromEd25519_DeterministicDerivation()
    {
        var ed25519 = _generator.Generate(KeyType.Ed25519);
        var x25519a = _generator.DeriveX25519FromEd25519(ed25519);
        var x25519b = _generator.DeriveX25519FromEd25519(ed25519);

        x25519a.PublicKey.Should().Equal(x25519b.PublicKey);
        x25519a.PrivateKey.Should().Equal(x25519b.PrivateKey);
    }

    [Fact]
    public void DeriveX25519FromEd25519_NonEd25519Key_ThrowsArgumentException()
    {
        var p256 = _generator.Generate(KeyType.P256);
        var act = () => _generator.DeriveX25519FromEd25519(p256);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void MultibasePublicKey_ProducesValidMultibaseString()
    {
        var keyPair = _generator.Generate(KeyType.Ed25519);
        keyPair.MultibasePublicKey.Should().StartWith("z"); // base58btc prefix
    }

    // --- BLS12-381 G1 ---

    [Fact]
    public void Generate_Bls12381G1_ProducesValidKeyPair()
    {
        var keyPair = _generator.Generate(KeyType.Bls12381G1);

        keyPair.KeyType.Should().Be(KeyType.Bls12381G1);
        keyPair.PublicKey.Should().HaveCount(48); // compressed G1 point
        keyPair.PrivateKey.Should().HaveCount(32);
    }

    [Fact]
    public void Generate_Bls12381G1_ProducesDifferentKeysEachTime()
    {
        var a = _generator.Generate(KeyType.Bls12381G1);
        var b = _generator.Generate(KeyType.Bls12381G1);

        a.PrivateKey.Should().NotEqual(b.PrivateKey);
        a.PublicKey.Should().NotEqual(b.PublicKey);
    }

    [Fact]
    public void FromPrivateKey_Bls12381G1_RestoresPublicKey()
    {
        var original = _generator.Generate(KeyType.Bls12381G1);
        var restored = _generator.FromPrivateKey(KeyType.Bls12381G1, original.PrivateKey);

        restored.PublicKey.Should().Equal(original.PublicKey);
        restored.PrivateKey.Should().Equal(original.PrivateKey);
    }

    // --- BLS12-381 G2 ---

    [Fact]
    public void Generate_Bls12381G2_ProducesValidKeyPair()
    {
        var keyPair = _generator.Generate(KeyType.Bls12381G2);

        keyPair.KeyType.Should().Be(KeyType.Bls12381G2);
        keyPair.PublicKey.Should().HaveCount(96); // compressed G2 point
        keyPair.PrivateKey.Should().HaveCount(32);
    }

    [Fact]
    public void Generate_Bls12381G2_ProducesDifferentKeysEachTime()
    {
        var a = _generator.Generate(KeyType.Bls12381G2);
        var b = _generator.Generate(KeyType.Bls12381G2);

        a.PrivateKey.Should().NotEqual(b.PrivateKey);
        a.PublicKey.Should().NotEqual(b.PublicKey);
    }

    [Fact]
    public void FromPrivateKey_Bls12381G2_RestoresPublicKey()
    {
        var original = _generator.Generate(KeyType.Bls12381G2);
        var restored = _generator.FromPrivateKey(KeyType.Bls12381G2, original.PrivateKey);

        restored.PublicKey.Should().Equal(original.PublicKey);
        restored.PrivateKey.Should().Equal(original.PrivateKey);
    }

    // ── Generated keys use the whole key space (FR-23: the generator's draws cover the whole buffer) ──
    //
    // No test can measure the entropy of a key. These two catch the coarse failures a refactor of
    // the random draws could introduce: a draw that covers only part of the buffer, and a draw
    // from so few bits that keys start repeating.

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.X25519)]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    [InlineData(KeyType.Secp256k1)]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void Generate_EveryPrivateKeyByteVariesAcrossKeys(KeyType keyType)
    {
        // A byte position that holds the same value in every generated key was never drawn. The
        // weakest honest position is the top byte of a P-521 scalar, which has one free bit: it
        // is the same in all 128 keys with probability 2^-127. Every other position is far below
        // that.
        const int keyCount = 128;
        var keys = Enumerable.Range(0, keyCount).Select(_ =>
        {
            using var keyPair = _generator.Generate(keyType);
            return keyPair.PrivateKey;
        }).ToList();

        var length = keys[0].Length;
        keys.Should().OnlyContain(key => key.Length == length);

        var constantPositions = Enumerable.Range(0, length)
            .Where(position => keys.All(key => key[position] == keys[0][position]));

        constantPositions.Should().BeEmpty(
            $"every byte of a generated {keyType} private key must come from the random draw");
    }

    [Theory]
    [InlineData(KeyType.Secp256k1)]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void Generate_ManagedDrawKeyTypes_ManyKeysAreAllDistinct(KeyType keyType)
    {
        // These are the key types whose random bytes NetCrypto draws itself. The BLS scalar is
        // derived from the drawn bytes by a hash, so a short draw leaves no constant byte to see;
        // it shows up as repeated keys instead. 1,500 keys from a draw of 16 bits or fewer collide
        // with probability above 0.9999999; honest keys collide with probability below 2^-230.
        // A draw of 24 bits or more is beyond what this many keys can show.
        const int keyCount = 1_500;
        var keys = new HashSet<string>();

        for (var i = 0; i < keyCount; i++)
        {
            using var keyPair = _generator.Generate(keyType);
            keys.Add(Convert.ToHexString(keyPair.PrivateKey));
        }

        keys.Should().HaveCount(keyCount);
    }

    // ── secp256k1: the first valid scalar among sixteen candidates (FR-23 rule 1) ──
    //
    // Generate(Secp256k1) draws sixteen 32-byte candidates in one call and hands them to
    // CreateSecp256k1FromCandidates, which is deterministic: bytes in, key out. These tests drive
    // that function with chosen bytes, so the handling of rejected scalars is covered without any
    // way to substitute the generator. The count of sixteen is written as a literal here on
    // purpose: a changed limit in the product must fail these tests, not move with them.

    private const int ScalarSize = 32;
    private const int CandidateCount = 16;

    // The secp256k1 group order n. A scalar is valid when it is in [1, n − 1].
    private static readonly byte[] GroupOrder =
        Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");

    private static readonly byte[] Zero = new byte[ScalarSize];
    private static readonly byte[] GroupOrderPlusOne =
        Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364142");
    private static readonly byte[] AllOnes = Enumerable.Repeat((byte)0xFF, ScalarSize).ToArray();

    private static readonly byte[] One =
        Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000001");
    private static readonly byte[] GroupOrderMinusOne =
        Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140");
    private static readonly byte[] ValidA =
        Convert.FromHexString("1111111111111111111111111111111111111111111111111111111111111111");
    private static readonly byte[] ValidB =
        Convert.FromHexString("2222222222222222222222222222222222222222222222222222222222222222");

    private static readonly byte[][] Rejected = [Zero, GroupOrder, GroupOrderPlusOne, AllOnes];

    /// <summary>The given scalars, in order, followed by <paramref name="filler"/> up to sixteen.</summary>
    private static byte[] Candidates(byte[] filler, params byte[][] leading)
    {
        leading.Length.Should().BeLessThanOrEqualTo(CandidateCount);
        return leading.Concat(Enumerable.Repeat(filler, CandidateCount - leading.Length))
            .SelectMany(scalar => scalar).ToArray();
    }

    private void AssertIsTheKeyFor(KeyPair keyPair, byte[] scalar)
    {
        keyPair.KeyType.Should().Be(KeyType.Secp256k1);
        keyPair.PrivateKey.Should().Equal(scalar);
        using var restored = _generator.FromPrivateKey(KeyType.Secp256k1, scalar);
        keyPair.PublicKey.Should().Equal(restored.PublicKey);
    }

    public static TheoryData<string, byte[]> RejectedScalars() => new()
    {
        { "zero", Zero },
        { "the group order n", GroupOrder },
        { "n + 1", GroupOrderPlusOne },
        { "2^256 - 1", AllOnes },
    };

    [Theory]
    [MemberData(nameof(RejectedScalars))]
    public void Secp256k1Candidates_ARejectedScalarFollowedByAValidOne_UsesTheValidOne(string what, byte[] rejected)
    {
        var candidates = Candidates(filler: ValidB, rejected, ValidA);

        using var keyPair = DefaultKeyGenerator.CreateSecp256k1FromCandidates(candidates);

        keyPair.PrivateKey.Should().Equal(ValidA, $"{what} is not a valid scalar, so the next candidate is the key");
        AssertIsTheKeyFor(keyPair, ValidA);
    }

    [Fact]
    public void Secp256k1Candidates_TheFirstValidScalarIsUsed_NotALaterOne()
    {
        using var keyPair = DefaultKeyGenerator.CreateSecp256k1FromCandidates(Candidates(filler: ValidB, ValidA));

        AssertIsTheKeyFor(keyPair, ValidA);
    }

    [Fact]
    public void Secp256k1Candidates_TheSmallestAndLargestValidScalarsAreAccepted()
    {
        using var smallest = DefaultKeyGenerator.CreateSecp256k1FromCandidates(Candidates(filler: ValidB, One));
        using var largest = DefaultKeyGenerator.CreateSecp256k1FromCandidates(Candidates(filler: ValidB, GroupOrderMinusOne));

        AssertIsTheKeyFor(smallest, One);
        AssertIsTheKeyFor(largest, GroupOrderMinusOne);
    }

    [Fact]
    public void Secp256k1Candidates_FifteenRejectedThenAValidOne_Succeeds()
    {
        // The sixteenth and last candidate is the only valid one.
        var fifteenRejected = Enumerable.Range(0, CandidateCount - 1).Select(i => Rejected[i % Rejected.Length]).ToArray();
        var candidates = fifteenRejected.Append(ValidA).SelectMany(scalar => scalar).ToArray();
        candidates.Should().HaveCount(CandidateCount * ScalarSize);

        using var keyPair = DefaultKeyGenerator.CreateSecp256k1FromCandidates(candidates);

        AssertIsTheKeyFor(keyPair, ValidA);
    }

    [Fact]
    public void Secp256k1Candidates_SixteenRejected_ThrowsCryptographicException_CarryingNoCandidateBytes()
    {
        // Every rejected value here contains a run of 0xFF, so a message or Data entry that
        // quoted the candidates would contain that run in hex.
        byte[][] rejected = [GroupOrder, GroupOrderPlusOne, AllOnes];
        var candidates = Enumerable.Range(0, CandidateCount).SelectMany(i => rejected[i % rejected.Length]).ToArray();

        var act = () => DefaultKeyGenerator.CreateSecp256k1FromCandidates(candidates);

        var thrown = act.Should().ThrowExactly<System.Security.Cryptography.CryptographicException>().Which;
        thrown.Message.ToUpperInvariant().Should().NotContain("FFFFFFFF");
        thrown.Data.Count.Should().Be(0);
        thrown.InnerException.Should().BeNull();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(32)]
    public void Secp256k1Candidates_ZeroOneFifteenSeventeenOrThirtyTwoCandidates_AreRefused(int count)
    {
        // Exactly sixteen, never fewer and never more: with more than sixteen, the first sixteen
        // here are rejected and only the extra ones are valid, so a function that looked at them
        // would return a key instead of throwing.
        var candidates = Enumerable.Range(0, count)
            .SelectMany(i => i < CandidateCount ? (count > CandidateCount ? GroupOrder : ValidA) : ValidA).ToArray();

        var act = () => DefaultKeyGenerator.CreateSecp256k1FromCandidates(candidates);

        act.Should().ThrowExactly<ArgumentException>().WithParameterName("candidates");
    }

    [Theory]
    [InlineData(CandidateCount * ScalarSize - 1)]
    [InlineData(CandidateCount * ScalarSize + 1)]
    public void Secp256k1Candidates_ALengthThatIsNotSixteenWholeScalars_IsRefused(int length)
    {
        var candidates = Enumerable.Repeat((byte)0x11, length).ToArray();

        var act = () => DefaultKeyGenerator.CreateSecp256k1FromCandidates(candidates);

        act.Should().ThrowExactly<ArgumentException>().WithParameterName("candidates");
    }

    [Fact]
    public void Secp256k1Candidates_AreClearedOnSuccess_OnFailure_AndWhenRefused()
    {
        // The bytes handed in never outlive the call: with a key found, with no valid scalar,
        // and with a buffer that is refused for being too short or too long.
        var accepted = Candidates(filler: ValidB, ValidA);
        var allRejected = Enumerable.Range(0, CandidateCount).SelectMany(_ => AllOnes).ToArray();
        var tooShort = Enumerable.Repeat((byte)0x11, ScalarSize).ToArray();
        var tooLong = Enumerable.Repeat((byte)0x11, 2 * CandidateCount * ScalarSize).ToArray();

        DefaultKeyGenerator.CreateSecp256k1FromCandidates(accepted).Dispose();
        ((Action)(() => DefaultKeyGenerator.CreateSecp256k1FromCandidates(allRejected)))
            .Should().Throw<System.Security.Cryptography.CryptographicException>();
        ((Action)(() => DefaultKeyGenerator.CreateSecp256k1FromCandidates(tooShort)))
            .Should().Throw<ArgumentException>();
        ((Action)(() => DefaultKeyGenerator.CreateSecp256k1FromCandidates(tooLong)))
            .Should().Throw<ArgumentException>();

        accepted.Should().OnlyContain(b => b == 0);
        allRejected.Should().OnlyContain(b => b == 0);
        tooShort.Should().OnlyContain(b => b == 0);
        tooLong.Should().OnlyContain(b => b == 0);
    }

    [Fact]
    public void Secp256k1Candidates_CalledFromEightThreadsAtOnce_EachCallGetsItsOwnKey()
    {
        // NFR-4 for the selection: nothing is shared between calls. Every call has its own
        // candidates — fifteen rejected, then a scalar that encodes the thread and the call — and
        // must get exactly that key back. Deterministic, so any mismatch is a real one. Dedicated
        // background threads released together, bounded waits, captured exceptions.
        const int threadCount = 8;
        const int callsPerThread = 400;
        var timeout = TimeSpan.FromSeconds(60);
        var mismatches = new System.Collections.Concurrent.ConcurrentBag<string>();
        var failures = new System.Collections.Concurrent.ConcurrentBag<Exception>();
        using var barrier = new Barrier(threadCount);

        var threads = Enumerable.Range(0, threadCount).Select(thread => new Thread(() =>
        {
            try
            {
                if (!barrier.SignalAndWait(timeout))
                    throw new TimeoutException("the other worker threads never arrived at the barrier");

                for (var call = 0; call < callsPerThread; call++)
                {
                    var expected = (byte[])ValidA.Clone();
                    expected[0] = (byte)(thread + 1);
                    System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(expected.AsSpan(28), call + 1);
                    var candidates = Enumerable.Repeat(GroupOrder, CandidateCount - 1).Append(expected)
                        .SelectMany(scalar => scalar).ToArray();

                    using var keyPair = DefaultKeyGenerator.CreateSecp256k1FromCandidates(candidates);

                    if (!keyPair.PrivateKey.AsSpan().SequenceEqual(expected))
                        mismatches.Add($"thread {thread} call {call}");
                }
            }
            catch (Exception ex)
            {
                failures.Add(ex);
            }
        })
        { IsBackground = true }).ToList();

        threads.ForEach(thread => thread.Start());
        threads.Should().OnlyContain(thread => thread.Join(timeout), "every worker must finish");

        failures.Should().BeEmpty();
        mismatches.Should().BeEmpty("each call must return the key for its own candidates");
    }

    [Fact]
    public void Secp256k1ScalarCandidates_IsSixteen()
    {
        DefaultKeyGenerator.Secp256k1ScalarCandidates.Should().Be(CandidateCount);
    }
}
