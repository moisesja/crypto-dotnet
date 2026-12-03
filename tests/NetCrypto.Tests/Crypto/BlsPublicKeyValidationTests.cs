using System.Globalization;
using System.Numerics;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCid;
using Bls = Nethermind.Crypto.Bls;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #54 — importing a BLS12-381 public key. Three public paths turn caller bytes into a BLS
/// public key, and all three apply draft-irtf-cfrg-bbs-signatures-10 §4.2.4.6
/// (<c>octets_to_pubkey</c>) and <c>KeyValidate</c> (draft-irtf-cfrg-bls-signature-05 §2.5):
/// <see cref="DefaultKeyGenerator.FromPublicKey"/> (<c>ArgumentException("publicKey")</c>),
/// <see cref="KeyTypeExtensions.IsValidEcPoint"/> (<c>false</c>) and
/// <see cref="JwkConverter.ExtractPublicKey"/> (<c>ArgumentException("jwk")</c>).
/// </summary>
/// <remarks>
/// <para>
/// No test here carries the <c>NativeFFI</c> category: the check runs in blst through
/// Nethermind.Crypto.Bls, so the BBS-absent CI leg runs every one of them.
/// </para>
/// <para>
/// Four valid keys use published bytes (the §8.4.1 public key, BP1, BP2 and §7.2.2 P1).
/// The other four are two negations and the multiples 2·BP1 and 5·BP2. The invalid keys are constructed, and
/// <see cref="VectorProperties"/> re-checks what each one is claimed to be without the validator
/// under test: "off the curve" and "on the curve" with <see cref="BigInteger"/> arithmetic
/// (whether x³ + b is a square in GF(p) or GF(p²)), and "outside the subgroup" as
/// <c>[r]·P ≠ O</c> with blst's generic scalar multiplication, a different code path from the
/// <c>InGroup</c> check the validator uses. So a rejection below is the check it is named for,
/// not a vector that happens to be broken some other way.
/// </para>
/// </remarks>
public class BlsPublicKeyValidationTests
{
    private static readonly DefaultKeyGenerator Generator = new();

    // ── Field and group constants (draft-10 Appendix B.1) ──

    private static readonly BigInteger P = BigInteger.Parse(
        "01a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab",
        NumberStyles.HexNumber);

    private static readonly BigInteger R = BigInteger.Parse(
        "073eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", NumberStyles.HexNumber);

    // ── Published valid points ──

    /// <summary>draft-10 §8.4.1: the public key of the KeyGen fixture (G2).</summary>
    private const string PublicKey841 =
        "a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c";

    /// <summary>draft-10 Appendix B.1: BP2, the base point of G2.</summary>
    private const string Bp2 =
        "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8";

    /// <summary>draft-10 Appendix B.1: BP1, the base point of G1.</summary>
    private const string Bp1 =
        "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";

    /// <summary>draft-10 §7.2.2: P1 of the BLS12-381-SHA-256 ciphersuite (a G1 point).</summary>
    private const string P1Sha256 =
        "a8ce256102840821a3e94ea9025e4662b205762f9776b3a766c872b948f1fd225e7c59698588e70d11406d161b4e28c9";

    // Two valid keys whose x coordinates are small enough that x + p still fits in 381 bits, so
    // the "x ≥ p" encodings below can be made from a real point. They are 2·BP1 and 5·BP2;
    // SmallXKeys_AreThePublicKeysOfTheirScalars shows it through FromPrivateKey.
    private const string SmallXG1 =
        "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e";
    private const string SmallXG2 =
        "80fb837804dba8213329db46608b6c121d973363c1234a86dd183baff112709cf97096c5e9a1a770ee9d7dc641a894d60411a5de6730ffece671a9f21d65028cc0f1102378de124562cb1ff49db6f004fcd14d683024b0548eff3d1468df2688";

    // ── Constructed invalid points (properties re-checked in VectorProperties) ──

    // The varied-fill vectors (L30: a zero fill and a non-zero one), built rather than pasted so
    // a transcription slip cannot turn one into a wrong-length case. G1: every byte 0x8A (flags
    // 0x80, x = 0x0A8A…), last byte 0x8B off the curve, 0x8A outside the subgroup. G2: x1's
    // bytes 0x8A (flags 0x80), x0 = 0x0A8A…, last byte 0x90 off the curve, 0x8A outside the
    // subgroup. InvalidKeys_AreAllTheCorrectLength keeps every such case 48 or 96 bytes.
    private static byte[] VariedG1(byte last)
    {
        var bytes = Enumerable.Repeat((byte)0x8A, 48).ToArray();
        bytes[^1] = last;
        return bytes;
    }

    private static byte[] VariedG2(byte last)
    {
        var bytes = Enumerable.Repeat((byte)0x8A, 96).ToArray();
        bytes[48] = 0x0A; // keeps x0 below p
        bytes[^1] = last;
        return bytes;
    }

    private static byte[] OffCurveG1Varied => VariedG1(0x8B);
    private static byte[] OutsideSubgroupG1Varied => VariedG1(0x8A);
    private static byte[] OffCurveG2Varied => VariedG2(0x90);
    private static byte[] OutsideSubgroupG2Varied => VariedG2(0x8A);

    /// <summary>A compressed G1 encoding of the integer <paramref name="x"/> with the given flags.</summary>
    private static byte[] G1(BigInteger x, byte flags = 0x80)
    {
        var bytes = new byte[48];
        var xBytes = x.ToByteArray(isUnsigned: true, isBigEndian: true);
        xBytes.CopyTo(bytes, 48 - xBytes.Length);
        bytes[0] |= flags;
        return bytes;
    }

    /// <summary>A compressed G2 encoding of x = x0 + x1·I (x1 first, per draft-10 B.2.1).</summary>
    private static byte[] G2(BigInteger x1, BigInteger x0, byte flags = 0x80)
    {
        var bytes = new byte[96];
        var high = x1.ToByteArray(isUnsigned: true, isBigEndian: true);
        high.CopyTo(bytes, 48 - high.Length);
        var low = x0.ToByteArray(isUnsigned: true, isBigEndian: true);
        low.CopyTo(bytes, 96 - low.Length);
        bytes[0] |= flags;
        return bytes;
    }

    private static byte[] Hex(string hex) => Convert.FromHexString(hex);

    private static byte[] With(string hex, Action<byte[]> change)
    {
        var bytes = Hex(hex);
        change(bytes);
        return bytes;
    }

    private static byte[] Filled(int length, byte value, byte first)
    {
        var bytes = Enumerable.Repeat(value, length).ToArray();
        bytes[0] = first;
        return bytes;
    }

    // The coordinates of a valid compressed key, flags removed: (flags, x) for G1, (flags, x1, x0) for G2.
    private static (byte Flags, BigInteger X) SplitG1(string hex) => SplitG1(Hex(hex));

    private static (byte Flags, BigInteger X) SplitG1(byte[] encoded)
    {
        var bytes = (byte[])encoded.Clone();
        var flags = (byte)(bytes[0] & 0xE0);
        bytes[0] &= 0x1F;
        return (flags, new BigInteger(bytes, isUnsigned: true, isBigEndian: true));
    }

    private static (byte Flags, BigInteger X1, BigInteger X0) SplitG2(string hex) => SplitG2(Hex(hex));

    private static (byte Flags, BigInteger X1, BigInteger X0) SplitG2(byte[] encoded)
    {
        var bytes = (byte[])encoded.Clone();
        var flags = (byte)(bytes[0] & 0xE0);
        bytes[0] &= 0x1F;
        return (flags,
            new BigInteger(bytes.AsSpan(0, 48), isUnsigned: true, isBigEndian: true),
            new BigInteger(bytes.AsSpan(48, 48), isUnsigned: true, isBigEndian: true));
    }

    // ── The cases ──

    public static TheoryData<string, KeyType, byte[]> ValidKeys() => new()
    {
        { "draft-10 §8.4.1 public key", KeyType.Bls12381G2, Hex(PublicKey841) },
        { "draft-10 BP2", KeyType.Bls12381G2, Hex(Bp2) },
        { "draft-10 §8.4.1 public key, negated (sign bit flipped)", KeyType.Bls12381G2, With(PublicKey841, b => b[0] ^= 0x20) },
        { "5·BP2 (small x)", KeyType.Bls12381G2, Hex(SmallXG2) },
        { "draft-10 BP1", KeyType.Bls12381G1, Hex(Bp1) },
        { "draft-10 §7.2.2 P1", KeyType.Bls12381G1, Hex(P1Sha256) },
        { "draft-10 BP1, negated (sign bit flipped)", KeyType.Bls12381G1, With(Bp1, b => b[0] ^= 0x20) },
        { "2·BP1 (small x)", KeyType.Bls12381G1, Hex(SmallXG1) },
    };

    /// <summary>Correct length, invalid key: every class the import rule refuses.</summary>
    public static TheoryData<string, KeyType, byte[]> InvalidKeys()
    {
        var (g1Flags, g1X) = SplitG1(SmallXG1);
        var (g2Flags, g2X1, g2X0) = SplitG2(SmallXG2);

        return new()
        {
            // The identity: decodes, so only the identity step refuses it.
            { "identity", KeyType.Bls12381G1, G1(0, 0xC0) },
            { "identity", KeyType.Bls12381G2, G2(0, 0, 0xC0) },

            // Off the curve: x³ + b is not a square.
            { "off the curve, x = 1", KeyType.Bls12381G1, G1(1) },
            { "off the curve, varied fill", KeyType.Bls12381G1, OffCurveG1Varied },
            { "off the curve, x = 0 (0x80 then zeros)", KeyType.Bls12381G2, G2(0, 0) },
            { "off the curve, varied fill", KeyType.Bls12381G2, OffCurveG2Varied },

            // On the curve, outside the prime-order subgroup.
            { "outside the subgroup, x = 4", KeyType.Bls12381G1, G1(4) },
            { "outside the subgroup, varied fill", KeyType.Bls12381G1, OutsideSubgroupG1Varied },
            { "outside the subgroup, x = 0 (order 3)", KeyType.Bls12381G1, G1(0) },
            { "outside the subgroup, x = 0 with the sign bit (order 3)", KeyType.Bls12381G1, G1(0, 0xA0) },
            { "outside the subgroup, x = 2", KeyType.Bls12381G2, G2(0, 2) },
            { "outside the subgroup, varied fill", KeyType.Bls12381G2, OutsideSubgroupG2Varied },

            // Not the canonical compressed encoding (draft-10 Appendix B.2.2).
            { "valid key, compression flag cleared", KeyType.Bls12381G1, With(Bp1, b => b[0] &= 0x7F) },
            { "valid key, compression flag cleared", KeyType.Bls12381G2, With(PublicKey841, b => b[0] &= 0x7F) },
            { "all zeros (no compression flag)", KeyType.Bls12381G1, new byte[48] },
            { "all zeros (no compression flag)", KeyType.Bls12381G2, new byte[96] },
            { "0x5A fill (flags 0x40: no compression flag)", KeyType.Bls12381G1, Filled(48, 0x5A, 0x5A) },
            { "0x5A fill (flags 0x40: no compression flag)", KeyType.Bls12381G2, Filled(96, 0x5A, 0x5A) },
            { "infinity flag, last byte non-zero", KeyType.Bls12381G1, G1(1, 0xC0) },
            { "infinity flag, last byte non-zero", KeyType.Bls12381G2, G2(0, 1, 0xC0) },
            { "infinity flag, x0's first byte non-zero", KeyType.Bls12381G2, With(Convert.ToHexString(G2(0, 0, 0xC0)), b => b[48] = 0x01) },
            { "infinity flag, low bits of the flag byte set", KeyType.Bls12381G1, G1(BigInteger.One << 376, 0xC0) },
            { "infinity and sign flags (0xE0)", KeyType.Bls12381G1, G1(0, 0xE0) },
            { "infinity and sign flags (0xE0)", KeyType.Bls12381G2, G2(0, 0, 0xE0) },
            { "infinity flag without compression (0x40)", KeyType.Bls12381G1, G1(0, 0x40) },
            { "infinity flag without compression (0x40)", KeyType.Bls12381G2, G2(0, 0, 0x40) },
            { "valid x, flags 0x20", KeyType.Bls12381G1, With(Bp1, b => b[0] = (byte)((b[0] & 0x1F) | 0x20)) },
            { "valid x, flags 0x60", KeyType.Bls12381G1, With(Bp1, b => b[0] = (byte)((b[0] & 0x1F) | 0x60)) },
            { "valid x, flags 0xE0", KeyType.Bls12381G1, With(Bp1, b => b[0] = (byte)((b[0] & 0x1F) | 0xE0)) },
            { "x = p", KeyType.Bls12381G1, G1(P) },
            { "x1 = p", KeyType.Bls12381G2, G2(P, 0) },
            { "x0 = p", KeyType.Bls12381G2, G2(0, P) },
            { "valid key's x + p", KeyType.Bls12381G1, G1(g1X + P, g1Flags) },
            { "valid key's x1 + p", KeyType.Bls12381G2, G2(g2X1 + P, g2X0, g2Flags) },
            { "valid key's x0 + p", KeyType.Bls12381G2, G2(g2X1, g2X0 + P, g2Flags) },
        };
    }

    /// <summary>Wrong length, content otherwise valid: a published key cut short or extended.</summary>
    public static TheoryData<string, KeyType, byte[]> WrongLengthKeys()
    {
        var g1 = Hex(Bp1);
        var g2 = Hex(PublicKey841);
        return new()
        {
            { "empty", KeyType.Bls12381G1, [] },
            { "1 byte", KeyType.Bls12381G1, g1[..1] },
            { "47 bytes", KeyType.Bls12381G1, g1[..47] },
            { "49 bytes", KeyType.Bls12381G1, [.. g1, 0x00] },
            { "a G2 key", KeyType.Bls12381G1, g2 },
            { "10 000 bytes", KeyType.Bls12381G1, [.. g1, .. new byte[10_000 - 48]] },
            { "empty", KeyType.Bls12381G2, [] },
            { "1 byte", KeyType.Bls12381G2, g2[..1] },
            { "95 bytes", KeyType.Bls12381G2, g2[..95] },
            { "97 bytes", KeyType.Bls12381G2, [.. g2, 0x00] },
            { "a G1 key", KeyType.Bls12381G2, g1 },
            { "192 bytes (a G2 key twice)", KeyType.Bls12381G2, [.. g2, .. g2] },
            { "10 000 bytes", KeyType.Bls12381G2, [.. g2, .. new byte[10_000 - 96]] },
        };
    }

    [Theory]
    [MemberData(nameof(InvalidKeys))]
    public void InvalidKeys_AreAllTheCorrectLength(string label, KeyType keyType, byte[] publicKey)
        // Otherwise a case would be refused by the length check and prove nothing about the
        // check it is named for.
        => publicKey.Should().HaveCount(keyType == KeyType.Bls12381G1 ? 48 : 96, label);

    [Theory]
    [MemberData(nameof(InvalidKeys))]
    public void Validator_InvalidKey_IsRefusedByTheStepItIsNamedFor(string label, KeyType keyType, byte[] publicKey)
    {
        var expected =
            label.StartsWith("identity", StringComparison.Ordinal) ? "identity point"
            : label.StartsWith("off the curve", StringComparison.Ordinal) ? "not a point on the curve"
            : label.StartsWith("outside the subgroup", StringComparison.Ordinal) ? "prime-order subgroup"
            : "canonical compressed encoding";

        BlsPublicKeyValidator.Problem(keyType, publicKey).Should().Contain(expected, label);
    }

    [Theory]
    [MemberData(nameof(WrongLengthKeys))]
    public void Validator_WrongLength_IsRefusedBeforeDecoding(string label, KeyType keyType, byte[] publicKey)
        // The validator's own length check, not blst's: a wrong-length buffer never reaches the
        // native decoder.
        => BlsPublicKeyValidator.Problem(keyType, publicKey).Should().StartWith("must be", label);

    // ── FromPublicKey ──

    [Theory]
    [MemberData(nameof(ValidKeys))]
    public void FromPublicKey_ValidKey_ReturnsTheSameBytes(string label, KeyType keyType, byte[] publicKey)
    {
        var reference = Generator.FromPublicKey(keyType, publicKey);

        reference.KeyType.Should().Be(keyType, label);
        reference.PublicKey.Should().Equal(publicKey, label);
    }

    [Theory]
    [MemberData(nameof(InvalidKeys))]
    public void FromPublicKey_InvalidKey_ThrowsArgumentExceptionNamingPublicKey(string label, KeyType keyType, byte[] publicKey)
    {
        var act = () => Generator.FromPublicKey(keyType, publicKey);

        act.Should().Throw<ArgumentException>(label).WithParameterName("publicKey");
    }

    [Theory]
    [MemberData(nameof(WrongLengthKeys))]
    public void FromPublicKey_WrongLength_ThrowsArgumentExceptionNamingPublicKey(string label, KeyType keyType, byte[] publicKey)
    {
        var act = () => Generator.FromPublicKey(keyType, publicKey);

        act.Should().Throw<ArgumentException>(label).WithParameterName("publicKey");
    }

    [Theory]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void FromPublicKey_GeneratedKeys_AreAccepted(KeyType keyType)
    {
        for (var i = 0; i < 32; i++)
        {
            using var keyPair = Generator.Generate(keyType);
            Generator.FromPublicKey(keyType, keyPair.PublicKey).PublicKey.Should().Equal(keyPair.PublicKey);
            keyType.IsValidEcPoint(keyPair.PublicKey).Should().BeTrue();
        }
    }

    [Theory]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void FromPublicKey_IdentityKey_SaysWhy(KeyType keyType)
    {
        var identity = keyType == KeyType.Bls12381G1 ? G1(0, 0xC0) : G2(0, 0, 0xC0);

        var act = () => Generator.FromPublicKey(keyType, identity);

        act.Should().Throw<ArgumentException>().WithMessage($"Invalid {keyType} public key: it is the identity point.*");
    }

    // ── IsValidEcPoint ──

    [Theory]
    [MemberData(nameof(ValidKeys))]
    public void IsValidEcPoint_ValidKey_ReturnsTrue(string label, KeyType keyType, byte[] publicKey)
        => keyType.IsValidEcPoint(publicKey).Should().BeTrue(label);

    [Theory]
    [MemberData(nameof(InvalidKeys))]
    public void IsValidEcPoint_InvalidKey_ReturnsFalse(string label, KeyType keyType, byte[] publicKey)
        => keyType.IsValidEcPoint(publicKey).Should().BeFalse(label);

    [Theory]
    [MemberData(nameof(WrongLengthKeys))]
    public void IsValidEcPoint_WrongLength_ReturnsFalse(string label, KeyType keyType, byte[] publicKey)
        => keyType.IsValidEcPoint(publicKey).Should().BeFalse(label);

    [Theory]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void IsValidEcPoint_Null_ReturnsFalse(KeyType keyType)
        => keyType.IsValidEcPoint(null!).Should().BeFalse();

    // ── JwkConverter.ExtractPublicKey ──

    private static JsonWebKey OkpJwk(KeyType keyType, byte[] x) => new()
    {
        Kty = "OKP",
        Crv = keyType == KeyType.Bls12381G1 ? "BLS12381G1" : "BLS12381G2",
        X = Multibase.Encode(x, MultibaseEncoding.Base64Url, includePrefix: false),
    };

    [Theory]
    [MemberData(nameof(ValidKeys))]
    public void ExtractPublicKey_ValidKey_RoundTrips(string label, KeyType keyType, byte[] publicKey)
    {
        var (extractedType, extracted) = JwkConverter.ExtractPublicKey(JwkConverter.ToPublicJwk(keyType, publicKey));

        extractedType.Should().Be(keyType, label);
        extracted.Should().Equal(publicKey, label);
    }

    [Theory]
    [MemberData(nameof(InvalidKeys))]
    public void ExtractPublicKey_InvalidKey_ThrowsArgumentExceptionNamingJwk(string label, KeyType keyType, byte[] publicKey)
    {
        var act = () => JwkConverter.ExtractPublicKey(OkpJwk(keyType, publicKey));

        act.Should().Throw<ArgumentException>(label).WithParameterName("jwk");
    }

    [Theory]
    [MemberData(nameof(WrongLengthKeys))]
    public void ExtractPublicKey_WrongLength_ThrowsArgumentExceptionNamingJwk(string label, KeyType keyType, byte[] publicKey)
    {
        var act = () => JwkConverter.ExtractPublicKey(OkpJwk(keyType, publicKey));

        act.Should().Throw<ArgumentException>(label).WithParameterName("jwk");
    }

    // ── Fuzz-lite: the three paths agree, and only contract outcomes occur (NFR-3) ──

    [Theory]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void AllThreePaths_AgreeOnSeededRandomInput(KeyType keyType)
    {
        // Seeded, so a failure reproduces. The first byte cycles through every flag combination
        // so each layer of the decoder is reached: random x with the compression flag (mostly
        // off the curve or outside the subgroup), the infinity forms, and the refused flag sets.
        var random = new Random(54);
        var length = keyType == KeyType.Bls12381G1 ? 48 : 96;
        var valid = Hex(keyType == KeyType.Bls12381G1 ? Bp1 : PublicKey841);
        var accepted = 0;
        for (var i = 0; i < 512; i++)
        {
            var candidate = new byte[length];
            random.NextBytes(candidate);
            candidate[0] = (byte)((candidate[0] & 0x1F) | ((i % 8) << 5));
            if (i % 64 == 0)
                candidate = valid; // and some that are valid, so agreement is not vacuous

            var fromPublicKey = Record.Exception(() => Generator.FromPublicKey(keyType, candidate));
            var extract = Record.Exception(() => JwkConverter.ExtractPublicKey(OkpJwk(keyType, candidate)));
            var isValid = keyType.IsValidEcPoint(candidate);

            if (fromPublicKey is not null)
                fromPublicKey.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("publicKey");
            if (extract is not null)
                extract.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be("jwk");
            (fromPublicKey is null).Should().Be(isValid, $"FromPublicKey and IsValidEcPoint agree on {Convert.ToHexString(candidate)}");
            (extract is null).Should().Be(isValid, $"ExtractPublicKey and IsValidEcPoint agree on {Convert.ToHexString(candidate)}");
            if (isValid)
                accepted++;
        }

        // Exactly the eight injected valid keys: a random x is in the subgroup with probability
        // about 2^-126, and the seed is fixed, so this is not a probabilistic assertion (L17).
        accepted.Should().Be(8);
    }

    [Fact]
    public void ConcurrentImports_GiveTheSameAnswerAsSequentialOnes()
    {
        // NFR-4: 8 threads × 100 imports on shared generator and inputs, valid and invalid
        // keys of both groups interleaved; every answer must match the single-threaded one.
        (KeyType Type, byte[] Key, bool Valid)[] inputs =
        [
            (KeyType.Bls12381G2, Hex(PublicKey841), true),
            (KeyType.Bls12381G2, G2(0, 0, 0xC0), false),
            (KeyType.Bls12381G2, G2(0, 2), false),
            (KeyType.Bls12381G1, Hex(Bp1), true),
            (KeyType.Bls12381G1, G1(4), false),
            (KeyType.Bls12381G1, G1(1), false),
        ];
        var failures = 0;

        Parallel.For(0, 8, new ParallelOptions { MaxDegreeOfParallelism = 8 }, thread =>
        {
            for (var i = 0; i < 100; i++)
            {
                var (type, key, valid) = inputs[(thread + i) % inputs.Length];
                var imported = Record.Exception(() => Generator.FromPublicKey(type, key)) is null;
                var extracted = Record.Exception(() => JwkConverter.ExtractPublicKey(OkpJwk(type, key))) is null;
                if (imported != valid || extracted != valid || type.IsValidEcPoint(key) != valid)
                    Interlocked.Increment(ref failures);
            }
        });

        failures.Should().Be(0);
    }

    /// <summary>
    /// Adversarial pass, round 1: the decoder read the caller's memory in place, and Nethermind
    /// reads the flag byte in managed code to choose how many bytes blst may read before blst
    /// reads it again. A writer racing byte 0 made blst read 48 (G1) or 96 (G2) bytes past the
    /// key, and past the array when it ended at a guard page (SIGBUS). The validator now decodes a
    /// private copy.
    /// </summary>
    /// <remarks>
    /// The key is a slice of a larger array whose next bytes are an off-curve y, and a background
    /// thread toggles the compression flag (BP1: 0x97 ↔ 0x17; the §8.4.1 key: 0xA8 ↔ 0x08). Read
    /// within the slice, either value gives "valid" or "not the canonical compressed encoding"; only
    /// a decoder that read past the slice, taking it as an uncompressed point with that y, can answer
    /// "not a point on the curve". The fixed code can never produce that answer, so this test
    /// cannot fail spuriously. It detects a regression only where the writer runs at the same time
    /// as the decoder: with two or more cores the pre-fix code failed within 30 ms (macOS, 14 cores;
    /// Linux containers with 2 and 4 CPUs; CI's runners have at least 3). On a single CPU the race
    /// is almost never hit and the test passes against broken code too (adversarial round 2).
    /// </remarks>
    [Theory]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void Validator_CallerBufferChangingDuringDecode_IsNeverReadPastTheKey(KeyType keyType)
    {
        var key = Hex(keyType == KeyType.Bls12381G1 ? Bp1 : PublicKey841);
        var length = key.Length;
        var buffer = new byte[2 * length];
        key.CopyTo(buffer, 0);
        buffer.AsSpan(length).Fill(0x01); // y = 0x0101…01: below p, off the curve for this x
        byte compressed = key[0], uncompressed = (byte)(key[0] & 0x1F);

        var stop = 0;
        var writer = new Thread(() =>
        {
            while (Volatile.Read(ref stop) == 0)
            {
                buffer[0] = uncompressed;
                buffer[0] = compressed;
            }
        }) { IsBackground = true };
        writer.Start();

        string? overRead = null;
        try
        {
            var elapsed = System.Diagnostics.Stopwatch.StartNew();
            while (overRead is null && elapsed.Elapsed < TimeSpan.FromSeconds(2))
            {
                for (var i = 0; i < 256; i++)
                {
                    var problem = BlsPublicKeyValidator.Problem(keyType, buffer.AsSpan(0, length));
                    if (problem is not null && problem.Contains("not a point on the curve", StringComparison.Ordinal))
                    {
                        overRead = problem;
                        break;
                    }
                }
            }
        }
        finally
        {
            Volatile.Write(ref stop, 1);
            writer.Join(TimeSpan.FromSeconds(5)).Should().BeTrue("the writer thread stops");
        }

        overRead.Should().BeNull("the decoder must only ever see the key's own bytes");
    }

    // ── The vectors are what they are claimed to be (no use of the validator under test) ──

    /// <summary>Whether x³ + 4 is a square in GF(p) (E1: y² = x³ + 4).</summary>
    private static bool G1RightHandSideIsSquare(BigInteger x)
    {
        var rhs = (BigInteger.ModPow(x, 3, P) + 4) % P;
        return rhs.IsZero || BigInteger.ModPow(rhs, (P - 1) / 2, P).IsOne;
    }

    /// <summary>
    /// Whether x³ + 4(1 + I) is a square in GF(p²) (E2), x = x0 + x1·I with I² = −1. A non-zero
    /// element of GF(p²) is a square exactly when its norm c0² + c1² is a square in GF(p).
    /// </summary>
    private static bool G2RightHandSideIsSquare(BigInteger x1, BigInteger x0)
    {
        var a = ((x0 * x0 - x1 * x1) % P + P) % P;     // x² = a + b·I
        var b = 2 * x0 * x1 % P;
        var c0 = (((a * x0 - b * x1) % P + P) % P + 4) % P; // x³ + 4 + 4·I
        var c1 = ((a * x1 + b * x0) % P + 4) % P;
        var norm = (c0 * c0 + c1 * c1) % P;
        return norm.IsZero || BigInteger.ModPow(norm, (P - 1) / 2, P).IsOne;
    }

    private static readonly byte[] RLittleEndian = R.ToByteArray(isUnsigned: true, isBigEndian: false);

    private static bool G1TimesRIsIdentity(byte[] encoded)
    {
        var point = new Bls.P1Affine();
        point.TryDecode(encoded, out Bls.ERROR error).Should().BeTrue($"the vector must decode ({error})");
        return new Bls.P1(point).Mult(RLittleEndian).IsInf();
    }

    private static bool G2TimesRIsIdentity(byte[] encoded)
    {
        var point = new Bls.P2Affine();
        point.TryDecode(encoded, out Bls.ERROR error).Should().BeTrue($"the vector must decode ({error})");
        return new Bls.P2(point).Mult(RLittleEndian).IsInf();
    }

    [Fact]
    public void VectorProperties()
    {
        // Sanity for the [r]P test itself: a published point times r is the identity, so the
        // non-identity results below are not an artefact of the scalar's byte order.
        G1TimesRIsIdentity(Hex(Bp1)).Should().BeTrue();
        G2TimesRIsIdentity(Hex(PublicKey841)).Should().BeTrue();

        // Off the curve.
        G1RightHandSideIsSquare(1).Should().BeFalse("G1 x = 1: 5 is not a square mod p");
        G1RightHandSideIsSquare(SplitG1(OffCurveG1Varied).X).Should().BeFalse();
        G2RightHandSideIsSquare(0, 0).Should().BeFalse("G2 x = 0: the norm of 4(1 + I) is 32, and 2 is not a square because p ≡ 3 mod 8");
        (P % 8).Should().Be(3);
        var offG2 = SplitG2(OffCurveG2Varied);
        G2RightHandSideIsSquare(offG2.X1, offG2.X0).Should().BeFalse();

        // On the curve but outside the subgroup.
        G1RightHandSideIsSquare(4).Should().BeTrue("G1 x = 4: 68 is a square mod p");
        G1TimesRIsIdentity(G1(4)).Should().BeFalse();
        G1RightHandSideIsSquare(SplitG1(OutsideSubgroupG1Varied).X).Should().BeTrue();
        G1TimesRIsIdentity(OutsideSubgroupG1Varied).Should().BeFalse();
        G2RightHandSideIsSquare(0, 2).Should().BeTrue();
        G2TimesRIsIdentity(G2(0, 2)).Should().BeFalse();
        var outG2 = SplitG2(OutsideSubgroupG2Varied);
        G2RightHandSideIsSquare(outG2.X1, outG2.X0).Should().BeTrue();
        G2TimesRIsIdentity(OutsideSubgroupG2Varied).Should().BeFalse();

        // G1 x = 0: (0, ±2) is on the curve (4 is a square) and has order 3 — the tangent there
        // is horizontal (slope 3x²/2y = 0), so 2P = (0, −y) = −P and 3P = O. r is a prime other
        // than 3, so neither point is in G1. blst refuses these while decoding.
        G1RightHandSideIsSquare(0).Should().BeTrue();
        (R % 3).Should().NotBe(BigInteger.Zero);

        // The x ≥ p vectors are made from real keys whose coordinates fit after adding p.
        var limit = BigInteger.One << 381;
        (SplitG1(SmallXG1).X + P).Should().BeLessThan(limit);
        (SplitG2(SmallXG2).X1 + P).Should().BeLessThan(limit);
        (SplitG2(SmallXG2).X0 + P).Should().BeLessThan(limit);
    }

    [Fact]
    public void SmallXKeys_AreThePublicKeysOfTheirScalars()
    {
        static byte[] Scalar(byte value)
        {
            var scalar = new byte[32];
            scalar[^1] = value;
            return scalar;
        }

        using var g1 = Generator.FromPrivateKey(KeyType.Bls12381G1, Scalar(2));
        g1.PublicKey.Should().Equal(Hex(SmallXG1));
        using var g2 = Generator.FromPrivateKey(KeyType.Bls12381G2, Scalar(5));
        g2.PublicKey.Should().Equal(Hex(SmallXG2));
    }

    // ── Paths that were already safe, pinned so they stay so ──

    [Theory]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public async Task CapableStoreImport_InvalidPublicKeyWithValidSecret_IsRefused(KeyType keyType)
    {
        // The store derives the public key from the secret and requires the transferred one to
        // match, so an invalid public key never becomes the identity a store publishes.
        using var store = new CapableInMemoryKeyStore(Generator, new DefaultCryptoProvider());
        using var genuine = Generator.Generate(keyType);
        var identity = keyType == KeyType.Bls12381G1 ? G1(0, 0xC0) : G2(0, 0, 0xC0);
        using var material = TransferableKeyMaterial.FromRawKey(keyType, identity, genuine.PrivateKey);

        var act = () => store.ImportAsync(new KeyImportRequest(new KeyOperationId("op"), "k", material));

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("request");
    }
}
