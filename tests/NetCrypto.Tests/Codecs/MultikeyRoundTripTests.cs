using FluentAssertions;
using NetCid;
using NetCrypto.Tests.KeyStore;

namespace NetCrypto.Tests.Codecs;

/// <summary>
/// Issue #83(e), FR-1: <c>NetCid.Multikey.TryDecode</c> is the strict inverse of NetCrypto's
/// <c>MultibasePublicKey</c> (base58btc <c>z</c> + multicodec varint + raw key), so one key has one
/// string. NetCrypto adds no decoder (owner decision D4); these tests pin the NetCid 1.6.0 behavior
/// the XML docs rely on. Each refused input is a single change to a valid string, so a decoder
/// that let that change through would accept it as the same key. The other-base and mixed-case
/// rows are spellings <c>NetCid.Multibase.Decode</c> reads; most of the other second spellings
/// (non-minimal varints, whitespace, a byte-order mark, a <c>Z</c> prefix) are refused by
/// <c>Multibase.Decode</c> and <c>Multicodec.Decode</c> too, so those rows guard against a looser
/// decoder, not against <c>Multibase.Decode</c>.
/// </summary>
public class MultikeyRoundTripTests
{
    private static readonly DefaultKeyGenerator Generator = new();

    /// <summary>Ed25519 seed 0x01..0x20: the FR-1 golden key, so every string below is fixed.</summary>
    private static readonly byte[] Seed = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    private const string GoldenEd25519 = "z6MkneMkZqwqRiU5mJzSG3kDwzt9P8C59N4NGTfBLfSGE7c7";

    // Its public key, written out so building theory data during discovery calls no backend.
    private static readonly byte[] GoldenEd25519PublicKey =
        Convert.FromHexString("79B5562E8FE654F94078B112E8A98BA7901F853AE695BED7E0E3910BAD049664");

    public static TheoryData<KeyType> AllKeyTypes() => new(Enum.GetValues<KeyType>());

    private static StoredKeyInfo InfoOf(KeyType keyType, byte[] publicKey) => new()
    {
        Alias = "multikey", KeyType = keyType, PublicKey = publicKey, InstanceId = new KeyInstanceId("instance-1"),
    };

    private static (byte[] PublicKey, byte[] Prefixed, string Canonical) FixedEd25519()
    {
        using var pair = Generator.FromPrivateKey(KeyType.Ed25519, Seed);
        var publicKey = pair.PublicKey;
        var canonical = pair.MultibasePublicKey;
        publicKey.Should().Equal(GoldenEd25519PublicKey, "the fixed key is the FR-1 golden key");
        canonical.Should().Be(GoldenEd25519, "the fixed key is the FR-1 golden key");
        return (publicKey, Multicodec.Prefix(Multicodec.Ed25519Pub, publicKey), canonical);
    }

    private static void RefusedByMultikey(string input, string because = "")
    {
        Multikey.TryDecode(input, out var codec, out var key).Should().BeFalse(because);
        codec.Should().Be(0UL);
        key.Should().BeNull();
        FluentActions.Invoking(() => Multikey.Decode(input)).Should().Throw<CidFormatException>();
    }

    // Enum.GetValues, so a member appended to KeyType is a new row rather than a skipped one.
    [Theory]
    [MemberData(nameof(AllKeyTypes))]
    public void MultibasePublicKey_OfAGeneratedKey_DecodesThroughMultikey_ToItsCodecAndKey(KeyType keyType)
    {
        using var pair = Generator.Generate(keyType);
        var publicKey = pair.PublicKey;
        var multibase = pair.MultibasePublicKey;

        Multikey.TryDecode(multibase, out var codec, out var decoded).Should().BeTrue();
        codec.Should().Be(keyType.GetMulticodec());
        decoded.Should().Equal(publicKey);
        var (decodeCodec, decodeKey) = Multikey.Decode(multibase);
        decodeCodec.Should().Be(codec);
        decodeKey.Should().Equal(publicKey);
        Multikey.Encode(codec, decoded).Should().Be(multibase, "NetCrypto emits the one spelling Multikey.Encode defines");

        using var signer = new KeyPairSigner(pair, CapableStoreTestSupport.CryptoProvider, ownsKeyPair: false);
        signer.MultibasePublicKey.Should().Be(multibase, "KeyPairSigner's");
        Generator.FromPublicKey(keyType, publicKey).MultibasePublicKey.Should().Be(multibase, "PublicKeyReference's");
        InfoOf(keyType, publicKey).MultibasePublicKey.Should().Be(multibase, "StoredKeyInfo's");
    }

    // The issue's finding, still true on NetCid 1.6.0: Multibase.Decode reads the same bytes from
    // five more bases. Multikey.TryDecode reads only base58btc.
    [Theory]
    [InlineData(MultibaseEncoding.Base32Lower, 'b')]
    [InlineData(MultibaseEncoding.Base32Upper, 'B')]
    [InlineData(MultibaseEncoding.Base36Lower, 'k')]
    [InlineData(MultibaseEncoding.Base36Upper, 'K')]
    [InlineData(MultibaseEncoding.Base64Url, 'u')]
    public void TheSameKeyInAnotherBase_IsReadByMultibaseDecode_ButRefusedByMultikey(MultibaseEncoding encoding, char prefix)
    {
        var (publicKey, prefixed, canonical) = FixedEd25519();
        Multikey.TryDecode(canonical, out _, out var key).Should().BeTrue("the control");
        key.Should().Equal(publicKey);

        var other = Multibase.Encode(prefixed, encoding);

        other[0].Should().Be(prefix);
        other.Should().NotBe(canonical);
        Multibase.Decode(other).Should().Equal(prefixed, "Multibase.Decode reads this spelling as the same key");
        RefusedByMultikey(other);
    }

    // Multibase.Decode also ignores case inside base32 and base36 bodies (both prefixes). The
    // multibase table calls these bases case-insensitive, so this is NetCid following it, and one
    // more reason the docs say not to read keys with Multibase.Decode.
    [Theory]
    [InlineData(MultibaseEncoding.Base32Lower)]
    [InlineData(MultibaseEncoding.Base32Upper)]
    [InlineData(MultibaseEncoding.Base36Lower)]
    [InlineData(MultibaseEncoding.Base36Upper)]
    public void AMixedCaseBase32OrBase36Body_IsReadByMultibaseDecode_ButRefusedByMultikey(MultibaseEncoding encoding)
    {
        var (_, prefixed, _) = FixedEd25519();
        var spelled = Multibase.Encode(prefixed, encoding);
        var body = spelled[1..].ToCharArray();
        var flipped = 0;
        for (var i = 0; i < body.Length && flipped < 5; i++)
        {
            if (!char.IsAsciiLetter(body[i])) continue;
            body[i] = char.IsAsciiLetterUpper(body[i]) ? char.ToLowerInvariant(body[i]) : char.ToUpperInvariant(body[i]);
            flipped++;
        }
        var mixed = spelled[0] + new string(body);

        flipped.Should().Be(5);
        mixed.Should().NotBe(spelled);
        Multibase.Decode(mixed).Should().Equal(prefixed, "Multibase.Decode reads a mixed-case body as the same bytes");
        RefusedByMultikey(mixed);
    }

    public static TheoryData<string, string> SecondSpellings()
    {
        var publicKey = GoldenEd25519PublicKey;
        const string canonical = GoldenEd25519;
        var z = (byte[] payload) => Multibase.Encode(payload, MultibaseEncoding.Base58Btc);
        return new()
        {
            // 0xed as a three-byte varint: decodes to the same codec under a lenient varint reader.
            { "non-minimal varint ed 81 00", z([0xed, 0x81, 0x00, .. publicKey]) },
            { "non-minimal varint ed 81 80 00", z([0xed, 0x81, 0x80, 0x00, .. publicKey]) },
            // Each leading base58 '1' is a leading zero byte, which a reader that skips them would drop.
            { "leading zero byte (z1...)", "z1" + canonical[1..] },
            { "leading space", " " + canonical },
            { "trailing space", canonical + " " },
            { "trailing newline", canonical + "\n" },
            { "byte-order mark", "\uFEFF" + canonical },
            // 'Z' is base58flickr in the multibase table, not an upper-case base58btc prefix.
            { "upper-case Z prefix", "Z" + canonical[1..] },
        };
    }

    [Theory]
    [MemberData(nameof(SecondSpellings))]
    public void ASecondSpellingOfTheSameKey_IsRefusedByMultikey(string change, string input)
    {
        var (_, _, canonical) = FixedEd25519();
        Multikey.TryDecode(canonical, out _, out _).Should().BeTrue("the control");

        RefusedByMultikey(input, change);
    }

    public static TheoryData<string, ulong, byte[]> KeysThatAreNotPoints() => new()
    {
        { "P-256, 02 || x = 1 (no point has this x)", Multicodec.P256Pub, [0x02, .. new byte[31], 0x01] },
        { "P-256, 02 || x = 2^256 - 1 (x >= p)", Multicodec.P256Pub, [0x02, .. Enumerable.Repeat((byte)0xFF, 32)] },
        { "secp256k1, 02 || x = 0 (no point has this x)", Multicodec.Secp256k1Pub, [0x02, .. new byte[32]] },
        { "BLS12-381 G1 identity", Multicodec.Bls12381G1Pub, [0xC0, .. new byte[47]] },
        { "BLS12-381 G2 identity", Multicodec.Bls12381G2Pub, [0xC0, .. new byte[95]] },
    };

    // Multikey checks the codec, the length and the SEC1 prefix, not the point. The docs send a
    // caller on to FromPublicKey, which refuses all of these.
    [Theory]
    [MemberData(nameof(KeysThatAreNotPoints))]
    public void MultikeyAcceptsAKeyThatIsNotAPoint_AndFromPublicKeyRefusesIt(string what, ulong codec, byte[] rawKey)
    {
        var input = Multibase.Encode(Multicodec.Prefix(codec, rawKey), MultibaseEncoding.Base58Btc);

        Multikey.TryDecode(input, out var decodedCodec, out var decoded).Should().BeTrue($"Multikey does not check the point: {what}");
        decodedCodec.Should().Be(codec);
        decoded.Should().Equal(rawKey);
        var keyType = KeyTypeExtensions.FromMulticodec(decodedCodec);
        FluentActions.Invoking(() => Generator.FromPublicKey(keyType, decoded))
            .Should().Throw<ArgumentException>().Which.ParamName.Should().Be("publicKey");
    }

    public static TheoryData<KeyType, string> EcSignAlgorithms() => new()
    {
        { KeyType.P256, "es256-der" },
        { KeyType.P384, "es384-der" },
        { KeyType.P521, "es512-der" },
        { KeyType.Secp256k1, "es256k" },
    };

    // An uncompressed EC key is encoded as given (FR-7b, KeyInstanceSigner's docs): the result is
    // not a Multikey value, and Multikey refuses it rather than reading a second spelling.
    [Theory]
    [MemberData(nameof(EcSignAlgorithms))]
    public void MultibasePublicKey_OfAnUncompressedEcKey_IsEncodedAsGiven_AndRefusedByMultikey(KeyType keyType, string algorithm)
    {
        using var generated = Generator.Generate(keyType);
        var uncompressed = keyType.ToUncompressed(generated.PublicKey);
        var expected = Multibase.Encode(Multicodec.Prefix(keyType.GetMulticodec(), uncompressed), MultibaseEncoding.Base58Btc);
        using var pair = new KeyPair { KeyType = keyType, PublicKey = uncompressed, PrivateKey = generated.PrivateKey };
        var info = InfoOf(keyType, uncompressed);
        using var store = CapableStoreTestSupport.NewStore();
        var signer = new KeyInstanceSigner(
            store, info, new KeyStoreCapability(keyType, KeyStoreOperation.Sign, new KeyStoreAlgorithmId(algorithm), CapableInMemoryKeyStore.MaxSignInputBytes));

        pair.MultibasePublicKey.Should().Be(expected, "KeyPair's");
        new PublicKeyReference { KeyType = keyType, PublicKey = uncompressed }.MultibasePublicKey.Should().Be(expected, "PublicKeyReference's");
        info.MultibasePublicKey.Should().Be(expected, "StoredKeyInfo's");
        signer.MultibasePublicKey.Should().Be(expected, "KeyInstanceSigner's");
        RefusedByMultikey(expected);
        FluentActions.Invoking(() => Multikey.Encode(keyType.GetMulticodec(), uncompressed)).Should().Throw<ArgumentException>();
        Multikey.TryDecode(generated.MultibasePublicKey, out _, out var compressed).Should().BeTrue("the compressed control");
        compressed.Should().Equal(generated.PublicKey);
    }
}
