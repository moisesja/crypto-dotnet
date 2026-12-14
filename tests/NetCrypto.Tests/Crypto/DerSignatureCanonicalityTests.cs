using System.Formats.Asn1;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using FluentAssertions;
using NetCrypto.Tests.KeyStore;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #83 (d), owner decision D3: a NIST-curve ECDSA signature verified as
/// <see cref="EcdsaSignatureFormat.Der"/> is accepted only in the one DER encoding of its
/// <c>(r, s)</c>, on every platform.
/// </summary>
/// <remarks>
/// <para>
/// <b>Published bytes.</b> The keys and signatures are RFC 6979 Appendix A.2.5 (P-256 with
/// SHA-256), A.2.6 (P-384 with SHA-384) and A.2.7 (P-521 with SHA-512), messages "sample" and
/// "test", copied from https://www.rfc-editor.org/rfc/rfc6979.txt. Those are the hashes
/// <see cref="DefaultCryptoProvider"/> pairs with each curve. The RFC gives <c>r</c> and <c>s</c>
/// as numbers; each vector's canonical DER is written here by hand from those hex strings
/// (tag, length, a <c>00</c> sign byte where the top bit is set), not by any ASN.1 library, and
/// <see cref="PublishedCanonicalDerIsTheEncodingOfThePublishedPair"/> checks it against the
/// published numbers through <c>System.Formats.Asn1</c>.
/// </para>
/// <para>
/// <b>Which rows are regression evidence (lesson L54).</b> The rows marked <i>regression</i> decode,
/// under a reader that takes each <c>INTEGER</c>'s content as an unsigned magnitude and ignores
/// what follows, to the published valid <c>(r, s)</c>: sign byte removed, extra leading zero, a
/// non-minimal length on the <c>SEQUENCE</c> or an <c>INTEGER</c>, trailing bytes, and a third
/// <c>INTEGER</c>. Every other check passes for them, so only the strictness rule can return
/// <c>false</c>. The rows marked <i>contract</i> cannot satisfy the verification equation
/// (<c>r = 0</c>, <c>s = 0</c>, a negative value other than the sign-stripped one, a single
/// <c>INTEGER</c>, empty and one-byte input), so the platform refuses them too; they pin the
/// contract, not the check. Some regression rows are refused by a platform even without the
/// check: removing the check on macOS fails only the sign-byte rows (issue #83 revert proof).
/// </para>
/// <para>
/// <b>Negative values.</b> Removing the <c>00</c> before a byte of <c>0x80</c> or more is itself
/// a negative <c>INTEGER</c> in DER (value <c>r − 2^(8k)</c>), chosen so a magnitude reader
/// recovers <c>r</c>. The separate negative row encodes <c>−r</c> correctly in two's complement;
/// a magnitude reader reads <c>2^(8k) − r</c>, which is not <c>r</c>, so it is a contract row.
/// </para>
/// <para>
/// <b>Trailing bytes (lesson L30).</b> Tails of 1, 2 and 16 bytes, each as an all-zero fill
/// (<c>00 00</c> also looks like a BER end-of-contents marker) and a varied non-zero fill
/// (<c>0xA5</c>, <c>0x5A</c>, …). Two fills are not "any content": a check keyed to another
/// fixed value is not covered.
/// </para>
/// <para>
/// <b>Generated signatures (lesson L17).</b> No published SHA-512 P-521 vector has an <c>s</c> whose
/// top bit is set after its leading zero byte, so the sign-byte row for <c>s</c> on P-521, the
/// key-store and signer tests, and the encoder edge-case test sign in a bounded loop. The
/// bounds and miss probabilities are stated at each loop; every miss probability is below
/// <c>10^-20</c>.
/// </para>
/// </remarks>
public class DerSignatureCanonicalityTests
{
    private static readonly DefaultCryptoProvider Crypto = new();

    // ---- RFC 6979 A.2.5 / A.2.6 / A.2.7 (published bytes) ----

    internal const string P256Ux = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
    internal const string P256Uy = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
    internal const string P256SampleR = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716";
    internal const string P256SampleS = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";
    private const string P256TestR = "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367";
    private const string P256TestS = "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083";

    private const string P384Ux = "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13";
    private const string P384Uy = "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720";
    private const string P384SampleR = "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46";
    private const string P384SampleS = "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8";
    private const string P384TestR = "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB";
    private const string P384TestS = "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5";

    // P-521 values are printed in the RFC as 131 hex digits (521 bits).
    private const string P521Ux = "1894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD371123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4";
    private const string P521Uy = "0493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A28A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5";
    private const string P521SampleR = "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA";
    private const string P521SampleS = "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A";
    private const string P521TestR = "13E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10CDB93482FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D";
    private const string P521TestS = "1FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78A19CA69EFF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3";

    private sealed record Vector(string Name, KeyType KeyType, string PublicKeyHex, string Message,
        string R, string S, string CanonicalDerHex)
    {
        public byte[] PublicKey => Convert.FromHexString(PublicKeyHex);
        public byte[] Data => System.Text.Encoding.ASCII.GetBytes(Message);
        public byte[] CanonicalDer => Convert.FromHexString(CanonicalDerHex);
        public BigInteger RValue => ParseHex(R);
        public BigInteger SValue => ParseHex(S);
    }

    // Canonical DER written by hand from the published hex: "30" len, then "02" len [00] value
    // for r and for s. A 00 precedes a value whose first byte is 0x80 or more; P-521's 131-digit
    // values are padded to 66 bytes ("0" + value) or, when that leaves a 00 first byte, cut to 65
    // (value without its leading "0"); its 135/136-byte content needs the long form 81 87 / 81 88.
    private static readonly Vector[] Vectors =
    [
        new("P256-sample", KeyType.P256, "04" + P256Ux + P256Uy, "sample", P256SampleR, P256SampleS,
            "3046" + "0221" + "00" + P256SampleR + "0221" + "00" + P256SampleS),
        new("P256-test", KeyType.P256, "04" + P256Ux + P256Uy, "test", P256TestR, P256TestS,
            "3045" + "0221" + "00" + P256TestR + "0220" + P256TestS),
        new("P384-sample", KeyType.P384, "04" + P384Ux + P384Uy, "sample", P384SampleR, P384SampleS,
            "3066" + "0231" + "00" + P384SampleR + "0231" + "00" + P384SampleS),
        new("P384-test", KeyType.P384, "04" + P384Ux + P384Uy, "test", P384TestR, P384TestS,
            "3066" + "0231" + "00" + P384TestR + "0231" + "00" + P384TestS),
        new("P521-sample", KeyType.P521, "04" + "0" + P521Ux + "0" + P521Uy, "sample", P521SampleR, P521SampleS,
            "308187" + "0242" + "00" + P521SampleR[1..] + "0241" + P521SampleS[1..]),
        new("P521-test", KeyType.P521, "04" + "0" + P521Ux + "0" + P521Uy, "test", P521TestR, P521TestS,
            "308188" + "0242" + "0" + P521TestR + "0242" + "0" + P521TestS),
    ];

    private static Vector VectorNamed(string name) => Vectors.Single(v => v.Name == name);

    private static BigInteger ParseHex(string hex) => BigInteger.Parse("0" + hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static BigInteger OrderOf(KeyType keyType) => keyType switch
    {
        KeyType.P256 => ParseHex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
        KeyType.P384 => ParseHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973"),
        KeyType.P521 => ParseHex("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409"),
        _ => throw new ArgumentOutOfRangeException(nameof(keyType)),
    };

    private static int OrderLength(KeyType keyType) => keyType switch
    {
        KeyType.P256 => 32,
        KeyType.P384 => 48,
        KeyType.P521 => 66,
        _ => throw new ArgumentOutOfRangeException(nameof(keyType)),
    };

    // ---- Hand encoders (independent of the reader under test and of AsnWriter) ----

    // The DER content of a positive INTEGER: minimal big-endian two's complement, so a 00 sign
    // byte only when the top bit of the first byte would otherwise be set.
    private static byte[] Content(BigInteger value) => value.ToByteArray(isUnsigned: false, isBigEndian: true);

    private static byte[] Integer(byte[] content) => [0x02, checked((byte)content.Length), .. content];

    private static byte[] IntegerLongForm(byte[] content) => [0x02, 0x81, checked((byte)content.Length), .. content];

    private static byte[] Sequence(byte[] content) => content.Length < 0x80
        ? [0x30, (byte)content.Length, .. content]
        : [0x30, 0x81, checked((byte)content.Length), .. content];

    private static byte[] SequenceLongFormOneOctet(byte[] content) => [0x30, 0x81, checked((byte)content.Length), .. content];

    private static byte[] SequenceLongFormTwoOctets(byte[] content) => [0x30, 0x82, 0x00, checked((byte)content.Length), .. content];

    private static byte[] Der(byte[] rContent, byte[] sContent) => Sequence([.. Integer(rContent), .. Integer(sContent)]);

    private static byte[] Fill(int length, bool zero)
    {
        var tail = new byte[length];
        if (!zero)
        {
            for (var i = 0; i < length; i++)
                tail[i] = (byte)(i % 2 == 0 ? 0xA5 : 0x5A + i);
        }
        return tail;
    }

    // ---- Rows ----

    /// <summary>The kind of row: a regression row decodes leniently to the valid pair.</summary>
    private enum Kind { Control, Regression, Contract }

    private sealed record Row(string Name, Kind Kind, Func<Vector, byte[]?> Build);

    // A row returns null when the vector lacks the property it needs (e.g. no sign byte to remove).
    private static readonly Row[] Rows =
    [
        new("canonical", Kind.Control, v => v.CanonicalDer),
        new("canonical-r-n-minus-s", Kind.Control,
            v => Der(Content(v.RValue), Content(OrderOf(v.KeyType) - v.SValue))),
        new("sign-byte-removed-r", Kind.Regression,
            v => Content(v.RValue) is [0x00, .. var r] ? Der(r, Content(v.SValue)) : null),
        new("sign-byte-removed-s", Kind.Regression,
            v => Content(v.SValue) is [0x00, .. var s] ? Der(Content(v.RValue), s) : null),
        new("extra-zero-r", Kind.Regression, v => Der([0x00, .. Content(v.RValue)], Content(v.SValue))),
        new("extra-zero-s", Kind.Regression, v => Der(Content(v.RValue), [0x00, .. Content(v.SValue)])),
        new("sequence-length-long-form", Kind.Regression, v =>
        {
            byte[] body = [.. Integer(Content(v.RValue)), .. Integer(Content(v.SValue))];
            return body.Length < 0x80 ? SequenceLongFormOneOctet(body) : null; // P-521 already needs 0x81
        }),
        new("sequence-length-two-octets", Kind.Regression,
            v => SequenceLongFormTwoOctets([.. Integer(Content(v.RValue)), .. Integer(Content(v.SValue))])),
        new("integer-length-long-form-r", Kind.Regression,
            v => Sequence([.. IntegerLongForm(Content(v.RValue)), .. Integer(Content(v.SValue))])),
        new("integer-length-long-form-s", Kind.Regression,
            v => Sequence([.. Integer(Content(v.RValue)), .. IntegerLongForm(Content(v.SValue))])),
        new("trailing-1-zero", Kind.Regression, v => [.. v.CanonicalDer, .. Fill(1, zero: true)]),
        new("trailing-1-nonzero", Kind.Regression, v => [.. v.CanonicalDer, .. Fill(1, zero: false)]),
        new("trailing-2-zero", Kind.Regression, v => [.. v.CanonicalDer, .. Fill(2, zero: true)]),
        new("trailing-2-nonzero", Kind.Regression, v => [.. v.CanonicalDer, .. Fill(2, zero: false)]),
        new("trailing-16-zero", Kind.Regression, v => [.. v.CanonicalDer, .. Fill(16, zero: true)]),
        new("trailing-16-nonzero", Kind.Regression, v => [.. v.CanonicalDer, .. Fill(16, zero: false)]),
        new("third-integer", Kind.Regression, v => Sequence(
            [.. Integer(Content(v.RValue)), .. Integer(Content(v.SValue)), .. Integer(Content(v.SValue))])),
        new("single-integer", Kind.Contract, v => Sequence(Integer(Content(v.RValue)))),
        new("negative-r", Kind.Contract, v => Der(Content(-v.RValue), Content(v.SValue))),
        new("negative-s", Kind.Contract, v => Der(Content(v.RValue), Content(-v.SValue))),
        new("r-zero", Kind.Contract, v => Der([0x00], Content(v.SValue))),
        new("s-zero", Kind.Contract, v => Der(Content(v.RValue), [0x00])),
        new("empty", Kind.Contract, _ => []),
        new("one-byte", Kind.Contract, _ => [0x30]),
        new("one-mebibyte-zero", Kind.Contract, _ => new byte[1 << 20]),
        new("one-mebibyte-after-signature", Kind.Regression,
            v => [.. v.CanonicalDer, .. Fill((1 << 20) - v.CanonicalDer.Length, zero: false)]),
    ];

    public static TheoryData<string, string> PublishedRows()
    {
        var data = new TheoryData<string, string>();
        foreach (var vector in Vectors)
        {
            foreach (var row in Rows)
            {
                if (row.Build(vector) is not null)
                    data.Add(vector.Name, row.Name);
            }
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(PublishedRows))]
    public void Verify_Der_AcceptsOnlyTheCanonicalEncoding(string vectorName, string rowName)
    {
        var vector = VectorNamed(vectorName);
        var row = Rows.Single(r => r.Name == rowName);
        var signature = row.Build(vector)!;

        bool Act() => Crypto.Verify(vector.KeyType, vector.PublicKey, vector.Data, signature, EcdsaSignatureFormat.Der);
        bool ActDefault() => Crypto.Verify(vector.KeyType, vector.PublicKey, vector.Data, signature);

        var expected = row.Kind == Kind.Control;
        Act().Should().Be(expected, "{0} on {1} is a {2} row", rowName, vectorName, row.Kind);
        ActDefault().Should().Be(expected, "the four-argument Verify defaults to DER");
    }

    [Fact]
    public void PublishedCanonicalDerIsTheEncodingOfThePublishedPair()
    {
        foreach (var vector in Vectors)
        {
            // Independent decoder: System.Formats.Asn1 in DER mode, back to the published numbers.
            var sequence = new AsnReader(vector.CanonicalDer, AsnEncodingRules.DER);
            var pair = sequence.ReadSequence();
            sequence.ThrowIfNotEmpty();
            pair.ReadInteger().Should().Be(vector.RValue, vector.Name);
            pair.ReadInteger().Should().Be(vector.SValue, vector.Name);
            pair.ThrowIfNotEmpty();

            // And the hand encoder the mutation rows use reproduces the written-out bytes.
            Der(Content(vector.RValue), Content(vector.SValue)).Should().Equal(vector.CanonicalDer, vector.Name);
        }
    }

    [Fact]
    public void RegressionRowsDecodeLenientlyToThePublishedPair()
    {
        // Lesson L54: every regression row must carry the valid (r, s) for a reader that takes each
        // INTEGER as an unsigned magnitude, skips non-minimal lengths and ignores what follows,
        // so the verification equation holds and only the strictness rule can refuse it.
        var checkedRows = 0;
        foreach (var vector in Vectors)
        {
            foreach (var row in Rows.Where(r => r.Kind == Kind.Regression))
            {
                if (row.Build(vector) is not { } signature)
                    continue;
                LenientPair(signature).Should().Be((vector.RValue, vector.SValue), "{0} on {1}", row.Name, vector.Name);
                IsCanonical(signature).Should().BeFalse("{0} on {1}", row.Name, vector.Name);
                checkedRows++;
            }
        }
        checkedRows.Should().Be(90, "5 + 3 sign-byte rows, 12 extra-zero, 4 + 6 SEQUENCE-length, 12 INTEGER-length, 36 trailing, 6 third-INTEGER, 6 long-tail rows");
    }

    // A deliberately lenient reader: BER-style lengths, unsigned magnitudes, nothing after the
    // second INTEGER inspected.
    private static (BigInteger R, BigInteger S) LenientPair(byte[] der)
    {
        var position = 1;
        ReadLength(der, ref position);
        var r = ReadMagnitude(der, ref position);
        var s = ReadMagnitude(der, ref position);
        return (r, s);

        static BigInteger ReadMagnitude(byte[] der, ref int position)
        {
            position++; // tag
            var length = ReadLength(der, ref position);
            var value = new BigInteger(der.AsSpan(position, length), isUnsigned: true, isBigEndian: true);
            position += length;
            return value;
        }

        static int ReadLength(byte[] der, ref int position)
        {
            int first = der[position++];
            if (first < 0x80)
                return first;
            var length = 0;
            for (var i = 0; i < (first & 0x7F); i++)
                length = (length << 8) | der[position++];
            return length;
        }
    }

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    public void Verify_Der_RefusesASignByteRemovedFromAGeneratedSignature(KeyType keyType)
    {
        // Covers the row no published SHA-512 P-521 vector has (s with its top bit set), and the
        // same rows on fresh keys for the other curves. A P-521 value needs a sign byte when it
        // lies in [2^519, 2^520): about one value in four; P-256 and P-384 values about one in two.
        // 256 signatures for each of r and s miss with probability at most (3/4)^256 < 10^-31.
        using var keyPair = new DefaultKeyGenerator().Generate(keyType);
        var data = "sample"u8.ToArray();

        foreach (var component in new[] { 0, 1 })
        {
            byte[]? found = null;
            for (var attempt = 0; attempt < 256 && found is null; attempt++)
            {
                var signature = Crypto.Sign(keyType, keyPair.PrivateKey, data, EcdsaSignatureFormat.Der);
                var (r, s) = StrictPair(signature);
                if ((component == 0 ? r : s) is [0x00, ..])
                    found = signature;
            }

            found.Should().NotBeNull("a sign-padded {0} turns up within 256 signatures", component == 0 ? "r" : "s");
            var (rContent, sContent) = StrictPair(found!);
            var stripped = component == 0 ? Der(rContent[1..], sContent) : Der(rContent, sContent[1..]);

            Crypto.Verify(keyType, keyPair.PublicKey, data, found!, EcdsaSignatureFormat.Der).Should().BeTrue("the control verifies");
            LenientPair(stripped).Should().Be(LenientPair(found!), "precondition: a magnitude reader recovers the pair");
            Crypto.Verify(keyType, keyPair.PublicKey, data, stripped, EcdsaSignatureFormat.Der)
                .Should().BeFalse("the sign byte of {0} was removed", component == 0 ? "r" : "s");
        }
    }

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    public void Sign_Der_EncoderEdgeCasesAllVerify(KeyType keyType)
    {
        // Sign until each of r and s has been seen with a 00 sign byte and without one, and, on
        // P-521, shorter than the field (under 66 content bytes), checking every signature on the
        // way: Sign's DER passes the strict reader and verifies. On P-256 and P-384 each value
        // carries a sign byte about half the time; on P-521 a value is sign-padded in
        // [2^519, 2^520) and shorter than the field below 2^519, about a quarter of the time
        // each (the order is about 2^521). 300 signatures miss one of the six observations with
        // probability under 6·(3/4)^300 < 10^-36; the loop stops when all are seen, usually
        // within ten signatures.
        //
        // A value shorter than the field on P-256 or P-384 (below 2^(8L-9)) turns up about once
        // in 512 values, and one DefaultCryptoProvider.Sign costs 60 to 150 ms on macOS, so
        // observing it would add about a minute per curve to every macOS run. Those encodings
        // are covered by the reader's oracle comparison (Reader_AgreesWithTheAsn1Oracle) and,
        // for Sign itself, by the issue's scratch sweep of 1,500 signatures per curve.
        const int MaxSignatures = 300;
        var orderLength = OrderLength(keyType);
        using var keyPair = new DefaultKeyGenerator().Generate(keyType);
        var data = "encoder edge cases"u8.ToArray();
        bool rPadded = false, sPadded = false, rUnpadded = false, sUnpadded = false;
        bool rShort = keyType != KeyType.P521, sShort = keyType != KeyType.P521;

        var signatures = 0;
        while (!(rPadded && sPadded && rUnpadded && sUnpadded && rShort && sShort) && signatures < MaxSignatures)
        {
            var signature = Crypto.Sign(keyType, keyPair.PrivateKey, data, EcdsaSignatureFormat.Der);
            signatures++;

            IsCanonical(signature).Should().BeTrue("signature {0} from Sign is canonical DER", signatures);
            Crypto.Verify(keyType, keyPair.PublicKey, data, signature, EcdsaSignatureFormat.Der)
                .Should().BeTrue("signature {0} from Sign verifies", signatures);

            var (r, s) = StrictPair(signature);
            rPadded |= r[0] == 0x00;
            sPadded |= s[0] == 0x00;
            rUnpadded |= r[0] != 0x00;
            sUnpadded |= s[0] != 0x00;
            rShort |= r.Length < orderLength;
            sShort |= s.Length < orderLength;
        }

        new { rPadded, sPadded, rUnpadded, sUnpadded, rShort, sShort }.Should().Be(
            new { rPadded = true, sPadded = true, rUnpadded = true, sUnpadded = true, rShort = true, sShort = true },
            "every edge case turns up within {0} signatures", MaxSignatures);
    }

    // The INTEGER contents of a signature already known to be canonical.
    private static (byte[] R, byte[] S) StrictPair(byte[] der)
    {
        var offset = der[1] == 0x81 ? 3 : 2;
        var rLength = der[offset + 1];
        var r = der.AsSpan(offset + 2, rLength).ToArray();
        var sOffset = offset + 2 + rLength;
        var s = der.AsSpan(sOffset + 2, der[sOffset + 1]).ToArray();
        return (r, s);
    }

    private static bool IsCanonical(byte[] signature) => DefaultCryptoProvider.IsCanonicalDerEcdsaSignature(signature);

    // ---- Delegating types that verify a store's or provider's DER output ----

    // The same (r, s) as a real DER signature with the sign byte of r (or, failing that, of s)
    // removed, or null when neither carries one. This is the spelling macOS's platform reader
    // accepts, so these tests fail on macOS without the strict check. A P-256 signature has a
    // sign-padded r or s three times in four; MaxSignAttempts = 64 misses with probability
    // (1/4)^64 < 10^-38.
    private const int MaxSignAttempts = 64;

    private static byte[]? SignByteStripped(byte[] der)
    {
        var (r, s) = StrictPair(der);
        return r[0] == 0x00 ? Der(r[1..], s) : s[0] == 0x00 ? Der(r, s[1..]) : null;
    }

    /// <summary>Signs for real, then re-spells the DER when told to.</summary>
    private sealed class RespellingProvider : ICryptoProvider
    {
        private readonly DefaultCryptoProvider _inner = new();

        internal bool Respell { get; init; }

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
            => Sign(keyType, privateKey, data, EcdsaSignatureFormat.Der);

        public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format)
        {
            for (var attempt = 0; attempt < MaxSignAttempts; attempt++)
            {
                var signature = _inner.Sign(keyType, privateKey, data, format);
                if (!Respell)
                    return signature;
                if (SignByteStripped(signature) is { } stripped)
                    return stripped;
            }
            throw new InvalidOperationException("No sign-padded r or s in 64 signatures.");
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CapableInMemoryKeyStore_RefusesANonCanonicalDerSignatureFromItsProvider(bool respell)
    {
        // The store verifies its provider's output through a private DefaultCryptoProvider, so the
        // strict rule reaches an injected provider's DER: a real signature with a sign byte
        // removed is refused. The control (the same provider, not re-spelling) passes.
        using var backend = new InMemoryKeyStoreBackend();
        using var store = CapableStoreTestSupport.NewStore(backend, "ns", new RespellingProvider { Respell = respell });
        var (alias, instanceId) = await store.SeedAsync("k", KeyType.P256);

        var act = () => store.SignAsync(new KeySignRequest(alias, instanceId, KeyStoreAlgorithms.Es256Der, "payload"u8.ToArray()));

        if (respell)
            (await act.Should().ThrowAsync<KeyStoreException>()).Which.Error.Should().Be(KeyStoreError.Unavailable);
        else
            (await act.Should().NotThrowAsync()).Which[0].Should().Be(0x30);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task KeyInstanceSigner_RefusesANonCanonicalDerSignatureFromItsStore(bool respell)
    {
        // A third-party store returns a real signature with a sign byte removed; the signer checks
        // it through its own private DefaultCryptoProvider and refuses it. The control passes.
        using var inner = CapableStoreTestSupport.NewStore();
        var generated = await inner.GenerateAsync(
            new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "k", KeyType.P256));
        var store = new HostileCapableStore(inner)
        {
            Sign = async (request, ct) =>
            {
                for (var attempt = 0; attempt < MaxSignAttempts; attempt++)
                {
                    var signature = await inner.SignAsync(request, ct);
                    if (!respell)
                        return signature;
                    if (SignByteStripped(signature) is { } stripped)
                        return stripped;
                }
                throw new InvalidOperationException("No sign-padded r or s in 64 signatures.");
            },
        };
        var signer = new KeyInstanceSigner(store, generated.Info,
            new KeyStoreCapability(KeyType.P256, KeyStoreOperation.Sign, KeyStoreAlgorithms.Es256Der, CapableInMemoryKeyStore.MaxSignInputBytes));

        var act = () => signer.SignAsync("payload"u8.ToArray());

        if (respell)
            await act.Should().ThrowExactlyAsync<CryptographicException>();
        else
            await act.Should().NotThrowAsync();
    }

    // ---- The reader against an independent oracle ----

    /// <summary>
    /// The definition the reader implements, built on <c>System.Formats.Asn1</c>: decode in DER
    /// mode, require <c>0 &lt; r, s</c>, re-encode with <c>AsnWriter</c> and compare bytes. The
    /// reader also has the two size bounds its documentation states: each <c>INTEGER</c> takes at
    /// most 127 content bytes, so a value of <c>2^1015</c> or more is refused (it needs a
    /// long-form <c>INTEGER</c> length, which the reader does not read), and the <c>SEQUENCE</c>
    /// takes at most 255 content bytes (more needs the two-octet length form <c>0x82</c>). Neither
    /// bound changes a verification result, because a value that reaches either one is far above
    /// every curve's order (P-521's order takes 66 content bytes). They do change what the reader
    /// returns, so the oracle checks both against its own decode: the values for the first and
    /// the <c>SEQUENCE</c>'s content length for the second. Neither bound implies the other:
    /// two 126-byte values pass the first and fail the second, and a 128-byte value next to a
    /// 1-byte value does the opposite.
    /// </summary>
    private static bool Oracle(byte[] input)
    {
        try
        {
            var reader = new AsnReader(input, AsnEncodingRules.DER);
            var sequenceContentLength = reader.PeekContentBytes().Length;
            var pair = reader.ReadSequence();
            if (reader.HasData)
                return false;
            var r = pair.ReadInteger();
            var s = pair.ReadInteger();
            if (pair.HasData)
                return false;
            var limit = BigInteger.One << 1015;
            if (r.Sign <= 0 || s.Sign <= 0 || r >= limit || s >= limit)
                return false;
            if (sequenceContentLength > 255)
                return false;

            return AsnWriterDer(r, s).AsSpan().SequenceEqual(input);
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    // The oracle's encoder: the DER of SEQUENCE { INTEGER r, INTEGER s } through System.Formats.Asn1.
    // The size sweep below uses it too: the hand Der encoder writes short-form INTEGER lengths and a
    // SEQUENCE length of at most one octet, and the sweep needs the 0x81 INTEGER form for 128
    // content bytes and the 0x82 SEQUENCE form above 255.
    private static byte[] AsnWriterDer(BigInteger r, BigInteger s)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(r);
            writer.WriteInteger(s);
        }
        return writer.Encode();
    }

    // Positive values whose minimal DER INTEGER content is exactly length bytes: the smallest
    // (00 80 00.., or 01 for one byte), 01 00.. and the largest (7F FF..).
    private static BigInteger[] ValuesWithContentLength(int length)
    {
        BigInteger[] values = length == 1
            ? [BigInteger.One, new BigInteger(0x7F)]
            : [BigInteger.One << (8 * length - 9), BigInteger.One << (8 * (length - 1)), (BigInteger.One << (8 * length - 1)) - 1];
        foreach (var value in values)
            Content(value).Length.Should().Be(length, "each value in the size sweep has the content length it is listed under");
        return values;
    }

    [Fact]
    public void Reader_AgreesWithTheAsn1Oracle()
    {
        // Every row above on every vector, then deterministic random edits of the canonical
        // signatures: byte changes, insertions, deletions and truncations (fixed seed, so the run
        // is reproducible and cannot flake).
        var inputs = new List<byte[]>();
        foreach (var vector in Vectors)
        {
            foreach (var row in Rows)
            {
                if (row.Build(vector) is { } built && built.Length <= 4096)
                    inputs.Add(built);
            }
        }

        // Canonical encodings of values shorter than the field, with and without a sign byte:
        // the published r and s shifted right by 1 to 47 bits, then by whole bytes down to one.
        foreach (var vector in Vectors)
        {
            for (var shift = 1; shift < 8 * OrderLength(vector.KeyType); shift += shift < 48 ? 1 : 8)
            {
                var r = vector.RValue >> shift;
                var s = vector.SValue >> (shift / 2);
                if (r.IsZero || s.IsZero)
                    break;
                inputs.Add(Der(Content(r), Content(s)));
                inputs.Add(Der(Content(s), Content(r)));
            }
        }

        // Canonical encodings at the reader's two size bounds: every pair of INTEGER content
        // lengths 1 and 123 to 128, so the INTEGERs fall on both sides of 127 bytes and the
        // SEQUENCE content on both sides of 255 (the two lengths plus 4, plus 1 for each
        // 128-byte INTEGER's 0x81 length octet).
        int[] contentLengths = [1, 123, 124, 125, 126, 127, 128];
        foreach (var rLength in contentLengths)
        {
            foreach (var sLength in contentLengths)
            {
                foreach (var r in ValuesWithContentLength(rLength))
                {
                    foreach (var s in ValuesWithContentLength(sLength))
                        inputs.Add(AsnWriterDer(r, s));
                }
            }
        }

        var random = new Random(83);
        foreach (var vector in Vectors)
        {
            var baseSignature = vector.CanonicalDer;
            for (var i = 0; i < 4000; i++)
            {
                var edited = new List<byte>(baseSignature);
                var edits = 1 + random.Next(3);
                for (var e = 0; e < edits && edited.Count > 0; e++)
                {
                    var at = random.Next(edited.Count);
                    switch (random.Next(5))
                    {
                        case 0: edited[at] = (byte)random.Next(256); break;
                        case 1: edited.Insert(at, (byte)random.Next(256)); break;
                        case 2: edited.RemoveAt(at); break;
                        case 3: edited.RemoveRange(at, edited.Count - at); break;
                        default: edited[at] = random.Next(2) == 0 ? (byte)0x00 : (byte)0x80; break;
                    }
                }
                inputs.Add([.. edited]);
            }
        }

        var accepted = 0;
        foreach (var input in inputs)
        {
            var oracle = Oracle(input);
            IsCanonical(input).Should().Be(oracle, "the reader and the oracle disagree on {0}", Convert.ToHexString(input));
            if (oracle)
                accepted++;
        }

        // Sanity: the oracle accepted the controls, the shifted values and some edited inputs (a
        // changed value byte leaves a canonical encoding of another pair), so the comparison is
        // not all "false".
        accepted.Should().BeGreaterThan(500);
    }

    // The size sweep's pairs again, with a SEQUENCE or INTEGER length in a form DER does not use.
    // The sweep above spells every pair in DER, so nothing in it reaches the two length checks
    // at their edges: a one-octet long form below 0x80, which the reader must refuse though it
    // reads that form at 0x80, and the indefinite marker 0x80 as an INTEGER length, which a reader
    // taking it as a short-form length would read as 128. Each row is the INTEGER content lengths,
    // the three headers written by hand, and the encoded length; the arithmetic is in the comments.
    [Theory]
    // SEQUENCE content of 127 bytes (2 + 1 + 2 + 122, or 2 + 61 + 2 + 62), which DER writes in the
    // short form 7F, written 81 7F: one below the smallest length the one-octet long form carries.
    // 3 + 127 = 130 bytes. 62 + 61 holds the review's input 30 81 7F 02 3E 01 00.. 02 3D 01 00...
    [InlineData(1, 122, "30817F", "0201", "027A", 130)]
    [InlineData(122, 1, "30817F", "027A", "0201", 130)]
    [InlineData(61, 62, "30817F", "023D", "023E", 130)]
    [InlineData(62, 61, "30817F", "023E", "023D", 130)]
    // Shorter SEQUENCE content in the one-octet long form: 2 + 1 + 2 + 121 = 126, and the smallest,
    // 2 + 1 + 2 + 1 = 6.
    [InlineData(1, 121, "30817E", "0201", "0279", 129)]
    [InlineData(1, 1, "308106", "0201", "0201", 9)]
    // The two-octet form 82 00 xx, which DER does not use below 256: content 6, 127, 128 (DER:
    // 81 80, the first length the one-octet form carries) and 255 (DER: 81 FF, the reader's bound).
    [InlineData(1, 1, "30820006", "0201", "0201", 10)]
    [InlineData(1, 122, "3082007F", "0201", "027A", 131)]
    [InlineData(1, 123, "30820080", "0201", "027B", 132)]
    [InlineData(125, 126, "308200FF", "027D", "027E", 259)]
    // The indefinite marker 80 as an INTEGER length, at 127 content bytes (DER: 7F) and 128 (DER:
    // 81 80): 2 + 127 + 2 + 1 = 132 = 0x84 and 2 + 128 + 2 + 1 = 133 = 0x85 SEQUENCE content bytes.
    // 128 + 123 holds the review's input 30 81 FF 02 80 00 80 00.. 02 7B 01 00..:
    // 2 + 128 + 2 + 123 = 255.
    [InlineData(127, 1, "308184", "0280", "0201", 135)]
    [InlineData(1, 127, "308184", "0201", "0280", 135)]
    [InlineData(128, 1, "308185", "0280", "0201", 136)]
    [InlineData(1, 128, "308185", "0201", "0280", 136)]
    [InlineData(128, 123, "3081FF", "0280", "027B", 258)]
    [InlineData(123, 128, "3081FF", "027B", "0280", 258)]
    // INTEGER lengths in 81 xx below 0x80 and in 82 00 xx: 3 + 1 + 2 + 1 = 7, 3 + 127 + 2 + 1 = 133
    // = 0x85, 4 + 127 + 2 + 1 = 134 = 0x86 and 4 + 128 + 2 + 1 = 135 = 0x87.
    [InlineData(1, 1, "3007", "028101", "0201", 9)]
    [InlineData(127, 1, "308185", "02817F", "0201", 136)]
    [InlineData(1, 127, "308185", "0201", "02817F", 136)]
    [InlineData(127, 1, "308186", "0282007F", "0201", 137)]
    [InlineData(1, 127, "308186", "0201", "0282007F", 137)]
    [InlineData(128, 1, "308187", "02820080", "0201", 138)]
    public void ReaderAndOracle_RefuseANonMinimalOrIndefiniteLengthAtTheBounds(
        int rLength, int sLength, string sequenceHeaderHex, string rHeaderHex, string sHeaderHex, int encodedLength)
    {
        RefuseRespelledPairs(rLength, sLength, sequenceHeaderHex, rHeaderHex, sHeaderHex, encodedLength)
            .Should().Be(ValuesWithContentLength(rLength).Length * ValuesWithContentLength(sLength).Length);
    }

    [Fact]
    public void ReaderAndOracle_RefuseEveryNonMinimalLengthWithinTheBounds()
    {
        // The rows above at every length the reader's bounds allow: SEQUENCE content of 6 to 127
        // bytes in 81 xx, 6 to 255 in 82 00 xx, and an INTEGER of 1 to 127 content bytes (next to a
        // 1-byte one) in 81 xx and 82 00 xx. The expected headers are formatted from the lengths.
        var inputs = 0;
        for (var content = 6; content <= 255; content++)
        {
            var rLength = (content - 4) / 2;
            var sLength = content - 4 - rLength;
            var rHeader = Hex(0x02, rLength);
            var sHeader = Hex(0x02, sLength);
            if (content < 0x80)
                inputs += RefuseRespelledPairs(rLength, sLength, Hex(0x30, 0x81, content), rHeader, sHeader, 3 + content);
            inputs += RefuseRespelledPairs(rLength, sLength, Hex(0x30, 0x82, 0x00, content), rHeader, sHeader, 4 + content);
        }

        for (var length = 1; length <= 127; length++)
        {
            foreach (var integerHeader in new[] { Hex(0x02, 0x81, length), Hex(0x02, 0x82, 0x00, length) })
            {
                var content = integerHeader.Length / 2 + length + 3;
                var sequenceHeader = content < 0x80 ? Hex(0x30, content) : Hex(0x30, 0x81, content);
                var encodedLength = sequenceHeader.Length / 2 + content;
                inputs += RefuseRespelledPairs(length, 1, sequenceHeader, integerHeader, "0201", encodedLength);
                inputs += RefuseRespelledPairs(1, length, sequenceHeader, "0201", integerHeader, encodedLength);
            }
        }

        // Each spelling over every pair of the sweep's values (two at 1 content byte, three above).
        // SEQUENCE: 122 lengths in 81 xx, 4 + 6 + 120 * 9 = 1,090 inputs, and 250 in 82 00 xx,
        // 4 + 6 + 248 * 9 = 2,242. INTEGER: 127 lengths, 2 forms, 2 sides, 4 * 4 + 126 * 4 * 6 = 3,040.
        inputs.Should().Be(1_090 + 2_242 + 3_040);

        static string Hex(params int[] octets) =>
            string.Concat(octets.Select(octet => checked((byte)octet).ToString("X2", CultureInfo.InvariantCulture)));
    }

    // Every pair of the size sweep's values with these content lengths, under the given headers, of
    // which at least one is not DER. Checks the input is the one described and only its spelling is
    // wrong, then that the oracle and the reader both refuse it. Returns the number of inputs.
    private static int RefuseRespelledPairs(
        int rLength, int sLength, string sequenceHeaderHex, string rHeaderHex, string sHeaderHex, int encodedLength)
    {
        var sequenceHeader = Convert.FromHexString(sequenceHeaderHex);
        var rHeader = Convert.FromHexString(rHeaderHex);
        var sHeader = Convert.FromHexString(sHeaderHex);
        var sOffset = sequenceHeader.Length + rHeader.Length + rLength;

        // The DER of each pair is accepted exactly when it is within the reader's documented
        // bounds: at most 127 content bytes for each INTEGER and 255 for the SEQUENCE.
        var withinBounds = rLength <= 127 && sLength <= 127 && 2 + rLength + 2 + sLength <= 255;

        var inputs = 0;
        foreach (var r in ValuesWithContentLength(rLength))
        {
            foreach (var s in ValuesWithContentLength(sLength))
            {
                byte[] signature = [.. sequenceHeader, .. rHeader, .. Content(r), .. sHeader, .. Content(s)];
                var hex = Convert.ToHexString(signature);

                // Lesson L32: the length and the headers are the ones the row states, and each
                // definite length is the number of bytes it heads, so the input is refused for its
                // spelling and not for a length that does not match.
                signature.Length.Should().Be(encodedLength, "the encoded length of {0}", hex);
                Convert.ToHexString(signature, 0, sequenceHeader.Length + rHeader.Length)
                    .Should().Be(sequenceHeaderHex + rHeaderHex, "the SEQUENCE and r headers of {0}", hex);
                Convert.ToHexString(signature, sOffset, sHeader.Length).Should().Be(sHeaderHex, "the s header of {0}", hex);
                DeclaredLength(sequenceHeader).Should().Be(signature.Length - sequenceHeader.Length, "the SEQUENCE length of {0}", hex);
                if (DeclaredLength(rHeader) is { } rDeclared)
                    rDeclared.Should().Be(rLength, "the r length of {0}", hex);
                if (DeclaredLength(sHeader) is { } sDeclared)
                    sDeclared.Should().Be(sLength, "the s length of {0}", hex);

                // The same pair spelled in DER is a different byte string, and the reader and the
                // oracle agree on it: both accept it within the bounds and refuse it beyond them.
                var der = AsnWriterDer(r, s);
                signature.Should().NotEqual(der, "{0} re-spells a header", hex);
                Oracle(der).Should().Be(withinBounds, "the oracle on the DER of the pair in {0}", hex);
                IsCanonical(der).Should().Be(withinBounds, "the reader on the DER of the pair in {0}", hex);

                // Both refuse the re-spelled input, and so agree on it.
                Oracle(signature).Should().BeFalse("the oracle refuses {0}", hex);
                IsCanonical(signature).Should().BeFalse("the reader refuses {0}, as the oracle does", hex);
                inputs++;
            }
        }
        return inputs;
    }

    // The length a header written in this file declares: the short form, 81 and one octet, or 82
    // and two octets; null for the indefinite marker 80, which declares none.
    private static int? DeclaredLength(byte[] header) => header switch
    {
        [_, 0x80] => null,
        [_, var length] when length < 0x80 => length,
        [_, 0x81, var length] => length,
        [_, 0x82, var high, var low] => (high << 8) | low,
        _ => throw new ArgumentException("Not a header this file writes.", nameof(header)),
    };

    [Theory]
    [InlineData(125, 126, "3081FF", 258, true)]
    [InlineData(126, 126, "30820100", 260, false)]
    public void ReaderAndOracle_AgreeOnEachSideOfTheSequenceBound(
        int rLength, int sLength, string sequenceHeaderHex, int encodedLength, bool accepted)
    {
        // The reader takes at most 255 SEQUENCE content bytes. r = 2^(8(rLength-1)) and
        // s = 2^(8(sLength-1)) have contents 01 00.. of rLength and sLength bytes, each within the
        // 127-byte INTEGER bound, so only the SEQUENCE bound separates the rows: 2 + 125 + 2 + 126
        // = 255 content bytes in the one-octet long form, and 2 + 126 + 2 + 126 = 256, which needs
        // the two-octet form. The header is written by hand and the INTEGERs come from the hand
        // encoder; AsnWriter then confirms the bytes are the DER of (r, s), so the refused row is
        // refused for its size and not for a spelling error.
        var r = BigInteger.One << (8 * (rLength - 1));
        var s = BigInteger.One << (8 * (sLength - 1));
        byte[] signature = [.. Convert.FromHexString(sequenceHeaderHex), .. Integer(Content(r)), .. Integer(Content(s))];

        signature.Length.Should().Be(encodedLength);
        signature.Should().Equal(AsnWriterDer(r, s), "the row is the DER encoding of (r, s)");

        Oracle(signature).Should().Be(accepted, "the oracle carries the reader's 255-byte SEQUENCE bound");
        IsCanonical(signature).Should().Be(accepted, "the reader takes at most 255 SEQUENCE content bytes");

        // Through the public API: both values are far above the P-256 order, so the answer is
        // false, without an exception, whether the reader refuses the row or passes it to the
        // platform (258 bytes is the longest input the platform can receive).
        var vector = VectorNamed("P256-sample");
        Func<bool> verify = () => Crypto.Verify(KeyType.P256, vector.PublicKey, vector.Data, signature, EcdsaSignatureFormat.Der);
        Func<bool> verifyDefault = () => Crypto.Verify(KeyType.P256, vector.PublicKey, vector.Data, signature);
        verify.Should().NotThrow().Which.Should().BeFalse("both values exceed the P-256 order");
        verifyDefault.Should().NotThrow().Which.Should().BeFalse("the four-argument Verify defaults to DER");
    }

    [Fact]
    public void AsnDecoderInDerModeLeavesTheSignAndZeroRulesToTheCaller()
    {
        // Pins the reader's design comment: System.Formats.Asn1 in DER mode refuses a redundant
        // leading zero and a non-minimal length, but reads a negative value and zero as valid
        // INTEGERs, so the sign and zero checks are needed whichever reader is used.
        var redundantZero = () => AsnDecoder.ReadInteger([0x02, 0x02, 0x00, 0x01], AsnEncodingRules.DER, out _);
        redundantZero.Should().Throw<AsnContentException>();
        var longForm = () => AsnDecoder.ReadInteger([0x02, 0x81, 0x01, 0x01], AsnEncodingRules.DER, out _);
        longForm.Should().Throw<AsnContentException>();

        AsnDecoder.ReadInteger([0x02, 0x01, 0xEF], AsnEncodingRules.DER, out _).Sign.Should().Be(-1);
        AsnDecoder.ReadInteger([0x02, 0x01, 0x00], AsnEncodingRules.DER, out _).IsZero.Should().BeTrue();
    }
}
