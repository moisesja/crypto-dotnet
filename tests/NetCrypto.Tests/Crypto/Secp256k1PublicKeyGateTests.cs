using System.Diagnostics.CodeAnalysis;
using FluentAssertions;
using NBitcoin.Secp256k1;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #138: the secp256k1 gate (<c>KeyTypeExtensions.TryParseSecp256k1PublicKey</c>) checks the
/// SEC1 grammar on a private copy of the key and hands that copy to the parse step. These tests pass
/// the parse step in, so they see which buffer reaches it, without a race:
/// <see cref="Sec1PrefixChangingDuringCallTests"/> covers the same property through the public
/// methods, but only when its writer thread happens to run at the moment of the parse.
/// </summary>
public class Secp256k1PublicKeyGateTests
{
    public static TheoryData<byte, int> InGrammar => new()
    {
        { 0x02, 33 }, { 0x03, 33 }, { 0x04, 65 },
    };

    public static TheoryData<byte, int> OutsideGrammar => new()
    {
        { 0x06, 65 }, { 0x07, 65 },                       // hybrid with matching Y parity; NBitcoin accepts these
        { 0x04, 33 }, { 0x02, 65 }, { 0x03, 65 },         // a valid prefix on the other length
        { 0x00, 33 }, { 0x00, 65 },
        { 0x02, 0 }, { 0x02, 1 }, { 0x02, 32 }, { 0x02, 34 }, { 0x04, 64 }, { 0x04, 66 },
    };

    [Theory]
    [InlineData((byte)0x02, (byte)0x06)]
    [InlineData((byte)0x03, (byte)0x07)]
    [InlineData((byte)0x04, (byte)0x07)]
    public void Gate_CallerArrayWrittenDuringParse_ParserGetsTheCheckedCopyAndKeyIsUnchanged(byte prefix, byte writerPrefix)
    {
        var input = Encoding(prefix, prefix == 0x04 ? 65 : 33);
        var original = (byte[])input.Clone();
        ECPubKey.TryCreate(Sec1HybridInputs.WithPrefix(original, writerPrefix), null, out _, out _).Should().BeFalse(
            "precondition: a parser reading the caller's array after the write would refuse the key");

        bool? overlapped = null;
        byte[]? received = null;
        var accepted = KeyTypeExtensions.TryParseSecp256k1PublicKey(input,
            (ReadOnlySpan<byte> encoded, [NotNullWhen(true)] out ECPubKey? parsed) =>
            {
                overlapped = encoded.Overlaps(input);
                received = encoded.ToArray();
                input[0] = writerPrefix; // a writer at the moment of the parse
                return ECPubKey.TryCreate(encoded, null, out _, out parsed);
            },
            out var pubKey);

        overlapped.Should().BeFalse("the parser must receive the gate's copy, never the caller's memory");
        received.Should().Equal(original, "the parser receives the bytes the gate checked");
        accepted.Should().BeTrue();
        Encode(pubKey, original.Length).Should().Equal(original);
    }

    [Theory]
    [MemberData(nameof(OutsideGrammar))]
    public void Gate_InputOutsideGrammar_ReturnsFalseWithoutCallingTheParser(byte lead, int length)
    {
        var input = Encoding(lead, length);
        var calls = 0;

        var accepted = KeyTypeExtensions.TryParseSecp256k1PublicKey(input,
            (ReadOnlySpan<byte> encoded, [NotNullWhen(true)] out ECPubKey? parsed) =>
            {
                calls++;
                return ECPubKey.TryCreate(encoded, null, out _, out parsed);
            },
            out var pubKey);

        calls.Should().Be(0, "input outside the SEC1 grammar must never reach NBitcoin's parser");
        accepted.Should().BeFalse();
        pubKey.Should().BeNull();
    }

    [Theory]
    [MemberData(nameof(InGrammar))]
    [MemberData(nameof(OutsideGrammar))]
    public void Gate_NBitcoinParserOverload_AgreesWithTheTwoArgumentGate(byte lead, int length)
    {
        var input = Encoding(lead, length);

        var expected = KeyTypeExtensions.TryParseSecp256k1PublicKey(input, out var expectedKey);
        var actual = KeyTypeExtensions.TryParseSecp256k1PublicKey(input,
            (ReadOnlySpan<byte> encoded, [NotNullWhen(true)] out ECPubKey? parsed) =>
                ECPubKey.TryCreate(encoded, null, out _, out parsed),
            out var actualKey);

        actual.Should().Be(expected);
        Encode(actualKey, length).Should().Equal(Encode(expectedKey, length));
    }

    /// <summary>
    /// For <c>0x06</c>/<c>0x07</c>, the matching-parity hybrid with the generator's X. Otherwise
    /// <c>lead</c> followed by Gx (33 bytes), by Gx ‖ Gy of the generator G, which has even Y
    /// (65 bytes), or by a non-zero varied fill (any other length).
    /// </summary>
    private static byte[] Encoding(byte lead, int length)
    {
        if (lead is 0x06 or 0x07)
            return Sec1HybridInputs.MatchingParityHybrid(KeyType.Secp256k1, lead);

        var bytes = length switch
        {
            33 => Sec1HybridInputs.Compressed(KeyType.Secp256k1, oddY: false),
            65 => KeyType.Secp256k1.ToUncompressed(Sec1HybridInputs.Compressed(KeyType.Secp256k1, oddY: false)),
            _ => Enumerable.Range(0, length).Select(i => (byte)(1 + i * 37 % 255)).ToArray(),
        };
        if (length == 65)
            (bytes[^1] & 1).Should().Be(0, "precondition: G has even Y");
        if (length > 0)
            bytes[0] = lead;
        return bytes;
    }

    /// <summary>The key re-encoded in the form <c>length</c> names; empty for no key.</summary>
    private static byte[] Encode(ECPubKey? pubKey, int length)
    {
        if (pubKey is null)
            return [];
        var encoded = new byte[length == 33 ? 33 : 65];
        pubKey.WriteToSpan(compressed: length == 33, encoded, out _);
        return encoded;
    }
}
