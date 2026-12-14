using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Reflection.Emit;
using FluentAssertions;
using NBitcoin.Secp256k1;
using NetCrypto.Tests.NonFunctional;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #138: the secp256k1 gate (<c>KeyTypeExtensions.TryParseSecp256k1PublicKey</c>) checks the
/// SEC1 grammar on a private copy of the key and hands that copy to the parse step. Most of these
/// tests pass the parse step in, so they see which buffer reaches it, without a race:
/// <see cref="Sec1PrefixChangingDuringCallTests"/> covers the same property through the public
/// methods, but only when its writer thread happens to run at the moment of the parse. Three read the
/// compiled code instead: NBitcoin's public-key parser is called only from the parse step that
/// production code passes in and from <c>DefaultCryptoProvider.VerifySecp256k1</c> (issue #83), the
/// two-argument overload that production code calls hands the caller's span only to the gate, and
/// only that overload reads the parse step from its field.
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
        received.Should().Equal(original, "the parser receives the caller's bytes as they were before the call");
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
    public void Gate_BothOverloadsParsingWithNBitcoin_AgreeOnInputThatDoesNotChange(byte lead, int length)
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

    [Fact]
    public void OnlyTheGateParseStepAndVerifySecp256k1_CallNBitcoinsPublicKeyParser()
    {
        // The tests above pass their own parse step, so they cannot see a two-argument overload
        // that checks the caller's span and then parses that span with NBitcoin directly (the
        // original bug). The compiled code shows it: NBitcoin's parser would be called from
        // somewhere other than the gate's parse step.
        // NBitcoin.Secp256k1 4.0.0's public methods that build an ECPubKey from encoded bytes.
        // TryCreateRawFormat takes X ‖ Y with no prefix and does not check that the point is on
        // the curve.
        var parsers = typeof(ECPubKey).GetMethods(BindingFlags.Public | BindingFlags.Static)
            .Where(method => method.Name is nameof(ECPubKey.Create) or nameof(ECPubKey.TryCreate)
                or nameof(ECPubKey.TryCreateRawFormat))
            .Concat(typeof(Context).GetMethods(BindingFlags.Public | BindingFlags.Instance)
                .Where(method => method.Name is nameof(Context.CreatePubKey) or nameof(Context.TryCreatePubKey)))
            .ToList<MethodBase>();
        parsers.Should().HaveCount(7, "precondition: ECPubKey.Create (two overloads), ECPubKey.TryCreate, " +
            "ECPubKey.TryCreateRawFormat, Context.CreatePubKey and Context.TryCreatePubKey (two overloads)");

        var callers = RandomSourceWiringTests.Calls
            .Where(call => parsers.Contains(call.Callee))
            .Select(call => $"{call.Caller.DeclaringType!.FullName}.{call.Caller.Name}")
            .Distinct();

        callers.Should().BeEquivalentTo(
            new[] { "NetCrypto.KeyTypeExtensions.ParseWithNBitcoin", "NetCrypto.DefaultCryptoProvider.VerifySecp256k1" },
            "every other parse of a secp256k1 public key must go through the gate; VerifySecp256k1 parses " +
            "the caller's key directly, which issue #83 tracks and will remove from this list");
    }

    [Fact]
    public void TwoArgumentOverload_OnlyPassesTheNBitcoinParseStepToTheGate()
    {
        // The test above cannot see a two-argument overload that checks the caller's span and then
        // calls the NBitcoin parse step on that span itself, because the set of callers of NBitcoin
        // does not change. So this pins the wiring the production callers rely on: the overload
        // reads the parse step from its field and calls the three-argument gate, and only the
        // field's initializer refers to the parse step's method.
        const BindingFlags Declared = BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.DeclaredOnly;
        var overloads = typeof(KeyTypeExtensions).GetMethods(Declared)
            .Where(method => method.Name == nameof(KeyTypeExtensions.TryParseSecp256k1PublicKey))
            .ToList();
        overloads.Should().HaveCount(2, "precondition: the gate and its two-argument overload");
        var forwarder = overloads.Single(method => method.GetParameters().Length == 2);
        var gate = overloads.Single(method => method.GetParameters().Length == 3);
        var parserField = typeof(KeyTypeExtensions).GetField("NBitcoinParser", Declared);
        var parseStep = typeof(KeyTypeExtensions).GetMethod("ParseWithNBitcoin", Declared);
        parserField.Should().NotBeNull("precondition: the NBitcoin parse step is held in a field");
        parseStep.Should().NotBeNull("precondition: the NBitcoin parse step is a method");

        var referenced = RandomSourceWiringTests.Instructions(forwarder)
            .Select(instruction => instruction.Member)
            .OfType<MemberInfo>()
            .Select(Name)
            .Distinct();
        referenced.Should().BeEquivalentTo(new[] { Name(parserField!), Name(gate) },
            "the two-argument overload must hand the caller's span to the gate, never to a parser");

        var referrers = RandomSourceWiringTests.Calls
            .Where(call => call.Callee.Module == parseStep!.Module && call.Callee.MetadataToken == parseStep.MetadataToken)
            .Select(call => $"{call.Caller.DeclaringType!.FullName}.{call.Caller.Name}")
            .Distinct();
        referrers.Should().BeEquivalentTo(new[] { "NetCrypto.KeyTypeExtensions..cctor" },
            "only the field initializer may refer to the NBitcoin parse step");
    }

    [Fact]
    public void OnlyTheTwoArgumentOverload_ReadsTheNBitcoinParseStepFromItsField()
    {
        // The two tests above cannot see a method that reads the parse step from its field and calls
        // it on the caller's array itself, as IsValidEcPoint would with NBitcoinParser(rawKey, out _):
        // the callers of NBitcoin's parser and of the parse step's method are unchanged, and the
        // two-argument overload is still wired to the gate. Such a call skips the gate's grammar
        // check, so a hybrid encoding parses, and its copy. So this pins every instruction in
        // NetCrypto that reads or writes the field.
        const BindingFlags Declared = BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.DeclaredOnly;
        const BindingFlags AllDeclared = Declared | BindingFlags.Public | BindingFlags.Instance;
        var parserField = typeof(KeyTypeExtensions).GetField("NBitcoinParser", Declared);
        parserField.Should().NotBeNull(
            "precondition: the NBitcoin parse step is held in the field KeyTypeExtensions.NBitcoinParser; if it was renamed, rename it here");
        typeof(KeyTypeExtensions).GetFields(Declared).Where(field => field.FieldType == parserField!.FieldType)
            .Should().ContainSingle("a second field holding the parse step would be read without this test seeing it");
        var forwarder = typeof(KeyTypeExtensions).GetMethods(Declared)
            .Single(method => method.Name == nameof(KeyTypeExtensions.TryParseSecp256k1PublicKey) && method.GetParameters().Length == 2);
        var typeInitializer = typeof(KeyTypeExtensions).TypeInitializer;
        typeInitializer.Should().NotBeNull("precondition: the field's initializer runs in the type initializer");

        var references = typeof(KeyTypeExtensions).Assembly.GetTypes()
            .SelectMany(type => type.GetMethods(AllDeclared).Cast<MethodBase>().Concat(type.GetConstructors(AllDeclared)))
            .SelectMany(method => RandomSourceWiringTests.Instructions(method)
                .Where(instruction => instruction.Member is FieldInfo field
                    && field.Module == parserField!.Module && field.MetadataToken == parserField.MetadataToken)
                .Select(instruction => (Method: method, instruction.OpCode)))
            .ToList();

        references.Where(reference => reference.OpCode == OpCodes.Ldsfld || reference.OpCode == OpCodes.Ldsflda)
            .Select(reference => Name(reference.Method)).Distinct()
            .Should().BeEquivalentTo(new[] { Name(forwarder) },
                "only the two-argument overload may read the NBitcoin parse step, and it hands it to the gate");
        references.Where(reference => reference.OpCode == OpCodes.Stsfld)
            .Select(reference => Name(reference.Method)).Distinct()
            .Should().BeEquivalentTo(new[] { Name(typeInitializer!) }, "only the field's initializer may set it");
    }

    private static string Name(MemberInfo member) => member is MethodBase method
        ? $"{member.DeclaringType!.Name}.{member.Name}({method.GetParameters().Length} parameters)"
        : $"{member.DeclaringType!.Name}.{member.Name}";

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
