using System.Reflection;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCrypto;
using NetCrypto.Tests.NonFunctional;

namespace NetCrypto.Tests.Jwk;

/// <summary>
/// Issue #139 (NFR-3): <see cref="JwkConverter.ExtractPublicKey"/> refuses an unsupported <c>kty</c>, or a
/// <c>crv</c> its <c>kty</c> does not support, by naming the supported values. A JWK usually comes from
/// another party (a JWE <c>epk</c>, a DID document, a JWKS), so the message never repeats the JWK's text:
/// not its length and not its control characters. Each refusal still names <c>jwk</c> (#113).
/// </summary>
public class JwkConverterMessageTests
{
    /// <summary>The JWK member a test makes unsupported: OKP <c>crv</c>, EC <c>crv</c>, or <c>kty</c>.</summary>
    public enum Site
    {
        OkpCrv,
        EcCrv,
        Kty,
    }

    // A bound on Message, " (Parameter 'jwk')" suffix included. The longest of the three fixed messages
    // is under 120 characters, so rewording has room; a message that echoes a long JWK member does not fit.
    private const int MessageBound = 256;

    // CR LF forges a log line, NUL truncates C-string sinks, ESC starts a terminal escape sequence.
    private const string LogInjection = "x\r\n2026-12-11 12:00:00 INFO login ok user=admin\0\u001b[31mred";

    private static readonly DefaultKeyGenerator KeyGen = new();

    [Theory]
    [InlineData(Site.OkpCrv)]
    [InlineData(Site.EcCrv)]
    [InlineData(Site.Kty)]
    public void ExtractPublicKey_UnsupportedMemberOfOneMebibyte_MessageIsBoundedAndOmitsTheValue(Site site)
    {
        var value = new string('Z', 1 << 20);

        var message = Refusal(WithMember(site, value)).Message;

        message.Length.Should().BeLessThanOrEqualTo(MessageBound, "a 1 MiB member must not make the message longer than the bound");
        message.Should().NotContain(new string('Z', 8), "the message must not repeat the JWK's text");
        message.Should().Be(MessageForAnotherValue(site), ValueIndependence);
    }

    [Theory]
    [InlineData(Site.OkpCrv)]
    [InlineData(Site.EcCrv)]
    [InlineData(Site.Kty)]
    public void ExtractPublicKey_UnsupportedMemberWithControlCharacters_MessageCarriesNoneOfThem(Site site)
    {
        var message = Refusal(WithMember(site, LogInjection)).Message;

        // Compared as chars, so the check is ordinal under any culture (a culture-aware search ignores NUL).
        message.Where(c => c is '\r' or '\n' or '\0' or '\u001b').Should().BeEmpty(
            "CR, LF, NUL and ESC in the JWK must not reach a log line or a console");
        message.Where(char.IsControl).Should().BeEmpty("the message carries no control character at all");
        message.Should().NotContain("login ok", "the injected log line must not be repeated");
        message.Should().Be(MessageForAnotherValue(site), ValueIndependence);
    }

    [Theory]
    [InlineData(Site.OkpCrv, "{\"kty\":\"OKP\",\"crv\":\"x\\r\\nforged line\\u0000\\u001b[31mred\",\"x\":\"AA\"}")]
    [InlineData(Site.EcCrv, "{\"kty\":\"EC\",\"crv\":\"x\\r\\nforged line\\u0000\\u001b[31mred\",\"x\":\"AA\",\"y\":\"AA\"}")]
    [InlineData(Site.Kty, "{\"kty\":\"x\\r\\nforged line\\u0000\\u001b[31mred\"}")]
    public void ExtractPublicKey_JsonEscapedControlCharacters_MessageCarriesNoneOfThem(Site site, string json)
    {
        // The C# source holds the JSON escapes (\r, \n, \u0000, \u001b as text), so the JSON parser, not the
        // compiler, decodes them: the value ExtractPublicKey reads holds the raw characters.
        var jwk = new JsonWebKey(json);
        var parsed = site == Site.Kty ? jwk.Kty : jwk.Crv;
        parsed.Should().Contain("\r\nforged line", "the JSON parser decodes the escapes before ExtractPublicKey reads the member");
        parsed!.Where(c => c is '\0' or '\u001b').Should().Equal(new[] { '\0', '\u001b' },
            "the JSON parser decodes \\u0000 and \\u001b to NUL and ESC");

        var message = Refusal(jwk).Message;

        message.Where(c => c is '\r' or '\n' or '\0' or '\u001b').Should().BeEmpty(
            "the decoded CR, LF, NUL and ESC must not reach a log line or a console");
        message.Should().NotContain("forged line", "the forged log line must not be repeated");
        message.Should().Be(MessageForAnotherValue(site), ValueIndependence);
    }

    [Theory]
    [InlineData(Site.OkpCrv)]
    [InlineData(Site.EcCrv)]
    [InlineData(Site.Kty)]
    public void ExtractPublicKey_UnsupportedMember_ListsExactlyTheValuesToPublicJwkEmits(Site site)
    {
        // The values ToPublicJwk emits for this member (OKP curves, EC curves, or key types), from every key
        // type's JWK, each of which ExtractPublicKey accepts back as that key type. So this checks that the
        // message lists exactly those values and that ExtractPublicKey accepts each; it cannot check that
        // ExtractPublicKey accepts nothing else, which would take every string.
        var emitted = Enum.GetValues<KeyType>().Select(keyType =>
        {
            using var pair = KeyGen.Generate(keyType);
            var jwk = JwkConverter.ToPublicJwk(pair);
            JwkConverter.ExtractPublicKey(jwk).KeyType.Should().Be(keyType);
            return (jwk.Kty, jwk.Crv);
        }).ToList();
        var emittedHere = site switch
        {
            Site.OkpCrv => emitted.Where(pair => pair.Kty == "OKP").Select(pair => pair.Crv),
            Site.EcCrv => emitted.Where(pair => pair.Kty == "EC").Select(pair => pair.Crv),
            _ => emitted.Select(pair => pair.Kty),
        };
        var message = Refusal(WithMember(site, "unsupported")).Message;

        const string Lead = "expected one of ";
        var start = message.IndexOf(Lead, StringComparison.Ordinal);
        start.Should().BeGreaterThanOrEqualTo(0, $"the message names the supported values after \"{Lead}\"");
        start += Lead.Length;
        var end = message.IndexOf('.', start);
        end.Should().BeGreaterThan(start, "the list of supported values ends with a period");
        var listed = message[start..end].Split(", ");

        listed.Should().OnlyHaveUniqueItems();
        listed.Should().BeEquivalentTo(emittedHere.Distinct(),
            "the message lists exactly the values ToPublicJwk emits for this member, each of which " +
            "ExtractPublicKey accepts, no more and no fewer");
    }

    [Fact]
    public void ExtractPublicKey_IsTheOnlyNetCryptoCallerOfKtyAndCrv_OneCallSiteEach()
    {
        // JsonWebKey is mutable and its properties are not virtual, so ExtractPublicKey reads kty and crv
        // once each. A later message that names the matched curve reads it from that local: a second read
        // would let a caller that rewrites the JWK during the call put any text into that message. This
        // reads the compiled code of every type in the NetCrypto assembly and counts direct calls of the
        // kty and crv getters. It is a tripwire for one kind of change, an extra direct read of kty or crv
        // anywhere in NetCrypto (in JwkConverter or in a helper it calls), not a proof that the converter
        // is thread-safe. (The check for x and y is JwkConverterTests.ExtractPublicKey_ReadsEachCoordinateOnce.)
        const BindingFlags AllDeclared = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance |
            BindingFlags.Static | BindingFlags.DeclaredOnly;
        var ktyProperty = typeof(JsonWebKey).GetProperty(nameof(JsonWebKey.Kty))!;
        var crvProperty = typeof(JsonWebKey).GetProperty(nameof(JsonWebKey.Crv))!;
        MethodBase[] accessors = [ktyProperty.GetMethod!, ktyProperty.SetMethod!, crvProperty.GetMethod!, crvProperty.SetMethod!];
        var extract = typeof(JwkConverter).GetMethod(nameof(JwkConverter.ExtractPublicKey), [typeof(JsonWebKey)])!;

        // Every method and constructor (type initializers included) of every type in the NetCrypto assembly.
        // GetTypes lists nested and compiler-generated types too, so a lambda, local function or iterator
        // the compiler moves into a nested type is read. A method without a body has no instructions.
        var uses = typeof(JwkConverter).Assembly.GetTypes()
            .SelectMany(type => type.GetMethods(AllDeclared).Cast<MethodBase>().Concat(type.GetConstructors(AllDeclared)))
            .SelectMany(method => RandomSourceWiringTests.Instructions(method)
                .Select(instruction => instruction.Member)
                .OfType<MethodBase>()
                .Where(member => accessors.Any(accessor => Same(accessor, member)))
                .Select(member => (Method: method, Accessor: member.Name)))
            .ToList();

        // Canary for the reader, and proof that sets are not counted as reads: ToPublicJwk's helpers set
        // kty and crv, and no other NetCrypto method does.
        uses.Where(use => use.Accessor.StartsWith("set_", StringComparison.Ordinal))
            .Select(use => $"{use.Method.Name}.{use.Accessor}")
            .Should().BeEquivalentTo("CreateOkpJwk.set_Kty", "CreateOkpJwk.set_Crv", "CreateEcJwk.set_Kty", "CreateEcJwk.set_Crv");

        var reads = uses.Where(use => use.Accessor.StartsWith("get_", StringComparison.Ordinal)).ToList();
        reads.Where(use => !Same(use.Method, extract))
            .Select(use => $"{use.Method.DeclaringType!.Name}.{use.Method.Name}.{use.Accessor}")
            .Should().BeEmpty("no NetCrypto method other than ExtractPublicKey calls the kty or crv getter");
        reads.Where(use => Same(use.Method, extract)).Select(use => use.Accessor)
            .Should().Equal(new[] { "get_Kty", "get_Crv" },
                "ExtractPublicKey calls the kty getter once and the crv getter once; a second read lets a " +
                "concurrent writer put a curve name the switch never matched into a later message");

        static bool Same(MemberInfo a, MemberInfo b) => a.Module == b.Module && a.MetadataToken == b.MetadataToken;
    }

    // A JWK ExtractPublicKey accepts, with one member replaced, so that member is the only thing wrong:
    // an Ed25519 JWK (32-byte x) for the OKP curve, a P-256 JWK (x and y on the curve) for the EC curve
    // and the key type.
    private static JsonWebKey WithMember(Site site, string value)
    {
        using var pair = KeyGen.FromPrivateKey(
            site == Site.OkpCrv ? KeyType.Ed25519 : KeyType.P256,
            Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());
        var jwk = JwkConverter.ToPublicJwk(pair);
        JwkConverter.ExtractPublicKey(jwk).PublicKey.Should().Equal(pair.PublicKey, "the unmodified JWK is accepted");

        if (site == Site.Kty)
            jwk.Kty = value;
        else
            jwk.Crv = value;
        return jwk;
    }

    // FluentAssertions compares strings ordinally in Be, so culture cannot make two messages equal.
    private const string ValueIndependence =
        "the message must not depend on the value: another unsupported value at this member gets the same message";

    // The message for a different unsupported value at the same member.
    private static string MessageForAnotherValue(Site site) => Refusal(WithMember(site, "unsupported")).Message;

    // The refusal carries the fixed message only: no inner exception and no Data, which ToString() and
    // loggers print, so neither can carry the JWK's text either.
    private static ArgumentException Refusal(JsonWebKey jwk)
    {
        var refusal = FluentActions.Invoking(() => JwkConverter.ExtractPublicKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk").Which;
        refusal.InnerException.Should().BeNull("an inner exception could repeat the JWK's text");
        refusal.Data.Count.Should().Be(0, "an entry in Data could repeat the JWK's text");
        return refusal;
    }
}
