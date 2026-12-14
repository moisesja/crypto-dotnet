using System.Reflection;
using System.Security.Cryptography;
using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto.Kdf;

/// <summary>
/// FR-4 — <see cref="Hkdf"/> (RFC 5869 HMAC-based Extract-and-Expand KDF) validated
/// against the RFC 5869 Appendix A test vectors and the input-validation contract
/// (unsupported hash algorithm, non-positive / over-limit output length).
/// Vectors: https://www.rfc-editor.org/rfc/rfc5869.txt
/// </summary>
public class HkdfTests
{
    // ── RFC 5869 Appendix A.1 — Test Case 1 (Basic test case with SHA-256) ──
    // IKM  = 0x0b repeated 22 times
    // salt = 0x000102030405060708090a0b0c (13 octets)
    // info = 0xf0f1f2f3f4f5f6f7f8f9 (10 octets)
    // L    = 42
    private static readonly byte[] Tc1Ikm = Convert.FromHexString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    private static readonly byte[] Tc1Salt = Convert.FromHexString("000102030405060708090a0b0c");
    private static readonly byte[] Tc1Info = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9");

    // RFC 5869 Appendix A.1: PRK (32 octets)
    private static readonly byte[] Tc1Prk = Convert.FromHexString(
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");

    // RFC 5869 Appendix A.1: OKM (42 octets)
    private static readonly byte[] Tc1Okm = Convert.FromHexString(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

    [Fact]
    public void Extract_Rfc5869TestCase1_MatchesExpectedPrk()
    {
        // RFC 5869 Appendix A.1: PRK = HMAC-SHA256(salt, IKM).
        var prk = Hkdf.Extract(HashAlgorithmName.SHA256, Tc1Ikm, Tc1Salt);

        prk.Should().Equal(Tc1Prk);
    }

    [Fact]
    public void Expand_Rfc5869TestCase1_MatchesExpectedOkm()
    {
        // RFC 5869 Appendix A.1: OKM = HKDF-Expand(PRK, info, L=42).
        var okm = Hkdf.Expand(HashAlgorithmName.SHA256, Tc1Prk, outputLength: 42, Tc1Info);

        okm.Should().Equal(Tc1Okm);
    }

    [Fact]
    public void DeriveKey_Rfc5869TestCase1_MatchesExpectedOkm()
    {
        // RFC 5869 Appendix A.1, end-to-end: OKM = Expand(Extract(salt, IKM), info, L=42).
        var okm = Hkdf.DeriveKey(HashAlgorithmName.SHA256, Tc1Ikm, outputLength: 42, Tc1Salt, Tc1Info);

        okm.Should().Equal(Tc1Okm);
    }

    // ── RFC 5869 Appendix A.3 — Test Case 3 (SHA-256, zero-length salt/info) ──
    // IKM  = 0x0b repeated 22 times
    // salt = (0 octets)
    // info = (0 octets)
    // L    = 42

    [Fact]
    public void Extract_Rfc5869TestCase3_ZeroLengthSalt_MatchesExpectedPrk()
    {
        // RFC 5869 Appendix A.3: PRK (32 octets). Per §2.2, absent salt is equivalent
        // to a string of HashLen zero bytes.
        var expectedPrk = Convert.FromHexString(
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04");

        var prk = Hkdf.Extract(HashAlgorithmName.SHA256, Tc1Ikm, ReadOnlySpan<byte>.Empty);

        prk.Should().Equal(expectedPrk);
    }

    [Fact]
    public void DeriveKey_Rfc5869TestCase3_ZeroLengthSaltAndInfo_MatchesExpectedOkm()
    {
        // RFC 5869 Appendix A.3: OKM (42 octets) for zero-length salt and info.
        var expectedOkm = Convert.FromHexString(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");

        var okm = Hkdf.DeriveKey(
            HashAlgorithmName.SHA256,
            Tc1Ikm,
            outputLength: 42,
            salt: ReadOnlySpan<byte>.Empty,
            info: ReadOnlySpan<byte>.Empty);

        okm.Should().Equal(expectedOkm);
    }

    // ── Input validation contract (FR-4 / Hkdf XML-doc exceptions) ──

    [Fact]
    public void Extract_UnsupportedHashAlgorithm_ThrowsArgumentException()
    {
        var act = () => Hkdf.Extract(HashAlgorithmName.MD5, Tc1Ikm, Tc1Salt);

        act.Should().Throw<ArgumentException>().WithParameterName("hashAlgorithm");
    }

    [Fact]
    public void Expand_UnsupportedHashAlgorithm_ThrowsArgumentException()
    {
        var act = () => Hkdf.Expand(HashAlgorithmName.MD5, Tc1Prk, outputLength: 42, Tc1Info);

        act.Should().Throw<ArgumentException>().WithParameterName("hashAlgorithm");
    }

    [Fact]
    public void DeriveKey_UnsupportedHashAlgorithm_ThrowsArgumentException()
    {
        var act = () => Hkdf.DeriveKey(HashAlgorithmName.MD5, Tc1Ikm, outputLength: 42, Tc1Salt, Tc1Info);

        act.Should().Throw<ArgumentException>().WithParameterName("hashAlgorithm");
    }

    [Fact]
    public void DeriveKey_ZeroOutputLength_ThrowsArgumentException()
    {
        var act = () => Hkdf.DeriveKey(HashAlgorithmName.SHA256, Tc1Ikm, outputLength: 0, Tc1Salt, Tc1Info);

        act.Should().Throw<ArgumentException>().WithParameterName("outputLength");
    }

    [Fact]
    public void DeriveKey_OutputLengthExceeds255TimesHashLen_ThrowsArgumentException()
    {
        // RFC 5869 §2.3: L <= 255 * HashLen; for SHA-256 the maximum is 255 * 32 = 8160 bytes.
        var act = () => Hkdf.DeriveKey(
            HashAlgorithmName.SHA256, Tc1Ikm, outputLength: 255 * 32 + 1, Tc1Salt, Tc1Info);

        act.Should().Throw<ArgumentException>().WithParameterName("outputLength");
    }

    [Fact]
    public void Expand_ZeroOutputLength_ThrowsArgumentException()
    {
        var act = () => Hkdf.Expand(HashAlgorithmName.SHA256, Tc1Prk, outputLength: 0, Tc1Info);

        act.Should().Throw<ArgumentException>().WithParameterName("outputLength");
    }

    [Fact]
    public void Expand_OutputLengthExceeds255TimesHashLen_ThrowsArgumentException()
    {
        // RFC 5869 §2.3: L <= 255 * HashLen; for SHA-256 the maximum is 255 * 32 = 8160 bytes.
        var act = () => Hkdf.Expand(HashAlgorithmName.SHA256, Tc1Prk, outputLength: 255 * 32 + 1, Tc1Info);

        act.Should().Throw<ArgumentException>().WithParameterName("outputLength");
    }

    [Fact]
    public void Expand_MaximumOutputLength_Succeeds()
    {
        // Boundary: exactly 255 * HashLen (8160 bytes for SHA-256) is the RFC 5869 §2.3 maximum.
        var okm = Hkdf.Expand(HashAlgorithmName.SHA256, Tc1Prk, outputLength: 255 * 32, Tc1Info);

        okm.Should().HaveCount(255 * 32);
    }

    // ── Refusal message for an unsupported hash algorithm (#139, NFR-3) ──
    // HashAlgorithmName wraps any caller string, so the refusal names the supported hash algorithms and
    // never repeats the caller's name: not its length and not its control characters.

    /// <summary>The <see cref="Hkdf"/> method a test calls.</summary>
    public enum EntryPoint
    {
        Extract,
        Expand,
        DeriveKey,
    }

    // A bound on Message, " (Parameter 'hashAlgorithm')" suffix included. The fixed message is under
    // 100 characters, so rewording has room; a message that echoes a long hash name does not fit.
    private const int MessageBound = 256;

    // CR LF forges a log line, NUL truncates C-string sinks, ESC starts a terminal escape sequence.
    private const string LogInjection = "x\r\n2026-12-11 12:00:00 INFO login ok user=admin\0\u001b[31mred";

    // RFC 5869 A.1's PRK twice: 64 bytes, at least HashLen for every supported hash, so Expand accepts it
    // whichever supported hash it is given.
    private static readonly byte[] PrkForEverySupportedHash = Tc1Prk.Concat(Tc1Prk).ToArray();

    [Theory]
    [InlineData(EntryPoint.Extract)]
    [InlineData(EntryPoint.Expand)]
    [InlineData(EntryPoint.DeriveKey)]
    public void UnsupportedHashAlgorithmOfOneMebibyte_MessageIsBoundedAndOmitsTheName(EntryPoint entryPoint)
    {
        var name = new HashAlgorithmName(new string('Z', 1 << 20));

        var message = Refusal(entryPoint, name).Message;

        message.Length.Should().BeLessThanOrEqualTo(MessageBound, "a 1 MiB hash name must not make the message longer than the bound");
        message.Should().NotContain(new string('Z', 8), "the message must not repeat the hash name");
        message.Should().Be(MessageForAnotherName(entryPoint), NameIndependence);
    }

    [Theory]
    [InlineData(EntryPoint.Extract)]
    [InlineData(EntryPoint.Expand)]
    [InlineData(EntryPoint.DeriveKey)]
    public void UnsupportedHashAlgorithmWithControlCharacters_MessageCarriesNoneOfThem(EntryPoint entryPoint)
    {
        var message = Refusal(entryPoint, new HashAlgorithmName(LogInjection)).Message;

        // Compared as chars, so the check is ordinal under any culture (a culture-aware search ignores NUL).
        message.Where(c => c is '\r' or '\n' or '\0' or '\u001b').Should().BeEmpty(
            "CR, LF, NUL and ESC in the hash name must not reach a log line or a console");
        message.Where(char.IsControl).Should().BeEmpty("the message carries no control character at all");
        message.Should().NotContain("login ok", "the injected log line must not be repeated");
        message.Should().Be(MessageForAnotherName(entryPoint), NameIndependence);
    }

    [Theory]
    [InlineData(EntryPoint.Extract)]
    [InlineData(EntryPoint.Expand)]
    [InlineData(EntryPoint.DeriveKey)]
    public void UnsupportedHashAlgorithm_MessageListsExactlyTheWellKnownHashAlgorithmsTheMethodAccepts(EntryPoint entryPoint)
    {
        // Every well-known HashAlgorithmName (the static properties of HashAlgorithmName), each tried against
        // the method; the Names of the accepted ones. So this checks that the message lists exactly those
        // Names; it cannot check that the method accepts no other name, which would take every string.
        var accepted = typeof(HashAlgorithmName).GetProperties(BindingFlags.Public | BindingFlags.Static)
            .Where(property => property.PropertyType == typeof(HashAlgorithmName))
            .Select(property => (HashAlgorithmName)property.GetValue(null)!)
            .Where(name => Accepts(entryPoint, name))
            .Select(name => name.Name!)
            .ToList();
        accepted.Should().BeEquivalentTo(new[] { "SHA256", "SHA384", "SHA512" },
            "the method accepts SHA256, SHA384 and SHA512 and no other well-known hash algorithm");
        var message = MessageForAnotherName(entryPoint);

        const string Lead = "expected one of ";
        var start = message.IndexOf(Lead, StringComparison.Ordinal);
        start.Should().BeGreaterThanOrEqualTo(0, $"the message names the supported values after \"{Lead}\"");
        start += Lead.Length;
        var end = message.IndexOf('.', start);
        end.Should().BeGreaterThan(start, "the list of supported values ends with a period");
        var listed = message[start..end].Split(", ");

        listed.Should().OnlyHaveUniqueItems();
        listed.Should().BeEquivalentTo(accepted,
            "the message lists exactly the Names of the well-known hash algorithms the method accepts, no more " +
            "and no fewer");
    }

    [Theory]
    [InlineData(EntryPoint.Extract, "SHA-256")]
    [InlineData(EntryPoint.Extract, "sha256")]
    [InlineData(EntryPoint.Extract, "SHA256 ")]
    [InlineData(EntryPoint.Expand, "SHA-256")]
    [InlineData(EntryPoint.Expand, "sha256")]
    [InlineData(EntryPoint.Expand, "SHA256 ")]
    [InlineData(EntryPoint.DeriveKey, "SHA-256")]
    [InlineData(EntryPoint.DeriveKey, "sha256")]
    [InlineData(EntryPoint.DeriveKey, "SHA256 ")]
    public void OtherSpellingOfSha256_IsRefused(EntryPoint entryPoint, string name)
    {
        // FR-4: the method compares Name ordinally, so only "SHA256" names SHA-256: not the hyphenated name,
        // not another case, not with a trailing space.
        var message = Refusal(entryPoint, new HashAlgorithmName(name)).Message;

        message.Should().Be(MessageForAnotherName(entryPoint), NameIndependence);
    }

    // Calls the entry point with arguments that are valid under every supported hash, so the hash name is
    // the only thing that can be wrong.
    private static byte[] Invoke(EntryPoint entryPoint, HashAlgorithmName hashAlgorithm) => entryPoint switch
    {
        EntryPoint.Extract => Hkdf.Extract(hashAlgorithm, Tc1Ikm, Tc1Salt),
        EntryPoint.Expand => Hkdf.Expand(hashAlgorithm, PrkForEverySupportedHash, outputLength: 42, Tc1Info),
        EntryPoint.DeriveKey => Hkdf.DeriveKey(hashAlgorithm, Tc1Ikm, outputLength: 42, Tc1Salt, Tc1Info),
        _ => throw new ArgumentOutOfRangeException(nameof(entryPoint)),
    };

    private static bool Accepts(EntryPoint entryPoint, HashAlgorithmName hashAlgorithm)
    {
        try
        {
            Invoke(entryPoint, hashAlgorithm);
            return true;
        }
        catch (ArgumentException e) when (e.ParamName == "hashAlgorithm")
        {
            return false;
        }
    }

    // FluentAssertions compares strings ordinally in Be, so culture cannot make two messages equal.
    private const string NameIndependence =
        "the message must not depend on the hash name: another unsupported name gets the same message";

    // The message for a different unsupported hash name at the same entry point: SHA1, a well-known name
    // short enough that a message which repeated only short names would repeat it and differ from the others.
    private static string MessageForAnotherName(EntryPoint entryPoint) => Refusal(entryPoint, HashAlgorithmName.SHA1).Message;

    // The refusal carries the fixed message only: no inner exception (which ToString() prints) and no Data
    // (which structured loggers may record), so neither can carry the caller's name either.
    private static ArgumentException Refusal(EntryPoint entryPoint, HashAlgorithmName hashAlgorithm)
    {
        FluentActions.Invoking(() => Invoke(entryPoint, HashAlgorithmName.SHA256))
            .Should().NotThrow("the other arguments are valid, so the hash name is the only thing wrong");

        var refusal = FluentActions.Invoking(() => Invoke(entryPoint, hashAlgorithm))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("hashAlgorithm").Which;
        refusal.InnerException.Should().BeNull("an inner exception could repeat the hash name");
        refusal.Data.Count.Should().Be(0, "an entry in Data could repeat the hash name");
        return refusal;
    }
}
