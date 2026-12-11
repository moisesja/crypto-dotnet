using System.Text.Json;
using FluentAssertions;

namespace NetCrypto.Tests.Crypto;

public class NistAcvpKeyVerificationTests
{
    private static readonly FixtureSet Fixture = LoadVectors();

    private static readonly IReadOnlyDictionary<string, (KeyType KeyType, int CoordinateWidth)> SupportedCurves =
        new Dictionary<string, (KeyType, int)>
        {
            ["P-256"] = (KeyType.P256, 32),
            ["P-384"] = (KeyType.P384, 48),
            ["P-521"] = (KeyType.P521, 66),
        };

    private static IEnumerable<KeyVerificationGroup> SupportedGroups =>
        Fixture.TestGroups.Where(group => SupportedCurves.ContainsKey(group.Curve));

    public static TheoryData<string, int> PublishedCases()
    {
        var cases = new TheoryData<string, int>();
        foreach (var group in SupportedGroups)
        {
            foreach (var testCase in group.Tests)
                cases.Add(group.Curve, testCase.TcId);
        }

        return cases;
    }

    [Fact]
    public void TheFixture_CoversAllPublishedCategoriesOnEachSupportedCurve()
    {
        Fixture.Algorithm.Should().Be("ECDSA");
        Fixture.Mode.Should().Be("keyVer");
        Fixture.Revision.Should().Be("FIPS186-5");
        SupportedGroups.Select(group => group.Curve).Should().BeEquivalentTo(SupportedCurves.Keys);

        foreach (var group in SupportedGroups)
        {
            group.TestType.Should().Be("AFT");
            group.Tests.Select(testCase => (testCase.Reason, testCase.TestPassed)).Should().BeEquivalentTo(
                new[] { ("none", true), ("x or y out of range", false), ("point not on curve", false) });
        }
    }

    [Theory]
    [MemberData(nameof(PublishedCases))]
    public void NormalizeToCompressed_MatchesPublishedKeyVerification(string curve, int caseId)
    {
        var (keyType, coordinateWidth) = SupportedCurves[curve];
        var testCase = SupportedGroups.Single(group => group.Curve == curve).Tests
            .Single(test => test.TcId == caseId);
        var x = Convert.FromHexString(testCase.Qx);
        var y = Convert.FromHexString(testCase.Qy);
        byte[] uncompressed = [0x04, .. x, .. y];

        if (x.Length != coordinateWidth || y.Length != coordinateWidth)
        {
            // Preserve the published bytes. Normalization leaves unrecognized SEC1 widths as-is.
            testCase.TestPassed.Should().BeFalse();
            keyType.NormalizeToCompressed(uncompressed).Should().BeSameAs(uncompressed);
            return;
        }

        if (!testCase.TestPassed)
        {
            FluentActions.Invoking(() => keyType.NormalizeToCompressed(uncompressed))
                .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey");
            return;
        }

        var prefix = (y[^1] & 1) == 0 ? (byte)0x02 : (byte)0x03;
        byte[] expected = [prefix, .. x];
        keyType.NormalizeToCompressed(uncompressed).Should().Equal(expected);
    }

    private static FixtureSet LoadVectors()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Crypto", "Vectors", "nist-acvp-ecdsa-keyver-fips186-5.json");
        return JsonSerializer.Deserialize<FixtureSet>(
                File.ReadAllText(path), new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase })
            ?? throw new InvalidDataException("The NIST ACVP ECDSA key verification fixture is empty.");
    }

    private sealed record FixtureSet(string Algorithm, string Mode, string Revision, KeyVerificationGroup[] TestGroups);
    private sealed record KeyVerificationGroup(string Curve, string TestType, KeyVerificationCase[] Tests);
    private sealed record KeyVerificationCase(int TcId, string Qx, string Qy, string Reason, bool TestPassed);
}
