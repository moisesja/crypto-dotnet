using System.Text.Json;
using FluentAssertions;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #141: records written by record format v1 must keep opening in later versions. The committed records,
/// written once by this implementation (see the file's provenance), still verify their credential, present, and
/// finalize to the pseudonyms recorded when they were issued.
/// </summary>
[Trait("Category", "NativeFFI")]
public sealed class BbsHolderStateGoldenTests
{
    private static readonly string VectorPath =
        Path.Combine(AppContext.BaseDirectory, "Crypto", "Vectors", "bbs-holder-state-v1.json");

    [Fact]
    public async Task CommittedV1RecordsStillOpenVerifyAndPresent()
    {
        var data = JsonSerializer.Deserialize<HolderStateProbe.PublicData>(await File.ReadAllTextAsync(VectorPath))!;
        data.Provenance.Should().Contain("Record format v1");
        data.Records.Should().HaveCount(8);
        using var store = new InMemoryBbsHolderStateStore();
        foreach (var (id, hex) in data.Records!)
            await store.CreateAsync(id, Convert.FromHexString(hex));

        await HolderStateProbe.PresentAsync(store, data, deleteAfter: false);
        store.Count.Should().Be(8, "presenting reads records and never rewrites them");
    }

    [Fact]
    public async Task CommittedRecordsHaveTheDocumentedV1Layout()
    {
        var data = JsonSerializer.Deserialize<HolderStateProbe.PublicData>(await File.ReadAllTextAsync(VectorPath))!;
        foreach (var (id, hex) in data.Records!)
        {
            var record = Convert.FromHexString(hex);
            record.AsSpan(0, 6).ToArray().Should().Equal((byte)'N', (byte)'C', (byte)'H', (byte)'B', 1, KindOf(id));
            Convert.ToHexStringLower(record.AsSpan(6, 16)).Should().Be(id[4..]);
            record.Length.Should().Be(id[..4] switch
            {
                "hbs-" or "pns-" => 54,
                "hbi-" => 214,
                _ => id == data.Plain.Issuance ? 215 : 263,
            });
        }

        static byte KindOf(string id) => id[..4] switch { "hbs-" => 1, "hbi-" => 2, "pns-" => 3, _ => 4 };
    }
}
