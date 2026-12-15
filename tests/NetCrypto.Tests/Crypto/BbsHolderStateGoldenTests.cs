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
    public async Task CommittedV1IssuancesReopenWithTheCommitmentAtTheDocumentedOffset()
    {
        // Neither verification nor finalization reads the public commitment, so the reopened bytes are compared
        // with the v1 layout itself: 144 bytes at offset 38 (holder binding), 144 at 39 (plain pseudonym) and 176
        // at 55 (holder-binding pseudonym).
        var data = JsonSerializer.Deserialize<HolderStateProbe.PublicData>(await File.ReadAllTextAsync(VectorPath))!;
        using var store = new InMemoryBbsHolderStateStore();
        foreach (var (id, hex) in data.Records!)
            await store.CreateAsync(id, Convert.FromHexString(hex));
        var custody = new BbsHolderStateCustody(store);
        var holder = new BbsHolderBindingSecretReference(data.Holder);
        var nym = new BbsPseudonymSecretReference(data.Nym);

        foreach (var issuance in new[] { data.Signed, data.Sibling })
        {
            using var reopened = await custody.OpenHolderBindingCommitmentAsync(holder, new BbsHolderBindingIssuanceReference(issuance));
            reopened.CommitmentWithProof.Should().Equal(Stored(issuance, 38, 144));
        }
        using (var plain = await custody.OpenPseudonymCommitmentAsync(nym, new BbsPseudonymIssuanceReference(data.Plain.Issuance)))
            plain.CommitmentWithProof.Should().Equal(Stored(data.Plain.Issuance, 39, 144));
        using (var bound = await custody.OpenPseudonymCommitmentAsync(nym, new BbsPseudonymIssuanceReference(data.Bound.Issuance), holder))
            bound.CommitmentWithProof.Should().Equal(Stored(data.Bound.Issuance, 55, 176));

        byte[] Stored(string id, int offset, int length) => Convert.FromHexString(data.Records[id]).AsSpan(offset, length).ToArray();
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
