using System.Text.Json;
using static NetCrypto.Tests.Crypto.HolderStateTestSupport;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// The issue #141 acceptance flow, split into phases that run in separate processes. <c>issue</c> creates holder
/// state in a directory store and writes only public data beside it. <c>present</c> reopens that state in a
/// fresh process, presents, and checks every rejection. <c>vectors</c> bundles a fresh issuance into the golden
/// v1 record file.
/// </summary>
internal static class HolderStateProbe
{
    internal const string PublicFile = "public.json";

    private const string VectorProvenance =
        "Record format v1, written by NetCrypto 2.0.0 over zkryptium 0.9.0 with " +
        "`dotnet NetCrypto.Tests.dll holder-state-probe vectors <file>` (issue #141). These are this " +
        "implementation's own records, not published bytes. Never regenerate them to make a test pass: they pin " +
        "that records written by v1 keep opening, verifying and presenting the same pseudonyms in later versions.";
    private const string RecordsFolder = "records";
    private static readonly int[] Disclosed = [0, 2];
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    internal static async Task<int> RunAsync(string phase, string path)
    {
        try
        {
            switch (phase)
            {
                case "issue":
                    var issued = await IssueAsync(new DirectoryHolderStateStore(Path.Combine(path, RecordsFolder)));
                    await File.WriteAllTextAsync(Path.Combine(path, PublicFile), JsonSerializer.Serialize(issued, Json));
                    Console.WriteLine($"issued pid={Environment.ProcessId}");
                    return 0;
                case "present":
                    var data = JsonSerializer.Deserialize<PublicData>(await File.ReadAllTextAsync(Path.Combine(path, PublicFile)))!;
                    await PresentAsync(new DirectoryHolderStateStore(Path.Combine(path, RecordsFolder)), data, deleteAfter: true);
                    Console.WriteLine($"presented pid={Environment.ProcessId} issuer-pid={data.IssuingProcess}");
                    return 0;
                case "vectors":
                    using (var store = new ObservingHolderStateStore())
                    {
                        var vectors = await IssueAsync(store) with
                        {
                            IssuingProcess = 0,
                            Provenance = VectorProvenance,
                            Records = new(store.CreatedRecords.ToDictionary(
                                entry => entry.Key, entry => Convert.ToHexStringLower(entry.Value))),
                        };
                        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(vectors, Json));
                    }
                    return 0;
                default:
                    Console.Error.WriteLine($"unknown phase {phase}");
                    return 2;
            }
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }
    }

    /// <summary>Issues a holder-binding credential and both pseudonym profiles into <paramref name="store"/>.</summary>
    internal static async Task<PublicData> IssueAsync(IBbsHolderStateStore store)
    {
        var provider = new DefaultBbsCryptoProvider();
        var custody = new BbsHolderStateCustody(store);
        using var issuer = await NewIssuerAsync();

        var holder = await custody.CreateHolderBindingSecretAsync();
        var otherHolder = await custody.CreateHolderBindingSecretAsync();
        using var signed = await custody.CreateHolderBindingCommitmentAsync(holder);
        using var sibling = await custody.CreateHolderBindingCommitmentAsync(holder);
        using var othersIssuance = await custody.CreateHolderBindingCommitmentAsync(otherHolder);
        var signature = await issuer.BlindSignAsync(signed.CommitmentWithProof);
        Require(provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, signed, Messages, Header),
            "the holder verifies the blind signature on receipt");

        var nym = await custody.CreatePseudonymSecretAsync();
        var (plain, plainSignature, plainEntropy, plainPseudonym) = await IssuePseudonymAsync(custody, provider, issuer, nym, null);
        var (bound, boundSignature, boundEntropy, boundPseudonym) = await IssuePseudonymAsync(custody, provider, issuer, nym, holder);

        return new PublicData(Environment.ProcessId, Hex(issuer.PublicKey), Hex(signature), holder.Value, otherHolder.Value,
            signed.Reference.Value, sibling.Reference.Value, othersIssuance.Reference.Value, nym.Value,
            new PseudonymIssuance(plain.Value, Hex(plainSignature), Hex(plainEntropy), Hex(plainPseudonym)),
            new PseudonymIssuance(bound.Value, Hex(boundSignature), Hex(boundEntropy), Hex(boundPseudonym)), null);
    }

    /// <summary>Reopens the issued state and checks the presentation and every rejection the issue names.</summary>
    internal static async Task PresentAsync(IBbsHolderStateStore store, PublicData data, bool deleteAfter)
    {
        // Each check prints its own PASS line, which the process test reads.
        var provider = new DefaultBbsCryptoProvider();
        var custody = new BbsHolderStateCustody(store);
        var publicKey = Convert.FromHexString(data.IssuerPublicKey);
        var signature = Convert.FromHexString(data.Signature);
        var holder = new BbsHolderBindingSecretReference(data.Holder);
        var otherHolder = new BbsHolderBindingSecretReference(data.OtherHolder);
        var signed = new BbsHolderBindingIssuanceReference(data.Signed);
        var sibling = new BbsHolderBindingIssuanceReference(data.Sibling);

        using (var reopened = await custody.OpenHolderBindingCommitmentAsync(holder, signed))
        {
            Require(provider.VerifyHolderBindingSignature(publicKey, signature, reopened, Messages, Header),
                "the reopened issuance verifies the stored credential");
            var proof = provider.DeriveHolderBindingProof(publicKey, signature, reopened, Messages, Disclosed, Challenge, Header);
            Require(provider.VerifyHolderBindingProof(publicKey, proof, [Messages[0], Messages[2]], Disclosed, Challenge, Header),
                "the verifier accepts the presentation derived after restart");
        }

        await RequireNotFound(() => custody.OpenHolderBindingCommitmentAsync(otherHolder, signed), "another holder secret is refused");
        await RequireNotFound(() => custody.OpenHolderBindingCommitmentAsync(holder,
            new BbsHolderBindingIssuanceReference(data.OthersIssuance)), "another holder's issuance is refused");
        using (var wrong = await custody.OpenHolderBindingCommitmentAsync(holder, sibling))
        {
            Require(!provider.VerifyHolderBindingSignature(publicKey, signature, wrong, Messages, Header),
                "another issuance does not verify the credential");
            var proof = provider.DeriveHolderBindingProof(publicKey, signature, wrong, Messages, Disclosed, Challenge, Header);
            Require(!provider.VerifyHolderBindingProof(publicKey, proof, [Messages[0], Messages[2]], Disclosed, Challenge, Header),
                "a proof from another issuance does not verify");
        }

        var nym = new BbsPseudonymSecretReference(data.Nym);
        await PresentPseudonymAsync(custody, provider, publicKey, nym, data.Plain, null);
        await PresentPseudonymAsync(custody, provider, publicKey, nym, data.Bound, holder);
        var bound = new BbsPseudonymIssuanceReference(data.Bound.Issuance);
        await RequireNotFound(() => custody.OpenPseudonymCommitmentAsync(nym, bound), "a bound pseudonym needs its holder secret");
        await RequireNotFound(() => custody.OpenPseudonymCommitmentAsync(nym, bound, otherHolder),
            "a bound pseudonym refuses another holder secret");

        if (!deleteAfter)
            return;
        Require(await custody.DeleteHolderBindingCommitmentAsync(signed), "the issuance is deleted");
        await RequireNotFound(() => custody.OpenHolderBindingCommitmentAsync(holder, signed), "a deleted issuance stays deleted");
        Require(await custody.DeleteHolderBindingSecretAsync(holder), "the holder secret is deleted");
        await RequireNotFound(() => custody.OpenHolderBindingCommitmentAsync(holder, sibling), "no issuance opens without its secret");
        await RequireNotFound(() => custody.OpenPseudonymCommitmentAsync(nym, bound, holder),
            "a bound pseudonym does not open without its holder secret");
    }

    private static async Task<(BbsPseudonymIssuanceReference, byte[], byte[], byte[])> IssuePseudonymAsync(
        BbsHolderStateCustody custody, DefaultBbsCryptoProvider provider, Issuer issuer, BbsPseudonymSecretReference nym,
        BbsHolderBindingSecretReference? holder)
    {
        using var commitment = await custody.CreatePseudonymCommitmentAsync(nym, holder);
        var entropy = provider.CreatePseudonymIssuerEntropy();
        var signature = await issuer.PseudonymSignAsync(commitment.Profile, commitment.CommitmentWithProof, entropy);
        using var credential = provider.VerifyAndFinalizePseudonym(issuer.PublicKey, signature, commitment, entropy, Messages, Header)
            ?? throw new InvalidOperationException("The holder could not verify the pseudonym signature on receipt.");
        var pseudonym = provider.DerivePseudonymProof(credential, VerifierContext, Disclosed).Pseudonym;
        return (commitment.Reference, signature, entropy, pseudonym);
    }

    private static async Task PresentPseudonymAsync(BbsHolderStateCustody custody, DefaultBbsCryptoProvider provider,
        byte[] publicKey, BbsPseudonymSecretReference nym, PseudonymIssuance issued, BbsHolderBindingSecretReference? holder)
    {
        using var reopened = await custody.OpenPseudonymCommitmentAsync(nym, new BbsPseudonymIssuanceReference(issued.Issuance), holder);
        using var credential = provider.VerifyAndFinalizePseudonym(publicKey, Convert.FromHexString(issued.Signature), reopened,
            Convert.FromHexString(issued.Entropy), Messages, Header);
        Require(credential is not null, $"the reopened {reopened.Profile} issuance finalizes again");
        var presentation = provider.DerivePseudonymProof(credential!, VerifierContext, Disclosed, Challenge);
        Require(presentation.Pseudonym.AsSpan().SequenceEqual(Convert.FromHexString(issued.Pseudonym)),
            $"the {reopened.Profile} pseudonym is unchanged after restart");
        Require(provider.VerifyPseudonymProof(publicKey, reopened.Profile, presentation.Proof, presentation.Pseudonym,
                VerifierContext, [Messages[0], Messages[2]], Disclosed, Challenge, Header) is not null,
            $"the verifier accepts the {reopened.Profile} presentation");
    }

    private static void Require(bool condition, string check)
    {
        if (!condition)
            throw new InvalidOperationException($"FAILED: {check}");
        Console.WriteLine($"PASS: {check}");
    }

    private static async Task RequireNotFound(Func<Task> call, string check)
    {
        try
        {
            await call();
        }
        catch (KeyNotFoundException)
        {
            Console.WriteLine($"PASS: {check}");
            return;
        }
        throw new InvalidOperationException($"FAILED: {check}");
    }

    private static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);

    internal sealed record PseudonymIssuance(string Issuance, string Signature, string Entropy, string Pseudonym);

    /// <summary>Everything the holder keeps outside custody: references and public issuance data.</summary>
    internal sealed record PublicData(int IssuingProcess, string IssuerPublicKey, string Signature, string Holder,
        string OtherHolder, string Signed, string Sibling, string OthersIssuance, string Nym, PseudonymIssuance Plain,
        PseudonymIssuance Bound, SortedDictionary<string, string>? Records, string? Provenance = null);
}

/// <summary>A test-only store that keeps each record in a plain file. It does not protect them at rest.</summary>
internal sealed class DirectoryHolderStateStore(string directory) : IBbsHolderStateStore
{
    public async Task CreateAsync(string id, ReadOnlyMemory<byte> record, CancellationToken ct = default)
    {
        Directory.CreateDirectory(directory);
        await using var file = new FileStream(Path.Combine(directory, id), FileMode.CreateNew, FileAccess.Write);
        await file.WriteAsync(record, ct);
    }

    public async Task<byte[]?> ReadAsync(string id, CancellationToken ct = default)
    {
        var path = Path.Combine(directory, id);
        return File.Exists(path) ? await File.ReadAllBytesAsync(path, ct) : null;
    }

    public Task<bool> DeleteAsync(string id, CancellationToken ct = default)
    {
        var path = Path.Combine(directory, id);
        var existed = File.Exists(path);
        File.Delete(path);
        return Task.FromResult(existed);
    }
}
