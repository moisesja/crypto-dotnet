using FluentAssertions;
using static NetCrypto.Tests.Crypto.HolderStateTestSupport;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #141: durable custody of BBS per-verifier pseudonym state. The finalized credential is rebuilt from the
/// reopened commitment and the public issuance data, so the pseudonym must not change across a restart.
/// </summary>
[Trait("Category", "NativeFFI")]
public sealed class BbsPseudonymCustodyTests
{
    private readonly DefaultBbsCryptoProvider _provider = new();

    public static TheoryData<BbsPseudonymProfile> Profiles =>
        new(BbsPseudonymProfile.Pseudonym, BbsPseudonymProfile.HolderBindingPseudonym);

    [Theory]
    [MemberData(nameof(Profiles))]
    public async Task AReopenedIssuanceFinalizesToTheSamePseudonym(BbsPseudonymProfile profile)
    {
        using var issuer = await NewIssuerAsync();
        using var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        custody.IsPseudonymAvailable.Should().BeTrue();
        var nym = await custody.CreatePseudonymSecretAsync();
        nym.Value.Should().MatchRegex("^pns-[0-9a-f]{32}$");
        BbsHolderBindingSecretReference? holder = profile == BbsPseudonymProfile.HolderBindingPseudonym
            ? await custody.CreateHolderBindingSecretAsync()
            : null;

        var entropy = _provider.CreatePseudonymIssuerEntropy();
        BbsPseudonymIssuanceReference issuance;
        byte[] signature;
        byte[] commitmentBytes;
        byte[] pseudonymBefore;
        using (var commitment = await custody.CreatePseudonymCommitmentAsync(nym, holder))
        {
            commitment.Profile.Should().Be(profile);
            commitmentBytes = commitment.CommitmentWithProof;
            commitmentBytes.Should().HaveCount(profile == BbsPseudonymProfile.HolderBindingPseudonym ? 176 : 144);
            commitment.Secret.Should().Be(nym);
            commitment.HolderBinding.Should().Be(holder);
            commitment.Reference.Value.Should().MatchRegex("^pni-[0-9a-f]{32}$");
            issuance = commitment.Reference;
            signature = await issuer.PseudonymSignAsync(profile, commitmentBytes, entropy);
            using var credential = _provider.VerifyAndFinalizePseudonym(issuer.PublicKey, signature, commitment, entropy,
                Messages, Header)!;
            pseudonymBefore = _provider.DerivePseudonymProof(credential, VerifierContext, [0]).Pseudonym;
        }

        var reopenedCustody = new BbsHolderStateCustody(store);
        using var reopened = await reopenedCustody.OpenPseudonymCommitmentAsync(nym, issuance, holder);
        reopened.Profile.Should().Be(profile);
        reopened.CommitmentWithProof.Should().Equal(commitmentBytes, "finalization does not read the commitment, so compare it");
        using var again = _provider.VerifyAndFinalizePseudonym(issuer.PublicKey, signature, reopened, entropy, Messages, Header);
        again.Should().NotBeNull("reopening re-verifies the issuer's signature");
        var presentation = _provider.DerivePseudonymProof(again!, VerifierContext, [0, 2], Challenge);
        presentation.Pseudonym.Should().Equal(pseudonymBefore);
        _provider.VerifyPseudonymProof(issuer.PublicKey, profile, presentation.Proof, presentation.Pseudonym,
            VerifierContext, [Messages[0], Messages[2]], [0, 2], Challenge, Header).Should().Equal(pseudonymBefore);
        _provider.DerivePseudonymProof(again!, "https://other.example"u8, [0]).Pseudonym
            .Should().NotEqual(pseudonymBefore, "verifiers cannot correlate presentations");
    }

    [Fact]
    public async Task ReopeningNeedsExactlyTheSecretsTheIssuanceWasCreatedUnder()
    {
        using var issuer = await NewIssuerAsync();
        using var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var nym = await custody.CreatePseudonymSecretAsync();
        var otherNym = await custody.CreatePseudonymSecretAsync();
        var holder = await custody.CreateHolderBindingSecretAsync();
        var otherHolder = await custody.CreateHolderBindingSecretAsync();
        using var plain = await custody.CreatePseudonymCommitmentAsync(nym);
        using var bound = await custody.CreatePseudonymCommitmentAsync(nym, holder);

        await NotFound(() => custody.OpenPseudonymCommitmentAsync(otherNym, plain.Reference));
        await NotFound(() => custody.OpenPseudonymCommitmentAsync(nym, plain.Reference, holder));
        await NotFound(() => custody.OpenPseudonymCommitmentAsync(nym, bound.Reference));
        await NotFound(() => custody.OpenPseudonymCommitmentAsync(nym, bound.Reference, otherHolder));
        await NotFound(() => custody.OpenPseudonymCommitmentAsync(otherNym, bound.Reference, holder));
        using var right = await custody.OpenPseudonymCommitmentAsync(nym, bound.Reference, holder);

        // Another issuance under the same secrets opens, and the issuer's signature does not finalize with it.
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var signature = await issuer.PseudonymSignAsync(BbsPseudonymProfile.HolderBindingPseudonym, bound.CommitmentWithProof, entropy);
        using var sibling = await custody.CreatePseudonymCommitmentAsync(nym, holder);
        using var reopenedSibling = await custody.OpenPseudonymCommitmentAsync(nym, sibling.Reference, holder);
        _provider.VerifyAndFinalizePseudonym(issuer.PublicKey, signature, reopenedSibling, entropy, Messages, Header)
            .Should().BeNull();
        using var credential = _provider.VerifyAndFinalizePseudonym(issuer.PublicKey, signature, right, entropy, Messages, Header);
        credential.Should().NotBeNull();

        static async Task NotFound(Func<Task> call) =>
            await FluentActions.Awaiting(call).Should().ThrowAsync<KeyNotFoundException>();
    }

    [Fact]
    public async Task DeletingASecretEndsCustodyForEveryIssuanceThatNamesIt()
    {
        using var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var nym = await custody.CreatePseudonymSecretAsync();
        var holder = await custody.CreateHolderBindingSecretAsync();
        using var bound = await custody.CreatePseudonymCommitmentAsync(nym, holder);
        using var plain = await custody.CreatePseudonymCommitmentAsync(nym);

        (await custody.DeleteHolderBindingSecretAsync(holder)).Should().BeTrue();
        await FluentActions.Awaiting(() => custody.OpenPseudonymCommitmentAsync(nym, bound.Reference, holder))
            .Should().ThrowAsync<KeyNotFoundException>();
        await FluentActions.Awaiting(() => custody.CreatePseudonymCommitmentAsync(nym, holder))
            .Should().ThrowAsync<KeyNotFoundException>();
        using (await custody.OpenPseudonymCommitmentAsync(nym, plain.Reference))
        {
        }

        (await custody.DeletePseudonymCommitmentAsync(plain.Reference)).Should().BeTrue();
        (await custody.DeletePseudonymCommitmentAsync(plain.Reference)).Should().BeFalse();
        (await custody.DeletePseudonymSecretAsync(nym)).Should().BeTrue();
        (await custody.DeletePseudonymSecretAsync(nym)).Should().BeFalse();
        await FluentActions.Awaiting(() => custody.CreatePseudonymCommitmentAsync(nym))
            .Should().ThrowAsync<KeyNotFoundException>();
        store.Count.Should().Be(1, "the holder-binding pseudonym issuance is deleted by its own reference");
        (await custody.DeletePseudonymCommitmentAsync(bound.Reference)).Should().BeTrue();
        store.Count.Should().Be(0);
    }

    [Fact]
    public async Task AHolderBindingCredentialUsesTheHolderCopyItsStoredCommitmentOwns()
    {
        using var issuer = await NewIssuerAsync();
        using var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var nym = await custody.CreatePseudonymSecretAsync();
        var holder = await custody.CreateHolderBindingSecretAsync();
        var commitment = await custody.CreatePseudonymCommitmentAsync(nym, holder);
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var signature = await issuer.PseudonymSignAsync(BbsPseudonymProfile.HolderBindingPseudonym, commitment.CommitmentWithProof, entropy);
        using var credential = _provider.VerifyAndFinalizePseudonym(issuer.PublicKey, signature, commitment, entropy, Messages, Header)!;
        _provider.DerivePseudonymProof(credential, VerifierContext, [0]).Proof.Should().NotBeEmpty();

        commitment.Dispose();
        FluentActions.Invoking(() => _provider.DerivePseudonymProof(credential, VerifierContext, [0]))
            .Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public async Task APlainCredentialOutlivesItsStoredCommitment()
    {
        using var issuer = await NewIssuerAsync();
        using var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var nym = await custody.CreatePseudonymSecretAsync();
        var commitment = await custody.CreatePseudonymCommitmentAsync(nym);
        var entropy = _provider.CreatePseudonymIssuerEntropy();
        var signature = await issuer.PseudonymSignAsync(BbsPseudonymProfile.Pseudonym, commitment.CommitmentWithProof, entropy);
        using var credential = _provider.VerifyAndFinalizePseudonym(issuer.PublicKey, signature, commitment, entropy, Messages, Header)!;

        commitment.Dispose();
        _provider.DerivePseudonymProof(credential, VerifierContext, [0]).Proof.Should().NotBeEmpty();
    }

    [Fact]
    public async Task DefaultReferencesAndCancellationAreCheckedBeforeTheStore()
    {
        using var store = new ObservingHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var nym = await custody.CreatePseudonymSecretAsync();
        var holder = await custody.CreateHolderBindingSecretAsync();
        using var commitment = await custody.CreatePseudonymCommitmentAsync(nym);
        var (creates, reads) = (store.Creates, store.Reads);
        var cancelled = new CancellationToken(canceled: true);

        await Refused(() => custody.CreatePseudonymCommitmentAsync(default, null, cancelled), "secret");
        await Refused(() => custody.CreatePseudonymCommitmentAsync(nym, default(BbsHolderBindingSecretReference), cancelled), "holderBinding");
        await Refused(() => custody.OpenPseudonymCommitmentAsync(default, commitment.Reference, null, cancelled), "secret");
        await Refused(() => custody.OpenPseudonymCommitmentAsync(nym, default, null, cancelled), "issuance");
        await Refused(() => custody.OpenPseudonymCommitmentAsync(nym, commitment.Reference, default(BbsHolderBindingSecretReference), cancelled), "holderBinding");
        await Refused(() => custody.DeletePseudonymCommitmentAsync(default, cancelled), "issuance");
        await Refused(() => custody.DeletePseudonymSecretAsync(default, cancelled), "secret");

        await Cancelled(() => custody.CreatePseudonymSecretAsync(cancelled));
        await Cancelled(() => custody.CreatePseudonymCommitmentAsync(nym, holder, cancelled));
        await Cancelled(() => custody.OpenPseudonymCommitmentAsync(nym, commitment.Reference, null, cancelled));
        await Cancelled(() => custody.DeletePseudonymCommitmentAsync(commitment.Reference, cancelled));
        await Cancelled(() => custody.DeletePseudonymSecretAsync(nym, cancelled));
        (store.Creates, store.Reads, store.Deletes).Should().Be((creates, reads, 0));

        static async Task Refused(Func<Task> call, string parameter) =>
            await FluentActions.Awaiting(call).Should().ThrowAsync<ArgumentException>().WithParameterName(parameter);

        static async Task Cancelled(Func<Task> call) =>
            await FluentActions.Awaiting(call).Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task PseudonymBuffersAreWipedAndStoreFaultsClassified()
    {
        using var store = new ObservingHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var nym = await custody.CreatePseudonymSecretAsync();
        var holder = await custody.CreateHolderBindingSecretAsync();
        using var bound = await custody.CreatePseudonymCommitmentAsync(nym, holder);
        using var reopened = await custody.OpenPseudonymCommitmentAsync(nym, bound.Reference, holder);
        await FluentActions.Awaiting(() => custody.OpenPseudonymCommitmentAsync(nym, bound.Reference))
            .Should().ThrowAsync<KeyNotFoundException>();

        store.CreatedBuffers.Should().HaveCount(3).And.OnlyContain(buffer => IsWiped(buffer));
        store.ReturnedArrays.Should().HaveCount(7).And.OnlyContain(array => IsWiped(array));

        var vendor = new InvalidOperationException("vendor failure");
        store.Fault = () => vendor;
        foreach (var call in new Func<Task>[]
        {
            () => custody.CreatePseudonymSecretAsync(),
            () => custody.CreatePseudonymCommitmentAsync(nym, holder),
            () => custody.OpenPseudonymCommitmentAsync(nym, bound.Reference, holder),
            () => custody.DeletePseudonymCommitmentAsync(bound.Reference),
            () => custody.DeletePseudonymSecretAsync(nym),
        })
        {
            var error = (await FluentActions.Awaiting(call).Should().ThrowAsync<KeyStoreException>()).Which;
            error.Error.Should().Be(KeyStoreError.Unavailable);
            error.InnerException.Should().BeSameAs(vendor);
        }
    }
}
