using FluentAssertions;
using static NetCrypto.Tests.Crypto.HolderStateTestSupport;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #141: durable custody of Blind BBS holder-binding state. A new <see cref="BbsHolderStateCustody"/> over
/// the same store stands in for a restart here; <see cref="BbsHolderStateProcessTests"/> runs real processes.
/// </summary>
[Trait("Category", "NativeFFI")]
public sealed class BbsHolderBindingCustodyTests
{
    private readonly DefaultBbsCryptoProvider _provider = new();

    [Fact]
    public async Task StoredStateIssuesVerifiesAndPresentsAfterARestartStandIn()
    {
        using var issuer = await NewIssuerAsync();
        using var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        custody.IsHolderBindingAvailable.Should().BeTrue();

        var secret = await custody.CreateHolderBindingSecretAsync();
        byte[] commitmentBytes;
        byte[] signature;
        BbsHolderBindingIssuanceReference issuance;
        using (var commitment = await custody.CreateHolderBindingCommitmentAsync(secret))
        {
            commitment.Secret.Should().Be(secret);
            issuance = commitment.Reference;
            commitmentBytes = commitment.CommitmentWithProof;
            commitmentBytes.Should().HaveCount(144);
            signature = await issuer.BlindSignAsync(commitmentBytes);
            _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, commitment, Messages, Header).Should().BeTrue();
        }
        store.Count.Should().Be(2);

        // The restart stand-in: a new service, every earlier handle disposed, only the references kept as strings.
        var reopenedCustody = new BbsHolderStateCustody(store);
        var secretAgain = new BbsHolderBindingSecretReference(secret.Value);
        var issuanceAgain = new BbsHolderBindingIssuanceReference(issuance.ToString());
        using var reopened = await reopenedCustody.OpenHolderBindingCommitmentAsync(secretAgain, issuanceAgain);
        reopened.Secret.Should().Be(secret);
        reopened.Reference.Should().Be(issuance);
        reopened.CommitmentWithProof.Should().Equal(commitmentBytes);
        reopened.CommitmentWithProof[0] ^= 0xff;
        reopened.CommitmentWithProof.Should().Equal(commitmentBytes, "each read returns a copy of the stored commitment");
        _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, reopened, Messages, Header).Should().BeTrue();

        var proof = _provider.DeriveHolderBindingProof(issuer.PublicKey, signature, reopened, Messages, [0, 2], Challenge, Header);
        _provider.VerifyHolderBindingProof(issuer.PublicKey, proof, [Messages[0], Messages[2]], [0, 2], Challenge, Header)
            .Should().BeTrue();
        _provider.VerifyHolderBindingProof(issuer.PublicKey, proof, [Messages[1], Messages[2]], [0, 2], Challenge, Header)
            .Should().BeFalse();
    }

    [Fact]
    public async Task AnotherSecretIsRefusedAndAnotherIssuanceDoesNotPresentTheCredential()
    {
        using var issuer = await NewIssuerAsync();
        using var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var secret = await custody.CreateHolderBindingSecretAsync();
        var otherSecret = await custody.CreateHolderBindingSecretAsync();
        using var signed = await custody.CreateHolderBindingCommitmentAsync(secret);
        using var unsigned = await custody.CreateHolderBindingCommitmentAsync(secret);
        using var otherHolders = await custody.CreateHolderBindingCommitmentAsync(otherSecret);
        var signature = await issuer.BlindSignAsync(signed.CommitmentWithProof);

        await FluentActions.Awaiting(() => custody.OpenHolderBindingCommitmentAsync(otherSecret, signed.Reference))
            .Should().ThrowAsync<KeyNotFoundException>();
        await FluentActions.Awaiting(() => custody.OpenHolderBindingCommitmentAsync(secret, otherHolders.Reference))
            .Should().ThrowAsync<KeyNotFoundException>();

        using var sibling = await custody.OpenHolderBindingCommitmentAsync(secret, unsigned.Reference);
        _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, sibling, Messages, Header).Should().BeFalse();
        var wrongProof = _provider.DeriveHolderBindingProof(issuer.PublicKey, signature, sibling, Messages, [0], Challenge, Header);
        _provider.VerifyHolderBindingProof(issuer.PublicKey, wrongProof, [Messages[0]], [0], Challenge, Header)
            .Should().BeFalse();

        using var right = await custody.OpenHolderBindingCommitmentAsync(secret, signed.Reference);
        var proof = _provider.DeriveHolderBindingProof(issuer.PublicKey, signature, right, Messages, [0], Challenge, Header);
        _provider.VerifyHolderBindingProof(issuer.PublicKey, proof, [Messages[0]], [0], Challenge, Header).Should().BeTrue();
    }

    [Fact]
    public async Task DeletionEndsCustodyWhileOpenHandlesKeepWorkingUntilDisposed()
    {
        using var issuer = await NewIssuerAsync();
        using var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var secret = await custody.CreateHolderBindingSecretAsync();
        using var first = await custody.CreateHolderBindingCommitmentAsync(secret);
        using var second = await custody.CreateHolderBindingCommitmentAsync(secret);
        var signature = await issuer.BlindSignAsync(first.CommitmentWithProof);
        using var open = await custody.OpenHolderBindingCommitmentAsync(secret, first.Reference);

        (await custody.DeleteHolderBindingCommitmentAsync(first.Reference)).Should().BeTrue();
        (await custody.DeleteHolderBindingCommitmentAsync(first.Reference)).Should().BeFalse();
        await FluentActions.Awaiting(() => custody.OpenHolderBindingCommitmentAsync(secret, first.Reference))
            .Should().ThrowAsync<KeyNotFoundException>();
        _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, open, Messages, Header)
            .Should().BeTrue("deletion removes the record, not the memory of a live handle");

        (await custody.DeleteHolderBindingSecretAsync(secret)).Should().BeTrue();
        (await custody.DeleteHolderBindingSecretAsync(secret)).Should().BeFalse();
        await FluentActions.Awaiting(() => custody.CreateHolderBindingCommitmentAsync(secret))
            .Should().ThrowAsync<KeyNotFoundException>();
        await FluentActions.Awaiting(() => custody.OpenHolderBindingCommitmentAsync(secret, second.Reference))
            .Should().ThrowAsync<KeyNotFoundException>("no issuance opens once its secret is deleted");
        store.Count.Should().Be(1, "issuance records are deleted by their own reference, not with the secret");
        (await custody.DeleteHolderBindingCommitmentAsync(second.Reference)).Should().BeTrue();
        store.Count.Should().Be(0);
        var proof = _provider.DeriveHolderBindingProof(issuer.PublicKey, signature, open, Messages, [0], Challenge, Header);
        _provider.VerifyHolderBindingProof(issuer.PublicKey, proof, [Messages[0]], [0], Challenge, Header)
            .Should().BeTrue("deleting every record does not revoke a handle that is still open");

        open.Dispose();
        FluentActions.Invoking(() => _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, open, Messages, Header))
            .Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public async Task DisposingAStoredCommitmentWipesTheSecretCopyItOwns()
    {
        using var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var secret = await custody.CreateHolderBindingSecretAsync();
        var commitment = await custody.CreateHolderBindingCommitmentAsync(secret);
        var ownedSecret = ((BbsHolderBindingCommitment)commitment).HolderSecret;
        var copy = new byte[32];
        ownedSecret.CopyTo(copy);
        copy.Should().Contain(value => value != 0, "the handle holds a live copy of the holder secret");

        commitment.Dispose();
        FluentActions.Invoking(() => ownedSecret.CopyTo(copy)).Should().Throw<ObjectDisposedException>(
            "disposing the stored commitment wipes the secret copy it owns, not only its blinding factor");
        commitment.CommitmentWithProof.Should().HaveCount(144, "the public commitment stays shareable");
    }

    [Fact]
    public async Task ReferencesAreTypedByKindAndEveryDefaultReferenceNamesItsParameter()
    {
        using var store = new ObservingHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var secret = await custody.CreateHolderBindingSecretAsync();
        using var commitment = await custody.CreateHolderBindingCommitmentAsync(secret);
        secret.Value.Should().MatchRegex("^hbs-[0-9a-f]{32}$");
        commitment.Reference.Value.Should().MatchRegex("^hbi-[0-9a-f]{32}$");
        store.CreatedRecords.Keys.Should().BeEquivalentTo([secret.Value, commitment.Reference.Value]);
        var reads = store.Reads;

        var cancelled = new CancellationToken(canceled: true);
        await Refused(() => custody.CreateHolderBindingCommitmentAsync(default, cancelled), "secret");
        await Refused(() => custody.OpenHolderBindingCommitmentAsync(default, commitment.Reference, cancelled), "secret");
        await Refused(() => custody.OpenHolderBindingCommitmentAsync(secret, default, cancelled), "issuance");
        await Refused(() => custody.DeleteHolderBindingCommitmentAsync(default, cancelled), "issuance");
        await Refused(() => custody.DeleteHolderBindingSecretAsync(default, cancelled), "secret");
        store.Reads.Should().Be(reads);
        store.Deletes.Should().Be(0);

        static async Task Refused(Func<Task> call, string parameter) =>
            await FluentActions.Awaiting(call).Should().ThrowAsync<ArgumentException>().WithParameterName(parameter);
    }

    [Fact]
    public async Task ACancelledTokenStopsEachMemberBeforeTheStore()
    {
        using var store = new ObservingHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var secret = await custody.CreateHolderBindingSecretAsync();
        using var commitment = await custody.CreateHolderBindingCommitmentAsync(secret);
        var (creates, reads) = (store.Creates, store.Reads);
        var cancelled = new CancellationToken(canceled: true);

        await Cancelled(() => custody.CreateHolderBindingSecretAsync(cancelled));
        await Cancelled(() => custody.CreateHolderBindingCommitmentAsync(secret, cancelled));
        await Cancelled(() => custody.OpenHolderBindingCommitmentAsync(secret, commitment.Reference, cancelled));
        await Cancelled(() => custody.DeleteHolderBindingCommitmentAsync(commitment.Reference, cancelled));
        await Cancelled(() => custody.DeleteHolderBindingSecretAsync(secret, cancelled));
        (store.Creates, store.Reads, store.Deletes).Should().Be((creates, reads, 0));

        static async Task Cancelled(Func<Task> call) =>
            await FluentActions.Awaiting(call).Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task CancellationAfterTheStoreAcceptsIsNotReported()
    {
        using var store = new ObservingHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        using var source = new CancellationTokenSource();
        store.AfterCreate = source.Cancel;

        var secret = await custody.CreateHolderBindingSecretAsync(source.Token);
        source.IsCancellationRequested.Should().BeTrue();
        store.CreatedRecords.Should().ContainKey(secret.Value);
    }

    [Fact]
    public async Task StoreFaultsAreClassifiedAtEveryMember()
    {
        using var store = new ObservingHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var secret = await custody.CreateHolderBindingSecretAsync();
        using var commitment = await custody.CreateHolderBindingCommitmentAsync(secret);
        var nym = await custody.CreatePseudonymSecretAsync();
        using var pseudonym = await custody.CreatePseudonymCommitmentAsync(nym, secret);
        var calls = new Func<CancellationToken, Task>[]
        {
            ct => custody.CreateHolderBindingSecretAsync(ct),
            ct => custody.CreateHolderBindingCommitmentAsync(secret, ct),
            ct => custody.OpenHolderBindingCommitmentAsync(secret, commitment.Reference, ct),
            ct => custody.DeleteHolderBindingCommitmentAsync(commitment.Reference, ct),
            ct => custody.DeleteHolderBindingSecretAsync(secret, ct),
            ct => custody.CreatePseudonymSecretAsync(ct),
            ct => custody.CreatePseudonymCommitmentAsync(nym, secret, ct),
            ct => custody.OpenPseudonymCommitmentAsync(nym, pseudonym.Reference, secret, ct),
            ct => custody.DeletePseudonymCommitmentAsync(pseudonym.Reference, ct),
            ct => custody.DeletePseudonymSecretAsync(nym, ct),
        };

        foreach (var call in calls)
        {
            var portable = new KeyStoreException(KeyStoreError.Throttled, "slow down");
            store.Fault = () => portable;
            (await FluentActions.Awaiting(() => call(default)).Should().ThrowAsync<KeyStoreException>())
                .Which.Should().BeSameAs(portable);

            var vendor = new InvalidOperationException("vendor failure");
            store.Fault = () => vendor;
            var wrapped = (await FluentActions.Awaiting(() => call(default)).Should().ThrowAsync<KeyStoreException>()).Which;
            wrapped.Error.Should().Be(KeyStoreError.Unavailable);
            wrapped.InnerException.Should().BeSameAs(vendor);

            // A cancellation the caller did not request is a store fault, not a cancellation.
            var stray = new OperationCanceledException();
            store.Fault = () => stray;
            (await FluentActions.Awaiting(() => call(default)).Should().ThrowAsync<KeyStoreException>())
                .Which.InnerException.Should().BeSameAs(stray);

            // The caller's own token, cancelled while the store ran: the cancellation passes through.
            using var source = new CancellationTokenSource();
            var requested = new OperationCanceledException(source.Token);
            store.Fault = () =>
            {
                source.Cancel();
                return requested;
            };
            (await FluentActions.Awaiting(() => call(source.Token)).Should().ThrowAsync<OperationCanceledException>())
                .Which.Should().BeSameAs(requested);
        }
        store.Fault = null;
    }

    [Fact]
    public async Task ANullTaskFromTheStoreIsAStoreFault()
    {
        var custody = new BbsHolderStateCustody(new NullTaskStore());
        var error = (await FluentActions.Awaiting(() => custody.CreateHolderBindingSecretAsync())
            .Should().ThrowAsync<KeyStoreException>()).Which;
        error.Error.Should().Be(KeyStoreError.Unavailable);
        error.InnerException.Should().BeOfType<NullReferenceException>();
    }

    [Fact]
    public async Task EveryBufferHandedToOrReturnedByTheStoreIsWiped()
    {
        using var store = new ObservingHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var secret = await custody.CreateHolderBindingSecretAsync();
        var otherSecret = await custody.CreateHolderBindingSecretAsync();
        using var commitment = await custody.CreateHolderBindingCommitmentAsync(secret);
        using var reopened = await custody.OpenHolderBindingCommitmentAsync(secret, commitment.Reference);
        await FluentActions.Awaiting(() => custody.OpenHolderBindingCommitmentAsync(otherSecret, commitment.Reference))
            .Should().ThrowAsync<KeyNotFoundException>();
        var corrupt = (byte[])store.CreatedRecords[commitment.Reference.Value].Clone();
        corrupt[4] = 2;
        store.Replace(commitment.Reference.Value, corrupt);
        await FluentActions.Awaiting(() => custody.OpenHolderBindingCommitmentAsync(secret, commitment.Reference))
            .Should().ThrowAsync<KeyStoreException>();

        store.CreatedBuffers.Should().HaveCount(3);
        store.CreatedRecords.Values.Should().OnlyContain(record => record.Length > 0 && !IsWiped(record),
            "the store saw the real record while its call ran");
        store.CreatedBuffers.Should().OnlyContain(buffer => IsWiped(buffer));
        store.ReturnedArrays.Should().HaveCount(7);
        store.ReturnedArrays.Should().OnlyContain(array => IsWiped(array));
    }

    [Fact]
    public async Task ABufferIsWipedWhenTheStoreRefusesIt()
    {
        using var store = new ObservingHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var secret = await custody.CreateHolderBindingSecretAsync();
        store.AfterCreate = () => throw new IOException("disk full");

        await FluentActions.Awaiting(() => custody.CreateHolderBindingCommitmentAsync(secret))
            .Should().ThrowAsync<KeyStoreException>();
        store.CreatedBuffers.Should().HaveCount(2).And.OnlyContain(buffer => IsWiped(buffer));
        store.ReturnedArrays.Should().ContainSingle().Which.Should().Match<byte[]>(array => IsWiped(array));
    }

    [Fact]
    public async Task AStoreThatRewritesTheBufferItWasHandedCannotChangeTheHandle()
    {
        // NFR-6.3: a store that seals in place, or otherwise writes to custody's buffer after copying it.
        using var issuer = await NewIssuerAsync();
        using var store = new ObservingHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var secret = await custody.CreateHolderBindingSecretAsync();
        store.ScrambleHandedBuffer = true;

        using var commitment = await custody.CreateHolderBindingCommitmentAsync(secret);
        var persisted = store.CreatedRecords[commitment.Reference.Value];
        commitment.CommitmentWithProof.Should().Equal(persisted.AsSpan(38, 144).ToArray());
        var signature = await issuer.BlindSignAsync(commitment.CommitmentWithProof);
        _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, commitment, Messages, Header)
            .Should().BeTrue("the live handle holds the state that was persisted");
        using var reopened = await custody.OpenHolderBindingCommitmentAsync(secret, commitment.Reference);
        _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, reopened, Messages, Header).Should().BeTrue();
    }

    [Fact]
    public async Task AStoreThatRewritesAnArrayItReturnedCannotChangeTheHandle()
    {
        // During the issuance read, the store writes another holder's secret into the array it returned for the
        // secret read. Custody owns its own copy by then, so the handle keeps the secret that was checked.
        using var issuer = await NewIssuerAsync();
        using var store = new ObservingHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var secret = await custody.CreateHolderBindingSecretAsync();
        var otherSecret = await custody.CreateHolderBindingSecretAsync();
        using var commitment = await custody.CreateHolderBindingCommitmentAsync(secret);
        var signature = await issuer.BlindSignAsync(commitment.CommitmentWithProof);
        var otherHolder = store.CreatedRecords[otherSecret.Value].AsSpan(22, 32).ToArray();
        store.BeforeRead = id =>
        {
            if (id == commitment.Reference.Value)
                otherHolder.CopyTo(store.ReturnedArrays[^1], 22);
        };

        using var reopened = await custody.OpenHolderBindingCommitmentAsync(secret, commitment.Reference);
        _provider.VerifyHolderBindingSignature(issuer.PublicKey, signature, reopened, Messages, Header).Should().BeTrue();
    }

    [Fact]
    public async Task AHandleTheStoreRefusedIsWiped()
    {
        using var store = new ObservingHolderStateStore();
        var handles = new List<IDisposable>();
        var custody = new BbsHolderStateCustody(store) { HandleCreated = handles.Add };
        var secret = await custody.CreateHolderBindingSecretAsync();
        var nym = await custody.CreatePseudonymSecretAsync();
        using (await custody.CreateHolderBindingCommitmentAsync(secret))
        {
        }
        store.AfterCreate = () => throw new IOException("disk full");

        await FluentActions.Awaiting(() => custody.CreateHolderBindingCommitmentAsync(secret)).Should().ThrowAsync<KeyStoreException>();
        await FluentActions.Awaiting(() => custody.CreatePseudonymCommitmentAsync(nym, secret)).Should().ThrowAsync<KeyStoreException>();
        handles.Should().HaveCount(3);
        var copy = new byte[32];
        foreach (var refused in handles.Skip(1))
        {
            var holder = refused switch
            {
                BbsHolderBindingCommitment commitment => commitment.HolderSecret,
                BbsPseudonymCommitment commitment => commitment.Holder!,
                _ => throw new InvalidOperationException(),
            };
            FluentActions.Invoking(() => holder.CopyTo(copy)).Should().Throw<ObjectDisposedException>(
                "a handle the caller never receives must not keep secret copies alive");
        }
    }

    [Fact]
    public async Task AnOversizedRecordIsRefusedBeforeCustodyCopiesIt()
    {
        var oversized = new byte[1024 * 1024];
        oversized.AsSpan().Fill(0x5a);
        var custody = new BbsHolderStateCustody(new FixedRecordStore(oversized));
        var secret = new BbsHolderBindingSecretReference("hbs-" + new string('0', 32));

        // The store completes synchronously, so the whole call runs on this thread.
        var before = GC.GetAllocatedBytesForCurrentThread();
        var call = custody.CreateHolderBindingCommitmentAsync(secret);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        (await FluentActions.Awaiting(() => call).Should().ThrowAsync<KeyStoreException>())
            .Which.Message.Should().Contain("its length is wrong for its kind");
        allocated.Should().BeLessThan(oversized.Length / 4, "no copy of a record longer than any record kind is made");
        IsWiped(oversized).Should().BeTrue("the store's array is wiped even when it is refused");
        BbsHolderStateRecord.MaxLength.Should().Be(
            BbsHolderStateRecord.PseudonymLayout.For(BbsPseudonymProfile.HolderBindingPseudonym).Length);
    }

    private sealed class FixedRecordStore(byte[] record) : IBbsHolderStateStore
    {
        public Task CreateAsync(string id, ReadOnlyMemory<byte> bytes, CancellationToken ct = default) => Task.CompletedTask;
        public Task<byte[]?> ReadAsync(string id, CancellationToken ct = default) => Task.FromResult<byte[]?>(record);
        public Task<bool> DeleteAsync(string id, CancellationToken ct = default) => Task.FromResult(false);
    }

    [Fact]
    public void TheServiceRequiresAStore()
    {
        FluentActions.Invoking(() => new BbsHolderStateCustody(null!))
            .Should().Throw<ArgumentNullException>().WithParameterName("store");
    }

    private sealed class NullTaskStore : IBbsHolderStateStore
    {
        public Task CreateAsync(string id, ReadOnlyMemory<byte> record, CancellationToken ct = default) => null!;
        public Task<byte[]?> ReadAsync(string id, CancellationToken ct = default) => null!;
        public Task<bool> DeleteAsync(string id, CancellationToken ct = default) => null!;
    }
}
