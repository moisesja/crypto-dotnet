using FluentAssertions;
using static NetCrypto.Tests.Crypto.HolderStateTestSupport;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #141, NFR-6: a record the store returns is untrusted. Each case changes one field of a record custody
/// wrote and checks that the matching check, and only that check, rejects it.
/// </summary>
[Trait("Category", "NativeFFI")]
public sealed class BbsHolderStateRecordTests
{
    private const string Length = "*its length is wrong for its kind*";
    private const string Magic = "*does not begin with the NetCrypto holder-state magic*";
    private const string Version = "*its version is not supported*";
    private const string Kind = "*its kind does not match the reference*";
    private const string Id = "*its id does not match the reference*";
    private const string Blind = "*its blinding factor is not a canonical nonzero scalar*";
    private const string Nym = "*its pseudonym secret is not a canonical nonzero scalar*";
    private const string Profile = "*its pseudonym profile is not defined*";

    public static TheoryData<string, string> HeaderCases => new()
    {
        { "empty", Length }, { "header only", Length }, { "one byte short", Length }, { "one byte long", Length },
        { "magic", Magic }, { "version 0", Version }, { "version 2", Version }, { "kind", Kind }, { "id", Id },
    };

    [Theory]
    [MemberData(nameof(HeaderCases))]
    public async Task EveryRecordKindChecksItsHeaderLengthAndId(string change, string expected)
    {
        await using var state = await StoredState.CreateAsync();
        foreach (var (reference, open) in state.Openers())
        {
            state.Store.Replace(reference, Mutate(state.Original(reference), change));
            var error = (await FluentActions.Awaiting(open).Should().ThrowAsync<KeyStoreException>()).Which;
            error.Error.Should().Be(KeyStoreError.Unavailable);
            error.Message.Should().Match(expected, $"{change} applied to {reference[..3]}, read by {open.Method.Name}");
            state.Restore(reference);
            await open();
        }
    }

    [Fact]
    public async Task ARecordSwappedFromAnotherReferenceOfTheSameKindIsRefused()
    {
        await using var state = await StoredState.CreateAsync();
        state.Store.Replace(state.HolderIssuance.Value, state.Original(state.HolderSibling.Value));
        (await FluentActions.Awaiting(state.OpenHolderBinding).Should().ThrowAsync<KeyStoreException>())
            .Which.Message.Should().Match(Id);
    }

    public static TheoryData<string, string?> ScalarCases => new()
    {
        { "zero", Blind }, { "r", Blind }, { "r + 1", Blind }, { "all ones", Blind }, { "r - 1", null }, { "one", null },
    };

    [Theory]
    [MemberData(nameof(ScalarCases))]
    public async Task BlindingFactorsMustBeCanonicalNonzeroScalars(string value, string? expected)
    {
        await using var state = await StoredState.CreateAsync();
        foreach (var (reference, blindOffset, open) in state.BlindOpeners())
        {
            var record = state.Original(reference);
            Scalar(value).CopyTo(record, blindOffset);
            state.Store.Replace(reference, record);
            if (expected is null)
                await open();
            else
                (await FluentActions.Awaiting(open).Should().ThrowAsync<KeyStoreException>())
                    .Which.Message.Should().Match(expected, $"{value} as the blinding factor of {reference[..3]}");
        }
    }

    [Theory]
    [InlineData("zero", Nym)]
    [InlineData("r", Nym)]
    [InlineData("all ones", Nym)]
    [InlineData("r - 1", null)]
    public async Task ThePseudonymSecretMustBeACanonicalNonzeroScalar(string value, string? expected)
    {
        await using var state = await StoredState.CreateAsync();
        var record = state.Original(state.Nym.Value);
        Scalar(value).CopyTo(record, 22);
        state.Store.Replace(state.Nym.Value, record);
        foreach (var (_, open) in state.Openers().Where(reader => reader.Reference == state.Nym.Value))
        {
            if (expected is null)
                await open();
            else
                (await FluentActions.Awaiting(open).Should().ThrowAsync<KeyStoreException>())
                    .Which.Message.Should().Match(expected, $"{value} as the nym secret, read by {open.Method.Name}");
        }
    }

    [Fact]
    public async Task AnyThirtyTwoBytesAreAValidHolderBindingSecret()
    {
        // The holder-binding secret is hashed as a message, so the scalar rule does not apply to it.
        await using var state = await StoredState.CreateAsync();
        foreach (var value in new[] { "zero", "r", "all ones" })
        {
            var record = state.Original(state.Holder.Value);
            Scalar(value).CopyTo(record, 22);
            state.Store.Replace(state.Holder.Value, record);
            using var commitment = await state.Custody.CreateHolderBindingCommitmentAsync(state.Holder);
        }
    }

    [Theory]
    [InlineData(BbsPseudonymProfile.Pseudonym, 2, Profile)]
    [InlineData(BbsPseudonymProfile.Pseudonym, 0xff, Profile)]
    [InlineData(BbsPseudonymProfile.Pseudonym, 1, Length)]
    [InlineData(BbsPseudonymProfile.HolderBindingPseudonym, 0, Length)]
    public async Task ThePseudonymProfileByteIsDefinedAndFixesTheLength(BbsPseudonymProfile profile, byte value, string expected)
    {
        await using var state = await StoredState.CreateAsync();
        var (reference, open) = profile == BbsPseudonymProfile.Pseudonym
            ? (state.PlainIssuance.Value, (Func<Task>)state.OpenPlainPseudonym)
            : (state.BoundIssuance.Value, state.OpenBoundPseudonym);
        var record = state.Original(reference);
        record[38] = value;
        state.Store.Replace(reference, record);
        (await FluentActions.Awaiting(open).Should().ThrowAsync<KeyStoreException>()).Which.Message.Should().Match(expected);
    }

    [Fact]
    public async Task APseudonymIssuanceTooShortToHoldItsProfileIsALengthFault()
    {
        await using var state = await StoredState.CreateAsync();
        state.Store.Replace(state.PlainIssuance.Value, state.Original(state.PlainIssuance.Value)[..38]);
        (await FluentActions.Awaiting(state.OpenPlainPseudonym).Should().ThrowAsync<KeyStoreException>())
            .Which.Message.Should().Match(Length);
    }

    [Fact]
    public async Task AnIssuanceNamingOtherSecretsIsNotFound()
    {
        await using var state = await StoredState.CreateAsync();
        foreach (var (reference, offset, open) in new (string, int, Func<Task>)[]
        {
            (state.HolderIssuance.Value, 22, state.OpenHolderBinding),
            (state.PlainIssuance.Value, 22, state.OpenPlainPseudonym),
            (state.BoundIssuance.Value, 22, state.OpenBoundPseudonym),
            (state.BoundIssuance.Value, 39, state.OpenBoundPseudonym),
        })
        {
            var record = state.Original(reference);
            record[offset] ^= 1;
            state.Store.Replace(reference, record);
            await FluentActions.Awaiting(open).Should().ThrowAsync<KeyNotFoundException>();
            state.Restore(reference);
            await open();
        }
    }

    [Fact]
    public void TheScalarRangeCheckHasExactBoundaries()
    {
        foreach (var (value, expected) in new[]
        {
            ("zero", false), ("one", true), ("r - 1", true), ("r", false), ("r + 1", false), ("all ones", false),
            ("top byte of r, rest zero", true), ("top byte of r plus one", false),
        })
        {
            BbsHolderStateRecord.IsCanonicalNonzeroScalar(Scalar(value)).Should().Be(expected, value);
        }
    }

    private static byte[] Scalar(string value)
    {
        var scalar = new byte[32];
        switch (value)
        {
            case "zero":
                break;
            case "one":
                scalar[^1] = 1;
                break;
            case "all ones":
                Array.Fill(scalar, (byte)0xff);
                break;
            case "top byte of r, rest zero":
                scalar[0] = GroupOrder[0];
                break;
            case "top byte of r plus one":
                scalar[0] = (byte)(GroupOrder[0] + 1);
                break;
            default:
                scalar = GroupOrder;
                var delta = value switch { "r" => 0, "r - 1" => -1, "r + 1" => 1, _ => throw new ArgumentException(value) };
                scalar[^1] = (byte)(scalar[^1] + delta);
                break;
        }
        return scalar;
    }

    private static byte[] Mutate(byte[] record, string change)
    {
        switch (change)
        {
            case "empty":
                return [];
            case "header only":
                return record[..6];
            case "one byte short":
                return record[..^1];
            case "one byte long":
                return [.. record, 0];
            case "magic":
                record[0] ^= 0x20;
                return record;
            case "version 0":
                record[4] = 0;
                return record;
            case "version 2":
                record[4] = 2;
                return record;
            case "kind":
                record[5] = (byte)(record[5] % 4 + 1);
                return record;
            case "id":
                record[6 + 15] ^= 1;
                return record;
            default:
                throw new ArgumentException(change);
        }
    }

    /// <summary>One record of every kind and profile, with a way to open each.</summary>
    private sealed class StoredState : IAsyncDisposable
    {
        private readonly List<IDisposable> _handles = [];

        private StoredState(ObservingHolderStateStore store) => Store = store;

        internal ObservingHolderStateStore Store { get; }
        internal BbsHolderStateCustody Custody => new(Store);
        internal BbsHolderBindingSecretReference Holder { get; private set; }
        internal BbsHolderBindingIssuanceReference HolderIssuance { get; private set; }
        internal BbsHolderBindingIssuanceReference HolderSibling { get; private set; }
        internal BbsPseudonymSecretReference Nym { get; private set; }
        internal BbsPseudonymIssuanceReference PlainIssuance { get; private set; }
        internal BbsPseudonymIssuanceReference BoundIssuance { get; private set; }

        internal static async Task<StoredState> CreateAsync()
        {
            var state = new StoredState(new ObservingHolderStateStore());
            var custody = state.Custody;
            state.Holder = await custody.CreateHolderBindingSecretAsync();
            state.HolderIssuance = state.Keep(await custody.CreateHolderBindingCommitmentAsync(state.Holder)).Reference;
            state.HolderSibling = state.Keep(await custody.CreateHolderBindingCommitmentAsync(state.Holder)).Reference;
            state.Nym = await custody.CreatePseudonymSecretAsync();
            state.PlainIssuance = state.Keep(await custody.CreatePseudonymCommitmentAsync(state.Nym)).Reference;
            state.BoundIssuance = state.Keep(await custody.CreatePseudonymCommitmentAsync(state.Nym, state.Holder)).Reference;
            return state;
        }

        internal byte[] Original(string reference) => (byte[])Store.CreatedRecords[reference].Clone();

        internal void Restore(string reference) => Store.Replace(reference, Original(reference));

        internal async Task OpenHolderBinding() =>
            Keep(await Custody.OpenHolderBindingCommitmentAsync(Holder, HolderIssuance));

        internal async Task OpenPlainPseudonym() =>
            Keep(await Custody.OpenPseudonymCommitmentAsync(Nym, PlainIssuance));

        internal async Task OpenBoundPseudonym() =>
            Keep(await Custody.OpenPseudonymCommitmentAsync(Nym, BoundIssuance, Holder));

        internal async Task CreateHolderBinding() =>
            Keep(await Custody.CreateHolderBindingCommitmentAsync(Holder));

        internal async Task CreatePlainPseudonym() =>
            Keep(await Custody.CreatePseudonymCommitmentAsync(Nym));

        internal async Task CreateBoundPseudonym() =>
            Keep(await Custody.CreatePseudonymCommitmentAsync(Nym, Holder));

        /// <summary>Each record kind, with every call that reads it.</summary>
        internal IEnumerable<(string Reference, Func<Task> Open)> Openers() =>
        [
            (Holder.Value, OpenHolderBinding),
            (Holder.Value, CreateHolderBinding),
            (Holder.Value, OpenBoundPseudonym),
            (Holder.Value, CreateBoundPseudonym),
            (HolderIssuance.Value, OpenHolderBinding),
            (Nym.Value, OpenPlainPseudonym),
            (Nym.Value, OpenBoundPseudonym),
            (Nym.Value, CreatePlainPseudonym),
            (Nym.Value, CreateBoundPseudonym),
            (PlainIssuance.Value, OpenPlainPseudonym),
            (BoundIssuance.Value, OpenBoundPseudonym),
        ];

        /// <summary>Each issuance record, with its blinding factor's offset.</summary>
        internal IEnumerable<(string Reference, int BlindOffset, Func<Task> Open)> BlindOpeners() =>
        [
            (HolderIssuance.Value, 182, OpenHolderBinding),
            (PlainIssuance.Value, 183, OpenPlainPseudonym),
            (BoundIssuance.Value, 231, OpenBoundPseudonym),
        ];

        private T Keep<T>(T handle) where T : IDisposable
        {
            _handles.Add(handle);
            return handle;
        }

        public ValueTask DisposeAsync()
        {
            foreach (var handle in _handles)
                handle.Dispose();
            Store.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
