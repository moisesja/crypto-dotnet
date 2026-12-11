using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

/// <summary>
/// Issue #114, FR-7b rule 5: a request mutation that takes effect records its outcome. Each of the
/// three request mutations reads the injected clock at most once, under the backend lock, after its
/// replay lookup, its token check and, on generate and import, its duplicate-alias check, and
/// before it changes anything. A clock
/// that throws leaves the mutation with no effect and no receipt, so a retry under the same
/// operation id is a fresh attempt. What the clock throws is classified the way the store
/// classifies a provider's exception (#46): cancellation the caller requested and disposal of this
/// store or its backend pass through; everything else is <see cref="KeyStoreError.Unavailable"/>
/// with the clock's exception inside.
/// </summary>
/// <remarks>
/// Every store here is over an explicit backend, so a second store over the same backend (this
/// library's stand-in for a restart) can retry the request and observe what the first one left.
/// </remarks>
public class MutationClockTests
{
    private const string Namespace = "ns";
    private const string Alias = "k";
    private static readonly byte[] Payload = "payload"u8.ToArray();

    public enum Mutation
    {
        Generate,
        Import,
        Delete,
    }

    /// <summary>What a failing clock does, for the faults the store reports as <c>Unavailable</c>.</summary>
    public enum WrappedFault
    {
        /// <summary>Throws an <see cref="OperationCanceledException"/> the caller did not request.</summary>
        FabricatedCancellation,

        /// <summary>Throws an <see cref="ObjectDisposedException"/> while the store and backend are live.</summary>
        ItsOwnDisposal,

        /// <summary>Throws a <see cref="KeyStoreException"/> classified as an idempotency conflict.</summary>
        IdempotencyConflict,

        /// <summary>Throws a throttled <see cref="KeyStoreException"/> carrying a retry hint.</summary>
        Throttled,

        /// <summary>Calls back into the store on the same thread, which the store refuses.</summary>
        ReentersTheStore,

        /// <summary>
        /// Throws an <see cref="OperationCanceledException"/> carrying a cancelled token that is not
        /// the caller's, while the caller's token is live.
        /// </summary>
        CancellationOfAnotherToken,

        /// <summary>
        /// Throws an <see cref="OperationCanceledException"/> carrying the caller's own token while
        /// that token is live: a claim of cancellation the caller did not make.
        /// </summary>
        CancellationCarryingTheCallersLiveToken,

        /// <summary>Cancels the caller's token, then throws a <see cref="TimeoutException"/>.</summary>
        FailureAfterCancellingTheCaller,

        /// <summary>Disposes the store, then throws a <see cref="TimeoutException"/>.</summary>
        FailureAfterDisposingTheStore,

        /// <summary>Disposes the backend, then throws a <see cref="TimeoutException"/>.</summary>
        FailureAfterDisposingTheBackend,

        /// <summary>
        /// Throws an <see cref="OperationCanceledException"/> carrying the caller's live token, and
        /// cancels that token only in its own <c>finally</c> block.
        /// </summary>
        CancellationOnlyInFinally,

        /// <summary>
        /// Throws an <see cref="ObjectDisposedException"/> while the store is live, and disposes the
        /// store only in its own <c>finally</c> block.
        /// </summary>
        DisposalOnlyInFinally,

        /// <summary>
        /// Throws an <see cref="ArgumentOutOfRangeException"/> naming <c>request</c>: the clock takes
        /// no caller input, so this is not an argument fault of the caller's.
        /// </summary>
        ArgumentFaultNamingTheRequest,

        /// <summary>
        /// Throws a <see cref="KeyStoreException"/> already classified as
        /// <see cref="KeyStoreError.Unavailable"/>, carrying a retry hint.
        /// </summary>
        UnavailableWithARetryHint,

        /// <summary>
        /// Throws an <see cref="ArgumentNullException"/> naming <c>request</c>: as for the row
        /// above, the clock takes no caller input.
        /// </summary>
        NullArgumentNamingTheRequest,
    }

    public static TheoryData<Mutation> AllMutations() => new(Enum.GetValues<Mutation>());

    public static TheoryData<Mutation, string> AllMutationsAndDisposalTargets()
    {
        var data = new TheoryData<Mutation, string>();
        foreach (var mutation in Enum.GetValues<Mutation>())
        {
            data.Add(mutation, "store");
            data.Add(mutation, "backend");
        }

        return data;
    }

    public static TheoryData<Mutation, WrappedFault> AllMutationsAndWrappedFaults()
    {
        var data = new TheoryData<Mutation, WrappedFault>();
        foreach (var mutation in Enum.GetValues<Mutation>())
        {
            foreach (var fault in Enum.GetValues<WrappedFault>())
                data.Add(mutation, fault);
        }

        return data;
    }

    // ---------------------------------------------------------- a throwing clock

    [Theory]
    [MemberData(nameof(AllMutations))]
    public async Task WhenTheClockThrows_TheMutationIsUnavailable_AndHasNoEffect(Mutation mutation)
    {
        using var h = await Harness.CreateAsync(mutation);
        h.Clock.Fault = () => new ClockFailureException();

        var act = () => h.RunAsync(h.Store);

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>(
            "a clock failure is a backend failure, reported in the portable taxonomy")).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.RetryAfter.Should().BeNull("the store has no retry delay to offer");
        thrown.InnerException.Should().BeSameAs(h.Clock.LastThrown, "the clock's exception is kept for diagnosis");
        thrown.Message.Should().Be(
            "The time provider failed to supply the mutation's receipt time. The mutation was not applied.",
            "the message is a claim about the call, and it holds because the clock is read before any change");
        h.Clock.Reads.Should().Be(1, "the call reached the clock, and read it once");
        await h.ShouldHaveHadNoEffectAsync();
    }

    // ---------------------------------------------------------- a retry after the clock recovers

    [Fact]
    public async Task Generate_RetriedUnderTheSameOperationIdAfterTheClockRecovers_TakesEffect_AndRecordsItsOutcome()
    {
        using var h = await Harness.CreateAsync(Mutation.Generate);
        h.Clock.Fault = () => new ClockFailureException();
        var failed = () => h.RunAsync(h.Store);
        await failed.Should().ThrowExactlyAsync<KeyStoreException>();
        h.Clock.Fault = null;
        var restarted = h.Restart();

        var retry = await restarted.GenerateAsync(h.GenerateRequest);

        retry.Replayed.Should().BeFalse("the failed call recorded nothing, so the retry is a fresh attempt");
        h.Generator.GenerateCalls.Should().Be(1, "only the retry ran the generator");
        (await restarted.GetInfoAsync(Alias, retry.Info.InstanceId)).Should().NotBeNull("the retry stored the key");
        var receipt = (await restarted.GetMutationOutcomeAsync(KeyMutationKind.Generate, h.OperationId))
            .Should().BeOfType<KeyGeneratedOutcome>().Subject;
        receipt.Info.InstanceId.Should().Be(retry.Info.InstanceId);
        receipt.RecordedAt.Should().Be(ScriptedClock.FixedTime, "the retry read the recovered clock");

        var replay = await restarted.GenerateAsync(h.GenerateRequest);

        replay.Replayed.Should().BeTrue("the retry recorded its outcome");
        replay.Info.InstanceId.Should().Be(retry.Info.InstanceId);
    }

    [Fact]
    public async Task Import_RetriedWithTheSameMaterialAfterTheClockRecovers_TakesEffect_AndRecordsItsOutcome()
    {
        using var h = await Harness.CreateAsync(Mutation.Import);
        h.Clock.Fault = () => new ClockFailureException();
        var failed = () => h.RunAsync(h.Store);
        await failed.Should().ThrowExactlyAsync<KeyStoreException>();
        h.Material!.IsConsumed.Should().BeFalse("the failed call left the material unread, so the caller can retry with it");
        h.Clock.Fault = null;
        var restarted = h.Restart();

        var retry = await restarted.ImportAsync(h.ImportRequest!);

        retry.Replayed.Should().BeFalse("the failed call recorded nothing, so the retry is a fresh attempt");
        h.Material.IsConsumed.Should().BeTrue("the retry accepted the same material object");
        h.Material.ReadCount.Should().Be(1, "only the retry read the material");
        (await restarted.GetInfoAsync(Alias, retry.Info.InstanceId))!.PublicKey
            .Should().Equal(h.Source!.PublicKey, "the stored key is the one the material carried");
        var receipt = (await restarted.GetMutationOutcomeAsync(KeyMutationKind.Import, h.OperationId))
            .Should().BeOfType<KeyImportedOutcome>().Subject;
        receipt.Info.InstanceId.Should().Be(retry.Info.InstanceId);
        receipt.RecordedAt.Should().Be(ScriptedClock.FixedTime, "the retry read the recovered clock");

        // The retry spent the material, so the caller re-sends the same key; the request is the
        // same in every field the store fingerprints.
        using var resent = TransferableKeyMaterial.FromKeyPair(h.Source);
        var replay = await restarted.ImportAsync(new KeyImportRequest(h.OperationId, Alias, resent));

        replay.Replayed.Should().BeTrue("the retry recorded its outcome");
        replay.Info.InstanceId.Should().Be(retry.Info.InstanceId);
    }

    [Fact]
    public async Task Delete_RetriedUnderTheSameOperationIdAfterTheClockRecovers_DeletesTheKey_AndRecordsItsOutcome()
    {
        using var h = await Harness.CreateAsync(Mutation.Delete);
        h.Clock.Fault = () => new ClockFailureException();
        var failed = () => h.RunAsync(h.Store);
        await failed.Should().ThrowExactlyAsync<KeyStoreException>();
        h.Clock.Fault = null;
        var restarted = h.Restart();

        var retry = await restarted.DeleteAsync(h.DeleteRequest!);

        retry.Should().Be(new KeyDeleteResult(Deleted: true, Replayed: false),
            "the failed call deleted and recorded nothing, so the retry is a fresh attempt that deletes the key");
        CapableStoreTestSupport.ShouldBeWiped(h.StoredPair!, "the retry destroyed the key material");
        (await restarted.GetInfoAsync(Alias, h.TargetInstance)).Should().BeNull("the key is gone");
        var receipt = (await restarted.GetMutationOutcomeAsync(KeyMutationKind.Delete, h.OperationId))
            .Should().BeOfType<KeyDeletionOutcome>().Subject;
        receipt.Deleted.Should().BeTrue();
        receipt.InstanceId.Should().Be(h.TargetInstance);
        receipt.RecordedAt.Should().Be(ScriptedClock.FixedTime, "the retry read the recovered clock");

        var replay = await restarted.DeleteAsync(h.DeleteRequest!);

        replay.Should().Be(new KeyDeleteResult(Deleted: true, Replayed: true),
            "the replay reports the recorded outcome, not 'nothing to delete'");
    }

    // ---------------------------------------------------------- when the clock is read

    [Theory]
    [MemberData(nameof(AllMutations))]
    public async Task ASuccessfulMutation_ReadsTheClockExactlyOnce_BeforeItChangesAnything(Mutation mutation)
    {
        // Adversarial round 1, F1: a second read after the change would bring the #114 defect
        // back, because a clock that fails only then would leave an effect with no receipt.
        using var h = await Harness.CreateAsync(mutation);
        h.Clock.FailFromRead = 2;

        // Adversarial round 4, F3: what the backend and the material look like at the moment of
        // the read, so the test checks "before it changes anything" and not only the outcome.
        bool? nothingChangedYet = null;
        h.Clock.OnRead = () => nothingChangedYet ??= mutation switch
        {
            Mutation.Generate => h.Generator.GenerateCalls == 0 && h.Backend.Keys.Count == 0,
            Mutation.Import => !h.Material!.IsConsumed && h.Material.ReadCount == 0 && h.Backend.Keys.Count == 0,
            _ => h.Backend.Keys.ContainsKey((Namespace, Alias))
                && !h.Backend.Ledger.ContainsKey((Namespace, KeyMutationKind.Delete, h.OperationId.Value))
                && IsUnwiped(h.StoredPair!),
        };

        await h.RunAsync(h.Store);

        nothingChangedYet.Should().BeTrue("the clock was read before the mutation changed anything");
        h.Clock.Reads.Should().Be(1, "the mutation reads the clock once, and a later read would fail");
        var receipt = await h.Restart().GetMutationOutcomeAsync(h.Kind, h.OperationId);
        receipt.Should().NotBeNull("the mutation took effect and recorded its outcome");
        receipt!.RecordedAt.Should().Be(ScriptedClock.FixedTime, "the receipt carries the one read the clock gave");
        switch (mutation)
        {
            case Mutation.Generate:
                h.Backend.Keys.Should().ContainKey((Namespace, Alias), "the key was generated and stored");
                break;
            case Mutation.Import:
                h.Material!.IsConsumed.Should().BeTrue("the material was accepted");
                h.Backend.Keys.Should().ContainKey((Namespace, Alias), "the key was imported and stored");
                break;
            case Mutation.Delete:
                h.Backend.Keys.Should().NotContainKey((Namespace, Alias), "the key was deleted");
                CapableStoreTestSupport.ShouldBeWiped(h.StoredPair!, "the delete destroyed the key material");
                break;
        }
    }

    [Theory]
    [MemberData(nameof(AllMutations))]
    public async Task AReplay_IsAnsweredWithoutReadingTheClock_EvenWhenCancelled(Mutation mutation)
    {
        // Adversarial round 1, F2: the clock is read after the replay lookup, so a recorded
        // outcome is answered even while the clock fails.
        using var h = await Harness.CreateAsync(mutation);
        await h.RunAsync(h.Store);
        h.Clock.Fault = () => new ClockFailureException();

        // PR #123 review: a recognized replay is answered even with a cancelled token (FR-7b
        // rule 6), because the replay lookup comes before both token checks.
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        bool replayed;
        switch (mutation)
        {
            case Mutation.Import:
                // The first call spent the material, so the caller re-sends the same key.
                using (var resent = TransferableKeyMaterial.FromKeyPair(h.Source!))
                {
                    replayed = (await h.Store.ImportAsync(new KeyImportRequest(h.OperationId, Alias, resent), cts.Token)).Replayed;
                    resent.ReadCount.Should().Be(0, "a replay destroys the material without reading it");
                }

                break;
            case Mutation.Generate:
                replayed = (await h.Store.GenerateAsync(h.GenerateRequest, cts.Token)).Replayed;
                break;
            default:
                replayed = (await h.Store.DeleteAsync(h.DeleteRequest!, cts.Token)).Replayed;
                break;
        }

        replayed.Should().BeTrue("the recorded outcome is answered");
        h.Clock.Reads.Should().Be(1, "only the first call read the clock; the replay did not");
    }

    [Theory]
    [MemberData(nameof(AllMutations))]
    public async Task AnAlreadyCancelledToken_IsReportedBeforeTheClockIsRead(Mutation mutation)
    {
        // Adversarial round 1, F2: the token is checked before the clock is read, so a cancelled
        // call neither consults the clock nor reports the clock's failure in place of its own.
        using var h = await Harness.CreateAsync(mutation);
        h.Clock.Fault = () => new ClockFailureException();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => h.RunAsync(h.Store, cts.Token);

        await act.Should().ThrowExactlyAsync<OperationCanceledException>("the caller cancelled before anything happened");
        h.Clock.Reads.Should().Be(0, "a cancelled call does not read the clock");
        await h.ShouldHaveHadNoEffectAsync();
    }

    [Theory]
    [InlineData(Mutation.Generate)]
    [InlineData(Mutation.Import)]
    public async Task AnAliasThatExists_IsReportedBeforeTheClockIsRead(Mutation mutation)
    {
        // Adversarial round 1, F2: the duplicate-alias check comes before the clock read, so the
        // caller's own fault is reported, and a failing clock is not consulted.
        using var h = await Harness.CreateAsync(mutation);
        using (var seeder = CapableStoreTestSupport.NewStore(h.Backend, Namespace))
            await seeder.SeedAsync(Alias, KeyType.Ed25519);
        h.Clock.Fault = () => new ClockFailureException();

        var act = () => h.RunAsync(h.Store);

        await act.Should().ThrowExactlyAsync<InvalidOperationException>("the alias already exists");
        h.Clock.Reads.Should().Be(0, "the duplicate alias is reported before the clock is read");
        h.Generator.Returned.Should().BeEmpty("the generator was not run");
        if (h.Material is not null)
            h.Material.IsConsumed.Should().BeFalse("the material was not accepted");
    }

    // ---------------------------------------------------------- what passes through

    /// <summary>Which token the clock's cancellation carries.</summary>
    public enum CarriedToken
    {
        TheCallers,
        None,
        AnotherCancelledToken,
    }

    public static TheoryData<Mutation, CarriedToken> AllMutationsAndCarriedTokens()
    {
        var data = new TheoryData<Mutation, CarriedToken>();
        foreach (var mutation in Enum.GetValues<Mutation>())
        {
            foreach (var carried in Enum.GetValues<CarriedToken>())
                data.Add(mutation, carried);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(AllMutationsAndCarriedTokens))]
    public async Task ACancellationTheCallerRequested_PassesThrough_AndTheMutationHasNoEffect(
        Mutation mutation, CarriedToken carried)
    {
        // Adversarial round 2, T1: what decides is whether the caller's token is cancelled, not
        // which token the exception carries.
        using var h = await Harness.CreateAsync(mutation);
        using var cts = new CancellationTokenSource();
        h.Clock.Fault = () =>
        {
            cts.Cancel();
            return carried switch
            {
                CarriedToken.TheCallers => new OperationCanceledException(cts.Token),
                CarriedToken.None => new OperationCanceledException("the clock's tokenless cancellation"),
                _ => new OperationCanceledException(new CancellationToken(canceled: true)),
            };
        };

        var act = () => h.RunAsync(h.Store, cts.Token);

        (await act.Should().ThrowExactlyAsync<OperationCanceledException>(
                "the caller's token was cancelled, and nothing has changed when the clock is read"))
            .Which.Should().BeSameAs(h.Clock.LastThrown);
        await h.ShouldHaveHadNoEffectAsync();
    }

    [Theory]
    [MemberData(nameof(AllMutations))]
    public async Task ATokenCancelledWhileTheClockRuns_IsHonoredWhenTheClockReturns_AndTheMutationHasNoEffect(
        Mutation mutation)
    {
        // PR #123 review, P1: the clock is injected and can be slow. A token the caller cancels
        // while it runs is honored once it returns, before the generator runs, the material is
        // accepted or the key is removed (FR-7b rule 6). Before the fix the mutation went ahead
        // and recorded a success receipt.
        using var h = await Harness.CreateAsync(mutation);
        using var cts = new CancellationTokenSource();
        h.Clock.OnRead = cts.Cancel;

        var act = () => h.RunAsync(h.Store, cts.Token);

        (await act.Should().ThrowExactlyAsync<OperationCanceledException>(
                "the caller cancelled before anything changed"))
            .Which.CancellationToken.Should().Be(cts.Token, "the cancellation is the caller's");
        h.Clock.Reads.Should().Be(1, "the call read the clock, and the caller cancelled while it ran");
        await h.ShouldHaveHadNoEffectAsync();
    }

    public static TheoryData<Mutation, string> AllMutationsAndDisposalWithCancellation()
    {
        var data = new TheoryData<Mutation, string>();
        foreach (var mutation in Enum.GetValues<Mutation>())
        {
            data.Add(mutation, "store");
            data.Add(mutation, "backend");
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(AllMutationsAndDisposalWithCancellation))]
    public async Task AClockThatDisposesAndCancelsAndReturns_GetsDisposal_ReportedBeforeTheCancellation(
        Mutation mutation, string disposed)
    {
        // PR #123 review, P1: after the clock returns, the store checks store disposal, backend
        // disposal and the token, in the order every entry point uses.
        using var h = await Harness.CreateAsync(mutation);
        using var cts = new CancellationTokenSource();
        h.Clock.OnRead = () =>
        {
            cts.Cancel();
            if (disposed == "store")
                h.Store.Dispose();
            else
                h.Backend.Dispose();
        };

        var act = () => h.RunAsync(h.Store, cts.Token);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>(
            $"the {disposed} was disposed, and disposal is reported before cancellation");
        await h.ShouldHaveHadNoEffectAsync();
    }

    [Theory]
    [MemberData(nameof(AllMutationsAndDisposalWithCancellation))]
    public async Task AClockThatDisposesAndCancelsAndThrowsTheCancellation_PassesItThrough(
        Mutation mutation, string disposed)
    {
        // Post-fix adversarial pass, F1: the cancellation filter runs before the disposal one, so
        // a clock that disposes, cancels and throws the caller's cancellation gets it back. The
        // mutation itself changes nothing either way.
        using var h = await Harness.CreateAsync(mutation);
        using var cts = new CancellationTokenSource();
        h.Clock.Fault = () =>
        {
            if (disposed == "store")
                h.Store.Dispose();
            else
                h.Backend.Dispose();
            cts.Cancel();
            return new OperationCanceledException(cts.Token);
        };

        var act = () => h.RunAsync(h.Store, cts.Token);

        (await act.Should().ThrowExactlyAsync<OperationCanceledException>(
                "the caller's token is cancelled when the store's filters see the clock's cancellation"))
            .Which.Should().BeSameAs(h.Clock.LastThrown);
        await h.ShouldHaveHadNoEffectAsync();
    }

    [Theory]
    [MemberData(nameof(AllMutations))]
    public async Task AConflictingRequestWithACancelledToken_GetsTheConflict_WithoutReadingTheClock(Mutation mutation)
    {
        // Post-fix adversarial pass, F2: the replay lookup, and with it a conflict, comes before
        // both token checks, so a conflict is reported even with a cancelled token.
        using var h = await Harness.CreateAsync(mutation);
        await h.RunAsync(h.Store);
        h.Clock.Fault = () => new ClockFailureException();
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        using var otherKey = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var otherMaterial = TransferableKeyMaterial.FromKeyPair(otherKey);

        Func<Task> act = mutation switch
        {
            Mutation.Generate => () => h.Store.GenerateAsync(
                new KeyGenerateRequest(h.OperationId, "other", KeyType.Ed25519), cts.Token),
            Mutation.Import => () => h.Store.ImportAsync(
                new KeyImportRequest(h.OperationId, "other", otherMaterial), cts.Token),
            _ => () => h.Store.DeleteAsync(
                new KeyDeleteRequest(h.OperationId, "other", h.TargetInstance), cts.Token),
        };

        (await act.Should().ThrowExactlyAsync<KeyStoreException>("the operation id was used for a different request"))
            .Which.Error.Should().Be(KeyStoreError.IdempotencyConflict);
        h.Clock.Reads.Should().Be(1, "only the first call read the clock");
        otherMaterial.IsConsumed.Should().BeFalse("a conflicting request's material is left with the caller");
    }

    [Theory]
    [InlineData(Mutation.Generate)]
    [InlineData(Mutation.Import)]
    public async Task AnAliasThatExistsWithACancelledToken_GetsTheCancellation_WithoutReadingTheClock(Mutation mutation)
    {
        // Post-fix adversarial pass, F3: the token check comes before the duplicate-alias check.
        using var h = await Harness.CreateAsync(mutation);
        using (var seeder = CapableStoreTestSupport.NewStore(h.Backend, Namespace))
            await seeder.SeedAsync(Alias, KeyType.Ed25519);
        h.Clock.Fault = () => new ClockFailureException();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => h.RunAsync(h.Store, cts.Token);

        await act.Should().ThrowExactlyAsync<OperationCanceledException>("the token is checked before the alias");
        h.Clock.Reads.Should().Be(0, "a cancelled call does not read the clock");
        h.Generator.Returned.Should().BeEmpty("the generator was not run");
        if (h.Material is not null)
            h.Material.IsConsumed.Should().BeFalse("the material was not accepted");
    }

    [Theory]
    [MemberData(nameof(AllMutations))]
    public async Task EachReceipt_RecordsTheClockReadOfItsOwnCall(Mutation mutation)
    {
        // Adversarial rounds 2 (T4) and 3 (F7): two mutations of one kind on one store, with a
        // moving clock, each record their own reading, so no mutation reuses an earlier reading.
        using var h = await Harness.CreateAsync(mutation);
        var first = CapableStoreTestSupport.NewOperationId();
        var second = CapableStoreTestSupport.NewOperationId();
        using var firstKey = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        using var secondKey = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var instances = new Dictionary<string, KeyInstanceId>();
        if (mutation == Mutation.Delete)
        {
            // Seeded through a store with its own clock, so the clock under test is not read.
            using var seeder = CapableStoreTestSupport.NewStore(h.Backend, Namespace);
            instances["first"] = (await seeder.SeedAsync("first", KeyType.Ed25519)).InstanceId;
            instances["second"] = (await seeder.SeedAsync("second", KeyType.Ed25519)).InstanceId;
        }

        h.Clock.Step = TimeSpan.FromMinutes(1);
        foreach (var (operationId, alias, key) in new[] { (first, "first", firstKey), (second, "second", secondKey) })
        {
            switch (mutation)
            {
                case Mutation.Generate:
                    await h.Store.GenerateAsync(new KeyGenerateRequest(operationId, alias, KeyType.Ed25519));
                    break;
                case Mutation.Import:
                    using (var material = TransferableKeyMaterial.FromKeyPair(key))
                        await h.Store.ImportAsync(new KeyImportRequest(operationId, alias, material));
                    break;
                case Mutation.Delete:
                    await h.Store.DeleteAsync(new KeyDeleteRequest(operationId, alias, instances[alias]));
                    break;
            }
        }

        h.Clock.Reads.Should().Be(2, "each call read the clock");
        (await h.Store.GetMutationOutcomeAsync(h.Kind, first))!.RecordedAt
            .Should().Be(ScriptedClock.FixedTime);
        (await h.Store.GetMutationOutcomeAsync(h.Kind, second))!.RecordedAt
            .Should().Be(ScriptedClock.FixedTime + TimeSpan.FromMinutes(1), "the second call recorded its own reading");
    }

    [Theory]
    [MemberData(nameof(AllMutationsAndDisposalTargets))]
    public async Task AClockThatDisposesTheStoreOrBackend_AndThrowsObjectDisposed_PassesThrough_AndTheMutationHasNoEffect(
        Mutation mutation, string disposed)
    {
        // For (Delete, "backend") the backend's own Dispose has already wiped and dropped every key,
        // so that row pins the classification, the empty ledger, and that the call put no key
        // back into the disposed backend. It also passes against the code before #114, which
        // could not put the key back either.
        using var h = await Harness.CreateAsync(mutation);
        h.Clock.Fault = () =>
        {
            if (disposed == "store")
                h.Store.Dispose();
            else
                h.Backend.Dispose();
            return new ObjectDisposedException(disposed);
        };

        var act = () => h.RunAsync(h.Store);

        (await act.Should().ThrowExactlyAsync<ObjectDisposedException>(
                $"the {disposed} is disposed, which is what the store would report itself"))
            .Which.Should().BeSameAs(h.Clock.LastThrown);
        await h.ShouldHaveHadNoEffectAsync();
    }

    // ---------------------------------------------------------- what is Unavailable

    [Theory]
    [MemberData(nameof(AllMutationsAndWrappedFaults))]
    public async Task AnyOtherClockFailure_IsUnavailable_WithTheClocksExceptionInside_AndTheMutationHasNoEffect(
        Mutation mutation, WrappedFault fault)
    {
        using var h = await Harness.CreateAsync(mutation);

        // A live token of the caller's own, so only the caller's token can decide the claim.
        using var callerCts = new CancellationTokenSource();
        h.Clock.Fault = fault switch
        {
            WrappedFault.FabricatedCancellation => () => new OperationCanceledException("the clock's own cancellation"),
            WrappedFault.CancellationCarryingTheCallersLiveToken => () => new OperationCanceledException(callerCts.Token),
            WrappedFault.ItsOwnDisposal => () => new ObjectDisposedException(nameof(ScriptedClock)),
            WrappedFault.IdempotencyConflict => () =>
                new KeyStoreException(KeyStoreError.IdempotencyConflict, "the clock's own conflict"),
            WrappedFault.Throttled => () =>
                new KeyStoreException(KeyStoreError.Throttled, "the time service is throttled", TimeSpan.FromSeconds(5), null),
            WrappedFault.ReentersTheStore => () =>
            {
                h.Store.GetMutationOutcomeAsync(h.Kind, h.OperationId).GetAwaiter().GetResult();
                return new InvalidOperationException("Not reached: the store refuses the re-entry.");
            },
            WrappedFault.CancellationOfAnotherToken => () =>
                new OperationCanceledException(new CancellationToken(canceled: true)),

            // Adversarial round 3, F4 and F5: only an OperationCanceledException or an
            // ObjectDisposedException can pass through, so a cancelled token or a disposed store
            // or backend does not let any other exception escape raw or turn it into either.
            WrappedFault.FailureAfterCancellingTheCaller => () =>
            {
                callerCts.Cancel();
                return new TimeoutException("the time service timed out");
            },
            WrappedFault.FailureAfterDisposingTheStore => () =>
            {
                h.Store.Dispose();
                return new TimeoutException("the time service timed out");
            },
            WrappedFault.FailureAfterDisposingTheBackend => () =>
            {
                h.Backend.Dispose();
                return new TimeoutException("the time service timed out");
            },

            // Adversarial round 4, F4: exception filters check the pass-through conditions. With
            // this clock the throw and the finally that cancels or disposes are in one method with
            // no catch between them, so the filters run before that finally and see neither.
            WrappedFault.CancellationOnlyInFinally => () =>
            {
                h.Clock.Finally = callerCts.Cancel;
                return new OperationCanceledException(callerCts.Token);
            },
            WrappedFault.DisposalOnlyInFinally => () =>
            {
                h.Clock.Finally = h.Store.Dispose;
                return new ObjectDisposedException(nameof(ScriptedClock));
            },

            // Adversarial round 5, F2 and F3: no argument mapping, and no "already Unavailable"
            // shortcut that would keep the clock's own retry hint.
            WrappedFault.ArgumentFaultNamingTheRequest => () =>
                new ArgumentOutOfRangeException("request", "the clock's own argument fault"),
            WrappedFault.NullArgumentNamingTheRequest => () => new ArgumentNullException("request"),
            WrappedFault.UnavailableWithARetryHint => () =>
                new KeyStoreException(KeyStoreError.Unavailable, "the time service is down", TimeSpan.FromSeconds(5), null),
            _ => throw new ArgumentOutOfRangeException(nameof(fault)),
        };

        var act = () => h.RunAsync(h.Store, callerCts.Token);

        var thrown = (await act.Should().ThrowExactlyAsync<KeyStoreException>(
            "the store wraps what the clock throws, and is not bound by the clock's own classification")).Which;
        thrown.Error.Should().Be(KeyStoreError.Unavailable);
        thrown.RetryAfter.Should().BeNull("a retry hint from the clock describes the clock, not this store");
        if (fault == WrappedFault.ReentersTheStore)
        {
            thrown.InnerException.Should().BeOfType<InvalidOperationException>(
                    "the store refused the clock's call back into it")
                .Which.Message.Should().Contain("re-entered");
        }
        else
        {
            thrown.InnerException.Should().BeSameAs(h.Clock.LastThrown, "the clock's exception is kept for diagnosis");
        }

        // Adversarial round 7: the two finally rows are tripwires only if their finally ran.
        if (fault == WrappedFault.CancellationOnlyInFinally)
            callerCts.IsCancellationRequested.Should().BeTrue("the clock's finally cancelled the caller's token");
        if (fault == WrappedFault.DisposalOnlyInFinally)
            await h.Store.Invoking(s => s.GetCapabilitiesAsync()).Should()
                .ThrowExactlyAsync<ObjectDisposedException>("the clock's finally disposed the store");

        await h.ShouldHaveHadNoEffectAsync();
    }

    // ---------------------------------------------------------- a clock that disposes and returns

    [Theory]
    [InlineData("store")]
    [InlineData("backend")]
    public async Task ADeleteWhoseClockDisposesTheStoreOrBackend_AndReturns_GetsDisposal_AndRecordsNothing(string disposed)
    {
        // The clock is injected code under the backend lock, and the operation scope does not
        // refuse Dispose. The store re-checks disposal right after reading the clock, before it
        // removes anything. (GeneratorOwnershipTests covers the same clock on generate and import.)
        using var h = await Harness.CreateAsync(Mutation.Delete);
        h.Clock.OnRead = disposed == "store" ? h.Store.Dispose : h.Backend.Dispose;

        var act = () => h.RunAsync(h.Store);

        await act.Should().ThrowExactlyAsync<ObjectDisposedException>(
            $"the {disposed} was disposed by the clock, and the store re-checks disposal right after reading it");
        h.Clock.Reads.Should().Be(1, "the call reached the clock, so the disposal happened inside it");
        await h.ShouldHaveHadNoEffectAsync();
    }

    // ---------------------------------------------------------- helpers

    private static bool IsUnwiped(KeyPair pair)
    {
        try
        {
            _ = pair.PublicKey;
            return true;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
    }

    /// <summary>
    /// A backend, a store over it whose clock and generator the test controls, and one request
    /// for the chosen mutation, built once so every call sends the same request.
    /// </summary>
    private sealed class Harness : IDisposable
    {
        private CapableInMemoryKeyStore? _restarted;

        private Harness(Mutation mutation)
        {
            Mutation = mutation;
            Store = NewStore();
            GenerateRequest = new KeyGenerateRequest(OperationId, Alias, KeyType.Ed25519);
            if (mutation == Mutation.Import)
            {
                Source = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
                Material = TransferableKeyMaterial.FromKeyPair(Source);
                ImportRequest = new KeyImportRequest(OperationId, Alias, Material);
            }
        }

        internal Mutation Mutation { get; }

        internal KeyMutationKind Kind => Mutation switch
        {
            Mutation.Generate => KeyMutationKind.Generate,
            Mutation.Import => KeyMutationKind.Import,
            _ => KeyMutationKind.Delete,
        };

        internal InMemoryKeyStoreBackend Backend { get; } = new();

        internal RecordingKeyGenerator Generator { get; } = new();

        internal CopyRecorder Copies { get; } = new();

        internal ScriptedClock Clock { get; } = new();

        internal CapableInMemoryKeyStore Store { get; }

        internal KeyOperationId OperationId { get; } = CapableStoreTestSupport.NewOperationId();

        internal KeyGenerateRequest GenerateRequest { get; }

        /// <summary>Import only: the key the material carries.</summary>
        internal KeyPair? Source { get; }

        /// <summary>Import only: the caller's material, the same object on every call.</summary>
        internal TransferableKeyMaterial? Material { get; }

        internal KeyImportRequest? ImportRequest { get; }

        /// <summary>Delete only: the instance the request addresses.</summary>
        internal KeyInstanceId TargetInstance { get; private set; }

        /// <summary>Delete only: the pair the backend held before any call.</summary>
        internal KeyPair? StoredPair { get; private set; }

        internal KeyDeleteRequest? DeleteRequest { get; private set; }

        internal static async Task<Harness> CreateAsync(Mutation mutation)
        {
            var h = new Harness(mutation);
            if (mutation == Mutation.Delete)
            {
                // Seeded through another store, so the generator and copy recorder of the store
                // under test see nothing, and the clock is not read.
                using var seeder = CapableStoreTestSupport.NewStore(h.Backend, Namespace);
                (_, h.TargetInstance) = await seeder.SeedAsync(Alias, KeyType.Ed25519);
                h.StoredPair = h.Backend.Keys[(Namespace, Alias)].KeyPair;
                h.DeleteRequest = new KeyDeleteRequest(h.OperationId, Alias, h.TargetInstance);
            }

            return h;
        }

        /// <summary>
        /// A second store over the same backend, with the same clock, generator and copy
        /// recorder: a restart of the store under test.
        /// </summary>
        internal CapableInMemoryKeyStore Restart() => _restarted ??= NewStore();

        internal Task RunAsync(CapableInMemoryKeyStore store, CancellationToken ct = default) => Mutation switch
        {
            Mutation.Generate => store.GenerateAsync(GenerateRequest, ct),
            Mutation.Import => store.ImportAsync(ImportRequest!, ct),
            _ => store.DeleteAsync(DeleteRequest!, ct),
        };

        /// <summary>
        /// Asserts the failed call changed nothing and recorded nothing. A disposed backend has
        /// already wiped and dropped every key, so only what the call itself could have done is
        /// checked then.
        /// </summary>
        internal async Task ShouldHaveHadNoEffectAsync()
        {
            switch (Mutation)
            {
                case Mutation.Generate:
                    Generator.GenerateCalls.Should().Be(0, "the clock is read before the generator runs");
                    Copies.Copies.Should().BeEmpty("no key was generated, so the store made no copy");
                    Backend.Keys.Should().BeEmpty("nothing was stored");
                    break;

                case Mutation.Import:
                    Material!.IsConsumed.Should().BeFalse(
                        "the clock is read before acceptance, so the material is still the caller's");
                    Material.ReadCount.Should().Be(0, "the store never read the material");
                    Generator.Returned.Should().BeEmpty("no pair was derived from the material");
                    Copies.Copies.Should().BeEmpty("no pair was derived, so the store made no copy");
                    Backend.Keys.Should().BeEmpty("nothing was stored");
                    break;

                case Mutation.Delete when !Backend.Disposed:
                    Backend.Keys.Should().ContainKey((Namespace, Alias))
                        .WhoseValue.KeyPair.Should().BeSameAs(StoredPair, "the key is still stored");
                    StoredPair!.Invoking(p => p.PublicKey).Should().NotThrow("the stored key was not wiped");
                    break;

                case Mutation.Delete:
                    // Adversarial round 2, T2: the disposed backend wiped every key. Nothing the
                    // failed call did may put the key back, or leave it unwiped.
                    Backend.Keys.Should().BeEmpty("a disposed backend holds no key");
                    CapableStoreTestSupport.ShouldBeWiped(StoredPair!, "the backend's disposal wiped the key");
                    break;
            }

            Backend.Ledger.Should().NotContainKey(
                (Namespace, Kind, OperationId.Value), "the failed call recorded no receipt");

            if (Backend.Disposed)
                return;

            var observer = Restart();
            (await observer.GetMutationOutcomeAsync(Kind, OperationId))
                .Should().BeNull("a store over the same backend finds no receipt");

            if (Mutation == Mutation.Delete)
            {
                (await observer.GetInfoAsync(Alias, TargetInstance))
                    .Should().NotBeNull("the key is still stored under its instance id");
                var signature = await observer.SignAsync(
                    new KeySignRequest(Alias, TargetInstance, KeyStoreAlgorithms.Ed25519, Payload));
                CapableStoreTestSupport.CryptoProvider
                    .Verify(KeyType.Ed25519, StoredPair!.PublicKey, Payload, signature)
                    .Should().BeTrue("the stored key still signs");
            }
        }

        public void Dispose()
        {
            _restarted?.Dispose();
            Store.Dispose();
            Material?.Dispose();
            Source?.Dispose();
            Backend.Dispose();
        }

        private CapableInMemoryKeyStore NewStore() =>
            new(Backend, new KeyStoreNamespaceId(Namespace), Generator, CapableStoreTestSupport.CryptoProvider,
                bbsProvider: null, timeProvider: Clock)
            {
                OwnedCopyCreated = Copies.Record,
            };
    }

    /// <summary>
    /// Returns <see cref="FixedTime"/>. Runs <see cref="OnRead"/> first on every read, and while
    /// <see cref="Fault"/> is set, runs it and throws the exception it returns instead. From read
    /// number <see cref="FailFromRead"/> on, when set, it throws a <see cref="ClockFailureException"/>.
    /// </summary>
    private sealed class ScriptedClock : TimeProvider
    {
        internal static readonly DateTimeOffset FixedTime = new(2031, 2, 3, 4, 5, 6, TimeSpan.Zero);

        internal Action? OnRead { get; set; }

        internal Func<Exception>? Fault { get; set; }

        /// <summary>The first read, counting from 1, that fails; <c>null</c> for none.</summary>
        internal int? FailFromRead { get; set; }

        /// <summary>How far the clock moves between successful reads; zero by default.</summary>
        internal TimeSpan Step { get; set; }

        /// <summary>Run in the clock's own <c>finally</c> block on every read, when set.</summary>
        internal Action? Finally { get; set; }

        private int _successfulReads;

        /// <summary>The exception the last faulting read threw.</summary>
        internal Exception? LastThrown { get; private set; }

        internal int Reads { get; private set; }

        public override DateTimeOffset GetUtcNow()
        {
            try
            {
                Reads++;
                OnRead?.Invoke();
                if (Fault is { } fault)
                {
                    var thrown = fault();
                    LastThrown = thrown;
                    throw thrown;
                }

                if (FailFromRead is { } first && Reads >= first)
                {
                    LastThrown = new ClockFailureException();
                    throw LastThrown;
                }

                return FixedTime + (Step * _successfulReads++);
            }
            finally
            {
                // This clock has no catch, so a thrown exception reaches the store's filters
                // before this runs.
                Finally?.Invoke();
            }
        }
    }

    /// <summary>The marker a failing clock throws.</summary>
    private sealed class ClockFailureException() : Exception("The test clock is unavailable.");
}
