using FluentAssertions;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #141, NFR-3: the four holder-state reference types accept exactly the minted form, through the
/// constructor and through a <c>with</c> expression, and never repeat the caller's text. Needs no native library.
/// </summary>
public sealed class BbsHolderStateReferenceTests
{
    private const string Hex = "0123456789abcdef0123456789abcdef";

    public static TheoryData<string, Func<string, object>, Func<object, string, object>> Kinds => new()
    {
        { "hbs-", value => new BbsHolderBindingSecretReference(value), (r, v) => (BbsHolderBindingSecretReference)r with { Value = v } },
        { "hbi-", value => new BbsHolderBindingIssuanceReference(value), (r, v) => (BbsHolderBindingIssuanceReference)r with { Value = v } },
        { "pns-", value => new BbsPseudonymSecretReference(value), (r, v) => (BbsPseudonymSecretReference)r with { Value = v } },
        { "pni-", value => new BbsPseudonymIssuanceReference(value), (r, v) => (BbsPseudonymIssuanceReference)r with { Value = v } },
    };

    [Theory]
    [MemberData(nameof(Kinds))]
    public void OnlyTheMintedFormIsAccepted(string prefix, Func<string, object> create, Func<object, string, object> with)
    {
        var valid = create(prefix + Hex);
        valid.ToString().Should().Be(prefix + Hex);
        valid.Should().Be(create(prefix + Hex));
        valid.Should().NotBe(create(prefix + Hex[..^1] + "0"));

        FluentActions.Invoking(() => create(null!)).Should().Throw<ArgumentNullException>().WithParameterName("Value");
        var others = new[] { "hbs-", "hbi-", "pns-", "pni-" }.Where(other => other != prefix);
        var rejected = new List<string>
        {
            "", " ", prefix, prefix + Hex[..^1], prefix + Hex + "0", prefix + Hex.ToUpperInvariant(),
            prefix + Hex[..^1] + "g", prefix + Hex[..^1] + "\0", prefix + Hex[..^1] + "٠", " " + prefix + Hex[1..],
            prefix.ToUpperInvariant() + Hex, prefix[..^1] + "_" + Hex, Hex + "0000", new string('a', 4096),
            prefix + Hex[..^2] + "\ud800" + "a",
        };
        rejected.AddRange(others.Select(other => other + Hex));

        var messages = new HashSet<string>();
        foreach (var value in rejected)
        {
            var error = FluentActions.Invoking(() => create(value)).Should().Throw<ArgumentException>()
                .WithParameterName("Value").Which;
            error.Should().NotBeOfType<ArgumentNullException>();
            messages.Add(error.Message);
            FluentActions.Invoking(() => with(valid, value)).Should().Throw<ArgumentException>().WithParameterName("Value");
        }
        messages.Should().ContainSingle("the message names the expected form, never the caller's value");
        messages.Single().Should().Contain(prefix);
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public void ADefaultReferenceReadsAsEmpty(string prefix, Func<string, object> create, Func<object, string, object> with)
    {
        _ = with;
        var minted = create(prefix + Hex);
        var empty = Activator.CreateInstance(minted.GetType())!;
        empty.ToString().Should().BeEmpty();
        empty.Should().NotBe(minted);
    }
}

/// <summary>Issue #141: the reference store keeps the <see cref="IBbsHolderStateStore"/> contract.</summary>
public sealed class InMemoryBbsHolderStateStoreTests
{
    [Fact]
    public async Task ItCopiesOnCreateAndReturnsAFreshCopyOnEachRead()
    {
        using var store = new InMemoryBbsHolderStateStore();
        var record = new byte[] { 1, 2, 3 };
        await store.CreateAsync("a", record);
        record[0] = 9;

        var first = await store.ReadAsync("a");
        first.Should().Equal(1, 2, 3);
        first![1] = 0;
        (await store.ReadAsync("a")).Should().Equal(1, 2, 3);
        (await store.ReadAsync("b")).Should().BeNull();
        store.Count.Should().Be(1);
    }

    [Fact]
    public async Task ItNeverOverwritesAnId()
    {
        using var store = new InMemoryBbsHolderStateStore();
        await store.CreateAsync("a", new byte[] { 1 });
        await FluentActions.Awaiting(() => store.CreateAsync("a", new byte[] { 2 }))
            .Should().ThrowAsync<InvalidOperationException>();
        (await store.ReadAsync("a")).Should().Equal(1);
    }

    [Fact]
    public async Task DeleteAndDisposeWipeTheStoredRecords()
    {
        var store = new InMemoryBbsHolderStateStore();
        await store.CreateAsync("a", new byte[] { 1, 2 });
        await store.CreateAsync("b", new byte[] { 3, 4 });
        var records = (Dictionary<string, byte[]>)typeof(InMemoryBbsHolderStateStore)
            .GetField("_records", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(store)!;
        var a = records["a"];
        var b = records["b"];

        (await store.DeleteAsync("a")).Should().BeTrue();
        (await store.DeleteAsync("a")).Should().BeFalse();
        a.Should().OnlyContain(value => value == 0);
        store.Dispose();
        store.Dispose();
        b.Should().OnlyContain(value => value == 0);

        await FluentActions.Awaiting(() => store.CreateAsync("c", new byte[] { 1 })).Should().ThrowAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => store.ReadAsync("b")).Should().ThrowAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(() => store.DeleteAsync("b")).Should().ThrowAsync<ObjectDisposedException>();
        FluentActions.Invoking(() => store.Count).Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public void AnInterruptWhileCreateWaitsForTheLockNeitherDropsNorLeaksTheCopy()
    {
        // FR-18 rule 6: Monitor.Enter throws ThreadInterruptedException before taking a contended lock, which would
        // drop the pinned copy unwiped. Another thread holds the store's lock while this one is interrupted.
        using var store = new InMemoryBbsHolderStateStore();
        var gate = typeof(InMemoryBbsHolderStateStore)
            .GetField("_gate", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(store)!;
        using var holding = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var holder = new Thread(() =>
        {
            lock (gate)
            {
                holding.Set();
                release.Wait();
            }
        });
        holder.Start();
        holding.Wait();
        Exception? seen = null;
        var interruptStillPending = false;
        var creator = new Thread(() =>
        {
            try
            {
                store.CreateAsync("a", new byte[] { 1, 2, 3 }).GetAwaiter().GetResult();
                Thread.Sleep(0);
            }
            catch (ThreadInterruptedException)
            {
                interruptStillPending = seen is null;
            }
            catch (Exception error)
            {
                seen = error;
            }
        });
        creator.Start();
        SpinWait.SpinUntil(() => (creator.ThreadState & ThreadState.WaitSleepJoin) != 0, TimeSpan.FromSeconds(5));
        creator.Interrupt();
        Thread.Sleep(50);
        release.Set();
        holder.Join();
        creator.Join();

        seen.Should().BeNull();
        interruptStillPending.Should().BeTrue("the interrupt is re-raised after the record is stored");
        store.Count.Should().Be(1, "the interrupt did not skip the add");
    }

    [Fact]
    public async Task ItHonorsCancellationAndRefusesANullId()
    {
        using var store = new InMemoryBbsHolderStateStore();
        var cancelled = new CancellationToken(canceled: true);
        await FluentActions.Awaiting(() => store.CreateAsync("a", new byte[] { 1 }, cancelled))
            .Should().ThrowAsync<OperationCanceledException>();
        store.Count.Should().Be(0);
        await FluentActions.Awaiting(() => store.ReadAsync("a", cancelled)).Should().ThrowAsync<OperationCanceledException>();
        await FluentActions.Awaiting(() => store.DeleteAsync("a", cancelled)).Should().ThrowAsync<OperationCanceledException>();

        await FluentActions.Awaiting(() => store.CreateAsync(null!, new byte[] { 1 }))
            .Should().ThrowAsync<ArgumentNullException>().WithParameterName("id");
        await FluentActions.Awaiting(() => store.ReadAsync(null!)).Should().ThrowAsync<ArgumentNullException>().WithParameterName("id");
        await FluentActions.Awaiting(() => store.DeleteAsync(null!)).Should().ThrowAsync<ArgumentNullException>().WithParameterName("id");
    }
}
