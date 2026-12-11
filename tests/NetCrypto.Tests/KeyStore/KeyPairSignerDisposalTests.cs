using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

public sealed class KeyPairSignerDisposalTests
{
    [Fact]
    public async Task SignAsync_ProviderCallsCanFinishAfterThePairIsDisposed()
    {
        const int signingThreads = 4;
        var timeout = TimeSpan.FromSeconds(10);
        byte[] data = [1, 2, 3];
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var publicKey = pair.PublicKey;
        var allInProvider = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseProvider = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = 0;
        var crypto = new HostileCryptoProvider
        {
            ObserveKey = _ =>
            {
                if (Interlocked.Increment(ref entered) == signingThreads)
                    allInProvider.SetResult();
                releaseProvider.Task.WaitAsync(timeout + timeout).GetAwaiter().GetResult();
            },
        };
        using var signer = new KeyPairSigner(pair, crypto, ownsKeyPair: false);

        var signing = Enumerable.Range(0, signingThreads).Select(_ => Task.Factory.StartNew(
            () => signer.SignAsync(data).GetAwaiter().GetResult(),
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)).ToArray();

        Task? disposal = null;
        try
        {
            // Each caller must get to the provider while the other calls are still in flight.
            await allInProvider.Task.WaitAsync(timeout);
            disposal = Task.Factory.StartNew(pair.Dispose,
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            await disposal.WaitAsync(timeout);
        }
        finally
        {
            releaseProvider.TrySetResult();
            if (disposal is not null)
                await disposal.WaitAsync(timeout);
            // A bounded wait in cleanup also covers assertion failures.
            await Task.WhenAll(signing).WaitAsync(timeout);
        }

        foreach (var call in signing)
        {
            var signature = await call;
            CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, publicKey, data, signature)
                .Should().BeTrue();
        }
        entered.Should().Be(signingThreads);
        await FluentActions.Awaiting(() => signer.SignAsync(data)).Should().ThrowAsync<ObjectDisposedException>();
    }
}
