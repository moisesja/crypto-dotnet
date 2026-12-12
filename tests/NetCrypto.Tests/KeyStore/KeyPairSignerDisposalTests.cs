using FluentAssertions;

namespace NetCrypto.Tests.KeyStore;

public sealed class KeyPairSignerDisposalTests
{
    [Fact]
    public async Task SignAsync_ProviderCallCanFinishAfterThePairIsDisposed()
    {
        var timeout = TimeSpan.FromSeconds(10);
        byte[] data = [1, 2, 3];
        using var pair = CapableStoreTestSupport.KeyGenerator.Generate(KeyType.Ed25519);
        var publicKey = pair.PublicKey;
        var providerEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseProvider = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var crypto = new HostileCryptoProvider
        {
            ObserveKey = _ =>
            {
                providerEntered.SetResult();
                releaseProvider.Task.WaitAsync(timeout + timeout).GetAwaiter().GetResult();
            },
        };
        using var signer = new KeyPairSigner(pair, crypto, ownsKeyPair: false);
        var signing = Task.Factory.StartNew(() => signer.SignAsync(data).GetAwaiter().GetResult(),
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

        Task? disposal = null;
        try
        {
            await providerEntered.Task.WaitAsync(timeout);
            disposal = Task.Factory.StartNew(pair.Dispose,
                CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            var completed = await Task.WhenAny(disposal, Task.Delay(timeout));
            completed.Should().BeSameAs(disposal, "disposing the pair must finish while the provider is blocked");
            signing.IsCompleted.Should().BeFalse("the provider is still waiting to be released");
        }
        finally
        {
            releaseProvider.TrySetResult();
            if (disposal is not null)
                await disposal.WaitAsync(timeout);
            await signing.WaitAsync(timeout);
        }

        var signature = await signing;
        CapableStoreTestSupport.CryptoProvider.Verify(KeyType.Ed25519, publicKey, data, signature)
            .Should().BeTrue();
        await FluentActions.Awaiting(() => signer.SignAsync(data)).Should().ThrowAsync<ObjectDisposedException>();
    }
}
