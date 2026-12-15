using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace NetCrypto;

/// <summary>
/// Extension methods for registering NetCrypto services in <see cref="IServiceCollection"/>.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Add the default NetCrypto providers to the dependency injection container:
    /// <see cref="ICryptoProvider"/> → <see cref="DefaultCryptoProvider"/>,
    /// <see cref="IBbsCryptoProvider"/> → <see cref="DefaultBbsCryptoProvider"/>,
    /// <see cref="IKeyGenerator"/> → <see cref="DefaultKeyGenerator"/>, and
    /// <see cref="IRandomSource"/> → <see cref="DefaultRandomSource"/>, each as a singleton.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Default provider registrations use <c>TryAddSingleton</c>, which is the Posture-1 swap seam:
    /// a consumer registration for any of these interfaces made <b>before</b> calling
    /// <see cref="AddNetCrypto"/> wins, replacing the default implementation without
    /// any change to NetCrypto itself (e.g. a FIPS-validated or HSM-backed
    /// <see cref="ICryptoProvider"/>). <see cref="KeyPairSigner"/> and
    /// <see cref="CapableInMemoryKeyStore"/> require private key bytes of the algorithm's raw
    /// length before calling a provider. For opaque HSM handles of a different size, register a
    /// handle-aware <see cref="ICapableKeyStore"/>.
    /// </para>
    /// <para>
    /// <see cref="IBbsHolderBindingProvider"/> uses the <see cref="IBbsCryptoProvider"/>
    /// resolved in the current scope, including registrations added after <see cref="AddNetCrypto"/>.
    /// Check <see cref="IBbsHolderBindingProvider.IsHolderBindingAvailable"/> before using
    /// holder binding. If the configured provider offers only plain BBS, the inherited BBS
    /// operations remain available according to that provider's capabilities and the holder
    /// operations throw <see cref="BbsUnavailableException"/>. An explicit holder-binding
    /// registration takes precedence.
    /// </para>
    /// <para>
    /// <see cref="IBbsPseudonymCustody"/> → <see cref="BbsHolderStateCustody"/> is registered as transient, over the
    /// <see cref="IBbsHolderStateStore"/> resolved in the current scope. <see cref="IBbsHolderBindingCustody"/>
    /// resolves through the same registration. NetCrypto registers no store: the application supplies the persistence
    /// backend by registering one, before or after <see cref="AddNetCrypto"/>. Without a store, resolving either
    /// custody interface throws <see cref="InvalidOperationException"/>. Custody does not own the store, so the
    /// container disposes the store according to its own registration. An explicit registration of either custody
    /// interface takes precedence. A disposable <see cref="IBbsPseudonymCustody"/> registration is reached through
    /// <see cref="IBbsHolderBindingCustody"/> without changing who disposes it.
    /// </para>
    /// <para>
    /// <see cref="IRandomSource"/> is registered so that libraries built on NetCrypto can
    /// resolve it for the salts and nonces they draw. NetCrypto's own providers do not consume
    /// it: replacing the registration does not change how <see cref="DefaultKeyGenerator"/>
    /// generates keys.
    /// </para>
    /// <para>
    /// <see cref="ICapableKeyStore"/> is intentionally <b>not</b> registered: where private keys
    /// live is the application's decision, and <see cref="CapableInMemoryKeyStore"/> is a
    /// reference implementation for tests and development, not a production default. A
    /// silently registered in-memory store would lose every key at process exit, and an
    /// application that forgot its own registration would run on it. Consumers register their
    /// own store, and signers are obtained from <see cref="KeyPair"/>s
    /// (<see cref="KeyPairSigner"/>) or from a store via
    /// <see cref="ICapableKeyStore.CreateSignerAsync(string, KeyInstanceId, KeyStoreAlgorithmId, CancellationToken)"/>.
    /// </para>
    /// </remarks>
    /// <param name="services">The service collection to add the registrations to.</param>
    /// <returns>The same <paramref name="services"/> instance, for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is <c>null</c>.</exception>
    public static IServiceCollection AddNetCrypto(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<ICryptoProvider, DefaultCryptoProvider>();
        services.TryAddSingleton<IBbsCryptoProvider, DefaultBbsCryptoProvider>();
        services.TryAddTransient<IBbsHolderBindingProvider>(static provider =>
        {
            var bbs = provider.GetRequiredService<IBbsCryptoProvider>();
            // Returning a disposable provider from a second factory would make DI own it twice.
            return bbs is IBbsHolderBindingProvider holder && bbs is not (IDisposable or IAsyncDisposable)
                ? holder
                : new BbsHolderBindingService(bbs);
        });
        services.TryAddTransient<IBbsPseudonymCustody>(static provider =>
            new BbsHolderStateCustody(provider.GetRequiredService<IBbsHolderStateStore>()));
        services.TryAddTransient<IBbsHolderBindingCustody>(static provider =>
        {
            var custody = provider.GetRequiredService<IBbsPseudonymCustody>();
            // As for the holder-binding provider: a disposable returned from a second factory would be owned twice.
            return custody is not (IDisposable or IAsyncDisposable) ? custody : new BbsHolderBindingCustodyView(custody);
        });
        services.TryAddSingleton<IKeyGenerator, DefaultKeyGenerator>();
        services.TryAddSingleton<IRandomSource, DefaultRandomSource>();

        return services;
    }
}
