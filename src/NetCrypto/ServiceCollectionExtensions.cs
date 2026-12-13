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
    /// All registrations use <c>TryAddSingleton</c>, which is the Posture-1 swap seam:
    /// a consumer registration for any of these interfaces made <b>before</b> calling
    /// <see cref="AddNetCrypto"/> wins, replacing the default implementation without
    /// any change to NetCrypto itself (e.g. a FIPS-validated or HSM-backed
    /// <see cref="ICryptoProvider"/>). <see cref="KeyPairSigner"/> and
    /// <see cref="CapableInMemoryKeyStore"/> require private key bytes of the algorithm's raw
    /// length before calling a provider. For opaque HSM handles of a different size, register a
    /// handle-aware <see cref="ICapableKeyStore"/>.
    /// </para>
    /// <para>
    /// <see cref="IBbsHolderBindingProvider"/> resolves to the default BBS singleton or to a
    /// preconfigured <see cref="IBbsCryptoProvider"/> instance that implements holder binding.
    /// When supplying a BBS implementation by type or factory, register the holder-binding
    /// service explicitly if it is supported. Resolve it with <c>GetService</c> when support
    /// is optional, then check native availability.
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
        var registeredBbs = services.LastOrDefault(descriptor =>
            descriptor.ServiceType == typeof(IBbsCryptoProvider) && !descriptor.IsKeyedService);
        if (registeredBbs is null)
        {
            services.TryAddSingleton<DefaultBbsCryptoProvider>();
            services.TryAddSingleton<IBbsCryptoProvider>(provider => provider.GetRequiredService<DefaultBbsCryptoProvider>());
            services.TryAddSingleton<IBbsHolderBindingProvider>(provider => provider.GetRequiredService<DefaultBbsCryptoProvider>());
        }
        else if (registeredBbs.ImplementationInstance is IBbsHolderBindingProvider holderBinding)
        {
            // Register the supplied instance directly so the container does not take ownership.
            services.TryAddSingleton(holderBinding);
        }
        services.TryAddSingleton<IKeyGenerator, DefaultKeyGenerator>();
        services.TryAddSingleton<IRandomSource, DefaultRandomSource>();

        return services;
    }
}
