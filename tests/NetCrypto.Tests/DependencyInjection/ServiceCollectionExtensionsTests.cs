using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using NetCrypto;
using NSubstitute;

namespace NetCrypto.Tests.DependencyInjection;

/// <summary>
/// FR-9 acceptance tests for <see cref="ServiceCollectionExtensions.AddNetCrypto"/>:
/// default singleton registrations via TryAdd (the Posture-1 swap seam) and the
/// deliberate absence of an <see cref="IKeyStore"/> registration.
/// </summary>
public class ServiceCollectionExtensionsTests
{
    // ----------------------------------------------------------------
    // FR-9 AC: AddNetCrypto() then resolve — all four interfaces
    // yield the defaults.
    // ----------------------------------------------------------------

    [Fact]
    public void AddNetCrypto_Resolved_IRandomSourceIsDefaultRandomSource()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        provider.GetRequiredService<IRandomSource>()
            .Should().BeOfType<DefaultRandomSource>();
    }

    [Fact]
    public void AddNetCrypto_Resolved_ICryptoProviderIsDefaultCryptoProvider()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        provider.GetRequiredService<ICryptoProvider>()
            .Should().BeOfType<DefaultCryptoProvider>();
    }

    [Fact]
    public void AddNetCrypto_Resolved_IBbsCryptoProviderIsDefaultBbsCryptoProvider()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        provider.GetRequiredService<IBbsCryptoProvider>()
            .Should().BeOfType<DefaultBbsCryptoProvider>();
    }

    [Fact]
    public void AddNetCrypto_Resolved_IKeyGeneratorIsDefaultKeyGenerator()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        provider.GetRequiredService<IKeyGenerator>()
            .Should().BeOfType<DefaultKeyGenerator>();
    }

    // ----------------------------------------------------------------
    // FR-9 AC: registrations are singletons — a second resolve returns
    // the same instance.
    // ----------------------------------------------------------------

    [Fact]
    public void AddNetCrypto_ResolvedTwice_ICryptoProviderIsSameInstance()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        var first = provider.GetRequiredService<ICryptoProvider>();
        var second = provider.GetRequiredService<ICryptoProvider>();

        second.Should().BeSameAs(first);
    }

    [Fact]
    public void AddNetCrypto_ResolvedTwice_IBbsCryptoProviderIsSameInstance()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        var first = provider.GetRequiredService<IBbsCryptoProvider>();
        var second = provider.GetRequiredService<IBbsCryptoProvider>();

        second.Should().BeSameAs(first);
    }

    [Fact]
    public void AddNetCrypto_ResolvedTwice_IKeyGeneratorIsSameInstance()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        var first = provider.GetRequiredService<IKeyGenerator>();
        var second = provider.GetRequiredService<IKeyGenerator>();

        second.Should().BeSameAs(first);
    }

    [Fact]
    public void AddNetCrypto_ResolvedTwice_IRandomSourceIsSameInstance()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        var first = provider.GetRequiredService<IRandomSource>();
        var second = provider.GetRequiredService<IRandomSource>();

        second.Should().BeSameAs(first);
    }

    [Fact]
    public void AddNetCrypto_OnAnEmptyCollection_RegistersEachProviderOnce_ByImplementationType_AsASingleton()
    {
        // Read the registrations themselves: resolving twice from the root provider cannot tell a
        // singleton from a scoped service. A registration by implementation type leaves the
        // container nothing to give a provider but what its constructors ask for —
        // DefaultKeyGenerator's asks for nothing — where a factory or a pre-built instance could
        // build the provider any way it liked. This reads an empty collection only; it says
        // nothing about what is added when registrations are already present.
        var expected = new Dictionary<Type, Type>
        {
            [typeof(ICryptoProvider)] = typeof(DefaultCryptoProvider),
            [typeof(IBbsCryptoProvider)] = typeof(DefaultBbsCryptoProvider),
            [typeof(IKeyGenerator)] = typeof(DefaultKeyGenerator),
            [typeof(IRandomSource)] = typeof(DefaultRandomSource),
        };

        var services = new ServiceCollection().AddNetCrypto();

        services.Select(descriptor => descriptor.ServiceType).Should().BeEquivalentTo(expected.Keys);
        foreach (var descriptor in services)
        {
            descriptor.ImplementationType.Should().Be(expected[descriptor.ServiceType],
                $"{descriptor.ServiceType.Name} must be registered by implementation type, not by factory or instance");
            descriptor.Lifetime.Should().Be(ServiceLifetime.Singleton);
        }
    }

    // ----------------------------------------------------------------
    // FR-9 AC: registering a fake ICryptoProvider BEFORE AddNetCrypto()
    // → the fake wins (TryAdd semantics; concept §5 Posture-1 swap seam).
    // ----------------------------------------------------------------

    [Fact]
    public void AddNetCrypto_FakeCryptoProviderRegisteredFirst_FakeWins()
    {
        var fake = Substitute.For<ICryptoProvider>();

        var services = new ServiceCollection();
        services.AddSingleton(fake);
        services.AddNetCrypto();

        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<ICryptoProvider>().Should().BeSameAs(fake);
    }

    [Fact]
    public void AddNetCrypto_ConfiguredBbsProviderRegisteredFirst_KeepsItsProofMessageLimit()
    {
        // Issue #56: the way a DI verifier sets MaxProofMessageCount, as the README shows it.
        var configured = new DefaultBbsCryptoProvider { MaxProofMessageCount = 64 };

        var services = new ServiceCollection();
        services.AddSingleton<IBbsCryptoProvider>(configured);
        services.AddNetCrypto();

        using var provider = services.BuildServiceProvider();

        var resolved = provider.GetRequiredService<IBbsCryptoProvider>();
        resolved.Should().BeSameAs(configured);
        ((DefaultBbsCryptoProvider)resolved).MaxProofMessageCount.Should().Be(64);
        provider.GetServices<IBbsCryptoProvider>().Should().ContainSingle();
    }

    [Fact]
    public void AddNetCrypto_DefaultBbsProvider_HasTheDefaultProofMessageLimit()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        provider.GetRequiredService<IBbsCryptoProvider>().Should().BeOfType<DefaultBbsCryptoProvider>()
            .Which.MaxProofMessageCount.Should().Be(4096);
    }

    [Fact]
    public void AddNetCrypto_FakeCryptoProviderRegisteredFirst_OtherDefaultsStillRegistered()
    {
        var fake = Substitute.For<ICryptoProvider>();

        var services = new ServiceCollection();
        services.AddSingleton(fake);
        services.AddNetCrypto();

        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<IBbsCryptoProvider>()
            .Should().BeOfType<DefaultBbsCryptoProvider>();
        provider.GetRequiredService<IKeyGenerator>()
            .Should().BeOfType<DefaultKeyGenerator>();
        provider.GetRequiredService<IRandomSource>()
            .Should().BeOfType<DefaultRandomSource>();
    }

    // ----------------------------------------------------------------
    // FR-9 / FR-23 AC: registering an IRandomSource BEFORE AddNetCrypto()
    // → it wins, and the other three defaults are still registered.
    // ----------------------------------------------------------------

    [Fact]
    public void AddNetCrypto_RandomSourceRegisteredFirst_ItWins()
    {
        var custom = new CustomRandomSource();

        var services = new ServiceCollection();
        services.AddSingleton<IRandomSource>(custom);
        services.AddNetCrypto();

        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<IRandomSource>().Should().BeSameAs(custom);
        provider.GetServices<IRandomSource>().Should().ContainSingle(
            "TryAdd must not add the default next to a consumer registration");
    }

    [Fact]
    public void AddNetCrypto_RandomSourceRegisteredFirst_OtherDefaultsStillRegistered()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IRandomSource>(new CustomRandomSource());
        services.AddNetCrypto();

        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<ICryptoProvider>()
            .Should().BeOfType<DefaultCryptoProvider>();
        provider.GetRequiredService<IBbsCryptoProvider>()
            .Should().BeOfType<DefaultBbsCryptoProvider>();
        provider.GetRequiredService<IKeyGenerator>()
            .Should().BeOfType<DefaultKeyGenerator>();
    }

    // ----------------------------------------------------------------
    // FR-9 AC: IKeyStore is NOT registered (no default store exists).
    // ----------------------------------------------------------------

    [Fact]
    public void AddNetCrypto_GetServiceIKeyStore_ReturnsNull()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        provider.GetService<IKeyStore>().Should().BeNull();
    }

    // ----------------------------------------------------------------
    // Argument validation and chaining contract.
    // ----------------------------------------------------------------

    [Fact]
    public void AddNetCrypto_NullServices_ThrowsArgumentNullException()
    {
        var act = () => ServiceCollectionExtensions.AddNetCrypto(null!);

        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void AddNetCrypto_Called_ReturnsSameServiceCollectionForChaining()
    {
        var services = new ServiceCollection();

        var result = services.AddNetCrypto();

        result.Should().BeSameAs(services);
    }

    private sealed class CustomRandomSource : IRandomSource
    {
        public void Fill(Span<byte> destination) => destination.Fill(0x5A);
    }
}
