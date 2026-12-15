using System.Collections.Frozen;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NetCrypto;
using NSubstitute;

namespace NetCrypto.Tests.DependencyInjection;

/// <summary>
/// FR-9 acceptance tests for <see cref="ServiceCollectionExtensions.AddNetCrypto"/>:
/// default singleton registrations via TryAdd (the Posture-1 swap seam) and the
/// deliberate absence of any key-store registration.
/// </summary>
public class ServiceCollectionExtensionsTests
{
    private static readonly FrozenDictionary<Type, Type> DefaultProviderTypes = new Dictionary<Type, Type>
    {
        [typeof(ICryptoProvider)] = typeof(DefaultCryptoProvider),
        [typeof(IBbsCryptoProvider)] = typeof(DefaultBbsCryptoProvider),
        [typeof(IKeyGenerator)] = typeof(DefaultKeyGenerator),
        [typeof(IRandomSource)] = typeof(DefaultRandomSource),
    }.ToFrozenDictionary();

    public static TheoryData<Type> DefaultProviderServiceTypes => new(DefaultProviderTypes.Keys);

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
    public void AddNetCrypto_RegistersDefaultSingletonsAndOneHolderBindingService()
    {
        var services = new ServiceCollection().AddNetCrypto().AddNetCrypto();
        Type[] factories = [typeof(IBbsHolderBindingProvider), typeof(IBbsPseudonymCustody), typeof(IBbsHolderBindingCustody)];

        services.Select(descriptor => descriptor.ServiceType).Should().BeEquivalentTo(
            DefaultProviderTypes.Keys.Concat(factories));
        foreach (var descriptor in services.Where(descriptor => !factories.Contains(descriptor.ServiceType)))
        {
            descriptor.Lifetime.Should().Be(ServiceLifetime.Singleton);
            descriptor.ImplementationType.Should().Be(DefaultProviderTypes[descriptor.ServiceType]);
        }
        foreach (var descriptor in services.Where(descriptor => factories.Contains(descriptor.ServiceType)))
        {
            descriptor.ImplementationFactory.Should().NotBeNull();
            descriptor.Lifetime.Should().Be(ServiceLifetime.Transient);
        }
    }

    // ----------------------------------------------------------------
    // Issue #141: holder-state custody resolves over the application's store.
    // ----------------------------------------------------------------

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AddNetCrypto_ResolvesHolderStateCustodyOverTheRegisteredStore(bool registerStoreFirst)
    {
        var store = Substitute.For<IBbsHolderStateStore>();
        var services = new ServiceCollection();
        if (registerStoreFirst)
            services.AddSingleton(store);
        services.AddNetCrypto();
        if (!registerStoreFirst)
            services.AddSingleton(store);
        using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });

        provider.GetRequiredService<IBbsPseudonymCustody>().Should().BeOfType<BbsHolderStateCustody>();
        provider.GetRequiredService<IBbsHolderBindingCustody>().Should().BeOfType<BbsHolderStateCustody>();
        store.DeleteAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(true);
        (await provider.GetRequiredService<IBbsHolderBindingCustody>()
            .DeleteHolderBindingSecretAsync(new BbsHolderBindingSecretReference("hbs-" + new string('0', 32))))
            .Should().BeTrue();
        await store.Received(1).DeleteAsync("hbs-" + new string('0', 32), Arg.Any<CancellationToken>());
    }

    [Fact]
    public void AddNetCrypto_WithoutAStore_ResolvingCustodyThrows()
    {
        using var provider = new ServiceCollection().AddNetCrypto().BuildServiceProvider();

        FluentActions.Invoking(() => provider.GetRequiredService<IBbsHolderBindingCustody>())
            .Should().Throw<InvalidOperationException>().WithMessage($"*{nameof(IBbsHolderStateStore)}*");
        FluentActions.Invoking(() => provider.GetRequiredService<IBbsPseudonymCustody>())
            .Should().Throw<InvalidOperationException>().WithMessage($"*{nameof(IBbsHolderStateStore)}*");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AddNetCrypto_PreservesAnExplicitCustodyRegistration(bool registerLater)
    {
        var custody = Substitute.For<IBbsPseudonymCustody>();
        var services = new ServiceCollection();
        if (!registerLater)
            services.AddSingleton(custody);
        services.AddNetCrypto();
        if (registerLater)
            services.Replace(ServiceDescriptor.Singleton(custody));
        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<IBbsPseudonymCustody>().Should().BeSameAs(custody);
        provider.GetRequiredService<IBbsHolderBindingCustody>().Should().BeSameAs(custody,
            "the holder-binding view resolves through the final pseudonym-custody registration");
    }

    [Fact]
    public void AddNetCrypto_ADisposableCustodyRegistrationIsDisposedOnlyByItsOwnLifetime()
    {
        // A container-owned singleton: a scope that resolves the holder-binding view must not dispose it.
        var singleton = Substitute.For<IBbsPseudonymCustody, IDisposable>();
        using (var provider = new ServiceCollection()
            .AddSingleton<IBbsPseudonymCustody>(_ => singleton)
            .AddNetCrypto()
            .BuildServiceProvider(validateScopes: true))
        {
            using (var scope = provider.CreateScope())
                scope.ServiceProvider.GetRequiredService<IBbsHolderBindingCustody>().Should().NotBeAssignableTo<IDisposable>();
            ((IDisposable)singleton).DidNotReceive().Dispose();
        }
        ((IDisposable)singleton).Received(1).Dispose();

        // A transient: the scope disposes it once, not once per interface it was resolved through.
        var transients = new List<IBbsPseudonymCustody>();
        using var transientProvider = new ServiceCollection()
            .AddTransient(_ =>
            {
                var custody = Substitute.For<IBbsPseudonymCustody, IDisposable>();
                transients.Add(custody);
                return custody;
            })
            .AddNetCrypto()
            .BuildServiceProvider();
        using (var scope = transientProvider.CreateScope())
            scope.ServiceProvider.GetRequiredService<IBbsHolderBindingCustody>();
        transients.Should().ContainSingle();
        ((IDisposable)transients[0]).Received(1).Dispose();
    }

    [Fact]
    public async Task AddNetCrypto_TheNonOwningCustodyViewForwardsEveryMember()
    {
        var custody = Substitute.For<IBbsPseudonymCustody, IDisposable>();
        using var provider = new ServiceCollection().AddSingleton(custody).AddNetCrypto().BuildServiceProvider();
        var view = provider.GetRequiredService<IBbsHolderBindingCustody>();
        view.Should().NotBeSameAs(custody);
        var secret = new BbsHolderBindingSecretReference("hbs-" + new string('1', 32));
        var issuance = new BbsHolderBindingIssuanceReference("hbi-" + new string('2', 32));
        using var source = new CancellationTokenSource();
        var token = source.Token;
        custody.IsHolderBindingAvailable.Returns(true);
        custody.CreateHolderBindingSecretAsync(token).Returns(secret);
        custody.DeleteHolderBindingCommitmentAsync(issuance, token).Returns(true);
        custody.DeleteHolderBindingSecretAsync(secret, token).Returns(true);

        view.IsHolderBindingAvailable.Should().BeTrue();
        (await view.CreateHolderBindingSecretAsync(token)).Should().Be(secret);
        await view.CreateHolderBindingCommitmentAsync(secret, token);
        await view.OpenHolderBindingCommitmentAsync(secret, issuance, token);
        (await view.DeleteHolderBindingCommitmentAsync(issuance, token)).Should().BeTrue();
        (await view.DeleteHolderBindingSecretAsync(secret, token)).Should().BeTrue();
        await custody.Received(1).CreateHolderBindingCommitmentAsync(secret, token);
        await custody.Received(1).OpenHolderBindingCommitmentAsync(secret, issuance, token);
    }

    [Fact]
    public void AddNetCrypto_PreservesAnExplicitHolderBindingCustodyRegistration()
    {
        var custody = Substitute.For<IBbsHolderBindingCustody>();
        using var provider = new ServiceCollection()
            .AddSingleton(custody)
            .AddNetCrypto()
            .BuildServiceProvider();

        provider.GetServices<IBbsHolderBindingCustody>().Should().ContainSingle().Which.Should().BeSameAs(custody);
    }

    [Fact]
    public async Task AddNetCrypto_CustodyFollowsAScopedStoreAndDoesNotOwnIt()
    {
        var store = Substitute.For([typeof(IBbsHolderStateStore), typeof(IDisposable)], []);
        await using var provider = new ServiceCollection()
            .AddNetCrypto()
            .AddScoped(_ => (IBbsHolderStateStore)store)
            .BuildServiceProvider(validateScopes: true);

        FluentActions.Invoking(() => provider.GetRequiredService<IBbsHolderBindingCustody>())
            .Should().Throw<InvalidOperationException>("a scoped store cannot be resolved from the root");
        await using (var scope = provider.CreateAsyncScope())
        {
            scope.ServiceProvider.GetRequiredService<IBbsHolderBindingCustody>().Should().BeOfType<BbsHolderStateCustody>();
            scope.ServiceProvider.GetRequiredService<IBbsPseudonymCustody>().Should().BeOfType<BbsHolderStateCustody>();
        }

        ((IDisposable)store).Received(1).Dispose();
    }

    [Fact]
    public void AddNetCrypto_RegistersNoHolderStateStore()
    {
        using var provider = new ServiceCollection().AddNetCrypto().BuildServiceProvider();

        provider.GetService<IBbsHolderStateStore>().Should().BeNull("where holder secrets persist is the application's decision");
        provider.GetService<InMemoryBbsHolderStateStore>().Should().BeNull();
    }

    // ----------------------------------------------------------------
    // FR-9 AC: TryAdd preserves consumer registrations and unrelated defaults (concept §5, Posture 1).
    // ----------------------------------------------------------------

    [Theory]
    [MemberData(nameof(DefaultProviderServiceTypes))]
    public void AddNetCrypto_ConsumerProviderRegisteredFirst_ConsumerWins(Type serviceType)
    {
        // Substitutes here serve as identity tokens. Use concrete fakes for calls with spans.
        object consumer = serviceType == typeof(IRandomSource)
            ? new CustomRandomSource()
            : Substitute.For([serviceType], []);

        var services = new ServiceCollection();
        services.AddSingleton(serviceType, consumer);
        services.AddNetCrypto();

        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService(serviceType).Should().BeSameAs(consumer);
        provider.GetServices(serviceType).Should().ContainSingle(
            "TryAdd must preserve the consumer registration as the only registration for {0}", serviceType.Name)
            .Which.Should().BeSameAs(consumer);

        foreach (var (otherServiceType, implementationType) in DefaultProviderTypes.Where(entry => entry.Key != serviceType))
        {
            provider.GetServices(otherServiceType).Should().ContainSingle(
                "overriding {0} must preserve the default registration for {1}", serviceType.Name, otherServiceType.Name)
                .Which.Should().BeOfType(implementationType);

            var descriptor = services.Single(candidate => candidate.ServiceType == otherServiceType);
            descriptor.ImplementationType.Should().Be(implementationType);
            descriptor.Lifetime.Should().Be(ServiceLifetime.Singleton);
        }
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
        provider.GetRequiredService<IBbsHolderBindingProvider>().Should().BeSameAs(configured);
        provider.GetServices<IBbsCryptoProvider>().Should().ContainSingle();
    }

    [Fact]
    public void AddNetCrypto_ResolvesDefaultHolderBindingAsTheSameProvider()
    {
        using var provider = new ServiceCollection().AddNetCrypto().BuildServiceProvider();

        provider.GetRequiredService<IBbsHolderBindingProvider>()
            .Should().BeSameAs(provider.GetRequiredService<IBbsCryptoProvider>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AddNetCrypto_ConfiguredBbsProviderRegisteredLater_KeepsItsProofMessageLimit(bool replace)
    {
        var configured = new DefaultBbsCryptoProvider { MaxProofMessageCount = 64 };
        var services = new ServiceCollection().AddNetCrypto();
        if (replace)
            services.Replace(ServiceDescriptor.Singleton<IBbsCryptoProvider>(configured));
        else
            services.AddSingleton<IBbsCryptoProvider>(configured);

        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IBbsCryptoProvider>().Should().BeSameAs(configured);
        provider.GetRequiredService<IBbsHolderBindingProvider>()
            .Should().BeSameAs(configured)
            .And.BeOfType<DefaultBbsCryptoProvider>().Which.MaxProofMessageCount.Should().Be(64);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AddNetCrypto_PlainBbsProviderReportsHolderBindingUnavailable(bool registerLater)
    {
        var configured = Substitute.For<IBbsCryptoProvider>();
        configured.IsAvailable.Returns(true);
        var services = new ServiceCollection();
        if (registerLater)
            services.AddNetCrypto().AddSingleton(configured);
        else
            services.AddSingleton(configured).AddNetCrypto();

        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IBbsCryptoProvider>().Should().BeSameAs(configured);
        var holder = provider.GetServices<IBbsHolderBindingProvider>().Should().ContainSingle().Which;
        holder.IsAvailable.Should().BeTrue();
        holder.IsHolderBindingAvailable.Should().BeFalse();
        FluentActions.Invoking(() => holder.CreateHolderBindingSecret()).Should().Throw<BbsUnavailableException>();
    }

    [Fact]
    public void AddNetCrypto_DoesNotDisposeACallerOwnedHolderProvider()
    {
        var configured = Substitute.For([typeof(IBbsHolderBindingProvider), typeof(IDisposable)], []);
        var holder = (IBbsHolderBindingProvider)configured;
        holder.IsHolderBindingAvailable.Returns(true);
        using (var provider = new ServiceCollection()
            .AddNetCrypto()
            .AddSingleton<IBbsCryptoProvider>(holder)
            .BuildServiceProvider())
        {
            provider.GetRequiredService<IBbsHolderBindingProvider>().IsHolderBindingAvailable.Should().BeTrue();
        }

        ((IDisposable)configured).DidNotReceive().Dispose();
    }

    [Fact]
    public async Task AddNetCrypto_RespectsTheScopeAndDisposesAContainerOwnedProviderOnce()
    {
        var configured = Substitute.For([typeof(IBbsHolderBindingProvider), typeof(IAsyncDisposable)], []);
        var holder = (IBbsHolderBindingProvider)configured;
        using var expectedSecret = Substitute.For<IBbsHolderBindingSecret>();
        holder.CreateHolderBindingSecret().Returns(expectedSecret);
        await using var provider = new ServiceCollection()
            .AddNetCrypto()
            .AddScoped<IBbsCryptoProvider>(_ => holder)
            .BuildServiceProvider(validateScopes: true);
        await using (var scope = provider.CreateAsyncScope())
        {
            var scoped = scope.ServiceProvider;
            scoped.GetRequiredService<IBbsCryptoProvider>().Should().BeSameAs(holder);
            scoped.GetRequiredService<IBbsHolderBindingProvider>()
                .CreateHolderBindingSecret().Should().BeSameAs(expectedSecret);
        }

        await ((IAsyncDisposable)configured).Received(1).DisposeAsync();
    }

    [Fact]
    public void AddNetCrypto_PreservesAnExplicitHolderBindingRegistration()
    {
        var holder = Substitute.For<IBbsHolderBindingProvider>();
        using var provider = new ServiceCollection()
            .AddSingleton(holder)
            .AddNetCrypto()
            .BuildServiceProvider();

        provider.GetServices<IBbsHolderBindingProvider>().Should().ContainSingle().Which.Should().BeSameAs(holder);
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

    // ----------------------------------------------------------------
    // FR-9 AC: ICapableKeyStore is NOT registered (no default store
    // exists), and neither is the in-memory implementation.
    // ----------------------------------------------------------------

    [Fact]
    public void AddNetCrypto_GetServiceICapableKeyStore_ReturnsNull()
    {
        using var provider = new ServiceCollection()
            .AddNetCrypto()
            .BuildServiceProvider();

        provider.GetService<ICapableKeyStore>().Should().BeNull(
            "a key store is a custody decision the consumer makes; AddNetCrypto registers none");
        provider.GetService<CapableInMemoryKeyStore>().Should().BeNull(
            "the in-memory store is a development and test store, never a silent default");
    }

    // ----------------------------------------------------------------
    // Argument validation and chaining contract.
    // ----------------------------------------------------------------

    [Fact]
    public void AddNetCrypto_NullServices_ThrowsArgumentNullException()
    {
        var act = () => ServiceCollectionExtensions.AddNetCrypto(null!);

        act.Should().Throw<ArgumentNullException>().WithParameterName("services");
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
