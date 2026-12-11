using System.Reflection;
using System.Runtime.CompilerServices;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// FR-23 rule 1 — an injected <see cref="IRandomSource"/> never reaches NetCrypto's own
/// randomness. Key generation always draws from the platform CSPRNG: a replaced registration must
/// not be able to weaken a key, because nothing can validate what an injected source returns.
/// </summary>
/// <remarks>
/// <para>
/// The behavioral tests state the property in the caller's terms: over the operations they
/// drive, a registered source is never asked for a byte. They cannot see a route that only takes
/// effect later — after more draws than they make. The structural tests catch the changes that
/// would make a draw possible through the API — a member that takes or holds the interface, a
/// second implementation, replaceable state on the key generator — before any behavior depends on
/// them.
/// </para>
/// <para>
/// The structural tests are tripwires for the direct routes, not a proof. A signature scan cannot
/// see a source carried in a field typed <see cref="object"/> or wrapped in a delegate, and a
/// <c>readonly</c> field can still hold an array or a box that is written into.
/// <c>RandomSourceWiringTests</c> adds a third kind of tripwire: it reads the compiled code that
/// key generation runs and what that code references, which catches several routes the other two
/// miss. None of the three, alone or together, proves that no route exists; the mutants known to
/// survive all of them are listed in the issue's plan file.
/// </para>
/// </remarks>
public class RandomSourceIsolationTests
{
    private const BindingFlags AllDeclared =
        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static |
        BindingFlags.DeclaredOnly;

    private static readonly Assembly NetCryptoAssembly = typeof(IRandomSource).Assembly;

    // ── Behavioral ──

    [Fact]
    public async Task NetCryptoOperations_WithAHostileSourceRegistered_NeverDrawFromIt()
    {
        var hostile = new ConstantSource();
        var services = new ServiceCollection();
        services.AddSingleton<IRandomSource>(hostile);
        services.AddNetCrypto();
        using var provider = services.BuildServiceProvider();

        // Premise: the hostile source really is what the container hands out. Without this the
        // zero-draw assertion below would pass for the wrong reason.
        provider.GetRequiredService<IRandomSource>().Should().BeSameAs(hostile);

        var generator = provider.GetRequiredService<IKeyGenerator>();
        var crypto = provider.GetRequiredService<ICryptoProvider>();
        byte[] message = [1, 2, 3];

        // Key generation, for every key type; signing with each key that signs.
        foreach (var keyType in Enum.GetValues<KeyType>())
        {
            using var first = generator.Generate(keyType);
            using var second = generator.Generate(keyType);

            // Two keys from a constant generator would be the same key. Two honest keys are equal
            // with probability below 2^-250 for every key type here.
            first.PrivateKey.Should().NotEqual(second.PrivateKey,
                $"two generated {keyType} keys must differ whatever IRandomSource is registered");

            // X25519 is a key-agreement type and has no signature; every other type signs.
            if (keyType != KeyType.X25519)
                crypto.Sign(keyType, first.PrivateKey, message).Should().NotBeEmpty();
        }

        // Key agreement.
        foreach (var keyType in new[] { KeyType.X25519, KeyType.P256 })
        {
            using var ours = generator.Generate(keyType);
            using var theirs = generator.Generate(keyType);
            crypto.DeriveSharedSecret(keyType, ours.PrivateKey, theirs.PublicKey).Should().NotBeEmpty();
        }

        // The reference key store, built from the container's services: it generates keys too.
        using var store = new CapableInMemoryKeyStore(
            generator, crypto, provider.GetRequiredService<IBbsCryptoProvider>());
        foreach (var keyType in Enum.GetValues<KeyType>())
        {
            var first = await store.GenerateAsync(
                new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString("N")), $"first-{keyType}", keyType));
            var second = await store.GenerateAsync(
                new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString("N")), $"second-{keyType}", keyType));

            first.Info.KeyType.Should().Be(keyType);
            second.Info.KeyType.Should().Be(keyType);
            first.Info.PublicKey.Should().NotEqual(second.Info.PublicKey,
                $"two {keyType} keys the store generated must differ whatever IRandomSource is registered");
        }

        hostile.Calls.Should().Be(0,
            "no NetCrypto operation may draw from an injected IRandomSource");
    }

    [Trait("Category", "NativeFFI")]
    [Fact]
    public void BbsSigningAndProofDerivation_WithAHostileSourceRegistered_NeverDrawFromIt()
    {
        var hostile = new ConstantSource();
        var services = new ServiceCollection();
        services.AddSingleton<IRandomSource>(hostile);
        services.AddNetCrypto();
        using var provider = services.BuildServiceProvider();
        provider.GetRequiredService<IRandomSource>().Should().BeSameAs(hostile);

        var bbs = provider.GetRequiredService<IBbsCryptoProvider>();
        using var key = provider.GetRequiredService<IKeyGenerator>().Generate(KeyType.Bls12381G2);
        byte[][] messages = [[1], [2, 2], [3, 3, 3]];
        byte[] presentationHeader = [9, 9];

        var signature = bbs.Sign(key.PrivateKey, messages);
        var firstProof = bbs.DeriveProof(key.PublicKey, signature, messages, [0, 2], presentationHeader);
        var secondProof = bbs.DeriveProof(key.PublicKey, signature, messages, [0, 2], presentationHeader);

        // Proof derivation is randomized inside the native library. Two proofs over the same
        // inputs being equal would mean that randomness had been replaced by something constant;
        // honest proofs collide with probability far below 2^-200.
        firstProof.Should().NotEqual(secondProof);
        bbs.VerifyProof(key.PublicKey, firstProof, [messages[0], messages[2]], [0, 2], presentationHeader)
            .Should().BeTrue();
        hostile.Calls.Should().Be(0, "BBS must not draw from an injected IRandomSource");
    }

    // ── Structural ──

    [Fact]
    public void NoNetCryptoMember_TakesOrHoldsARandomSourceItDidNotCreate()
    {
        // The one sanctioned mention: the extension method that serves callers.
        const string sanctioned = "NetCrypto.RandomSourceExtensions.GetBytes parameter 'source'";

        var mentions = new List<string>();

        foreach (var type in NetCryptoAssembly.GetTypes())
        {
            if (type.IsGenericTypeDefinition)
                foreach (var typeParameter in type.GetGenericArguments())
                    Check(typeParameter, $"{type.FullName} type parameter '{typeParameter.Name}'");

            foreach (var constructor in type.GetConstructors(AllDeclared))
                foreach (var parameter in constructor.GetParameters())
                    Check(parameter.ParameterType, $"{type.FullName}..ctor parameter '{parameter.Name}'");

            foreach (var method in type.GetMethods(AllDeclared))
            {
                if (method.IsGenericMethodDefinition)
                    foreach (var typeParameter in method.GetGenericArguments())
                        Check(typeParameter, $"{type.FullName}.{method.Name} type parameter '{typeParameter.Name}'");

                Check(method.ReturnType, $"{type.FullName}.{method.Name} return type");
                foreach (var parameter in method.GetParameters())
                    Check(parameter.ParameterType, $"{type.FullName}.{method.Name} parameter '{parameter.Name}'");
            }

            foreach (var property in type.GetProperties(AllDeclared))
                Check(property.PropertyType, $"{type.FullName}.{property.Name} property");

            foreach (var field in type.GetFields(AllDeclared))
                Check(field.FieldType, $"{type.FullName}.{field.Name} field");
        }

        mentions.Should().Equal(new[] { sanctioned },
            "no NetCrypto member may take or hold a random source it did not create — the " +
            "interface, anything derived from it, or a type parameter constrained to it. The " +
            "sealed DefaultRandomSource is the one exception, because nothing can be substituted " +
            "for it. A change that needs more is a threat-model decision to make in FR-23 first.");

        void Check(Type candidate, string where)
        {
            if (CarriesAReplaceableSource(candidate))
                mentions.Add(where);
        }
    }

    [Fact]
    public void TheOnlyRandomSourceNetCryptoShips_IsTheSealedDefault()
    {
        // FR-23 rule 4: no deterministic or second implementation ships, and nothing extends the
        // interface. Either would be one registration away from production.
        var sources = NetCryptoAssembly.GetTypes()
            .Where(type => type != typeof(IRandomSource) && typeof(IRandomSource).IsAssignableFrom(type));

        sources.Should().Equal(typeof(DefaultRandomSource));
        typeof(DefaultRandomSource).IsSealed.Should().BeTrue();
        typeof(DefaultRandomSource).GetFields(AllDeclared).Should().BeEmpty("the default source is stateless");
        typeof(DefaultRandomSource).GetConstructors(AllDeclared).Should().ContainSingle()
            .Which.GetParameters().Should().BeEmpty();
    }

    [Fact]
    public void DefaultKeyGenerator_HasNoAssignableField_AndTakesNothingAtConstruction()
    {
        // A hook does not need IRandomSource in its signature: a settable delegate, a thread-static
        // override or a constructor argument of any type would do. So the generator may have no
        // field that can be reassigned and takes nothing at construction. (This does not see what
        // a readonly field's object holds, nor state kept in another class.)
        var generatorTypes = new[] { typeof(DefaultKeyGenerator) }
            .Concat(typeof(DefaultKeyGenerator).GetNestedTypes(AllDeclared)
                // Compiler-generated lambda caches are assigned lazily by the compiler's own code.
                .Where(nested => !nested.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false)));

        var assignable = generatorTypes
            .SelectMany(type => type.GetFields(AllDeclared))
            .Where(field => !field.IsInitOnly && !field.IsLiteral)
            .Select(field => $"{field.DeclaringType!.FullName}.{field.Name}");

        assignable.Should().BeEmpty("every field of the key generator must be readonly or const");

        var constructor = typeof(DefaultKeyGenerator).GetConstructors(AllDeclared)
            .Where(candidate => !candidate.IsStatic)
            .Should().ContainSingle("the key generator has one way to be built").Subject;
        constructor.GetParameters().Should().BeEmpty("the key generator takes nothing at construction");

        var randomFields = typeof(DefaultKeyGenerator).GetFields(AllDeclared)
            .Where(field => typeof(IRandomSource).IsAssignableFrom(field.FieldType));
        randomFields.Should().ContainSingle("the generator's draws come from one fixed source")
            .Which.Should().Match<FieldInfo>(
                field => field.IsStatic && field.IsInitOnly && field.FieldType == typeof(DefaultRandomSource),
                "that source is the sealed platform default, fixed for the life of the process");
    }

    /// <summary>
    /// True when <paramref name="type"/> could carry a random source other than the sealed
    /// default: the interface itself, a type derived from it, a type parameter constrained to
    /// it, or any array, pointer, by-ref, generic or function-pointer type built from one.
    /// </summary>
    private static bool CarriesAReplaceableSource(Type type)
    {
        if (type.IsGenericParameter)
            return type.GetGenericParameterConstraints().Any(CarriesAReplaceableSource);
        if (type.HasElementType)
            return CarriesAReplaceableSource(type.GetElementType()!);
        if (type.IsFunctionPointer)
            return CarriesAReplaceableSource(type.GetFunctionPointerReturnType())
                   || type.GetFunctionPointerParameterTypes().Any(CarriesAReplaceableSource);
        if (type != typeof(DefaultRandomSource) && typeof(IRandomSource).IsAssignableFrom(type))
            return true;
        return type.IsGenericType && type.GetGenericArguments().Any(CarriesAReplaceableSource);
    }

    /// <summary>
    /// A source no key may come from: it writes the same byte everywhere and counts its calls.
    /// The byte is a valid secp256k1 scalar when repeated, so a key generator wrongly wired to
    /// this source produces two identical keys and fails the assertions, rather than looping.
    /// </summary>
    private sealed class ConstantSource : IRandomSource
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public void Fill(Span<byte> destination)
        {
            Interlocked.Increment(ref _calls);
            destination.Fill(0x42);
        }
    }
}
