using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// FR-23 — where NetCrypto's random bytes come from. No test can tell a good generator's output
/// from a predictable one's, so these tests read the compiled code instead: which methods call
/// the platform generator, and what the default source and the key generator's draws call.
/// </summary>
/// <remarks>
/// These are tripwires for a change that reaches for another source of bytes, or for another way
/// to be handed one. They pin what the code references, not what it computes: code that drew
/// correctly and then used only part of what it drew, through members these tests already allow,
/// passes here. <c>DefaultKeyGeneratorTests</c> covers that side as far as a black-box test can,
/// which is a missing or very small draw. The mutants known to survive both are listed in the
/// issue's plan file.
/// </remarks>
public class RandomSourceWiringTests
{
    private const BindingFlags AllDeclared =
        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static |
        BindingFlags.DeclaredOnly;

    private static readonly Assembly NetCryptoAssembly = typeof(IRandomSource).Assembly;

    // Declared before Calls: static initializers run in textual order and Calls needs this table.
    private static readonly IReadOnlyDictionary<short, OpCode> OpCodesByValue =
        typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Select(field => (OpCode)field.GetValue(null)!)
            .ToDictionary(opCode => opCode.Value);

    /// <summary>Every (caller, callee) pair in the NetCrypto assembly, read from its IL.</summary>
    private static readonly IReadOnlyList<(MethodBase Caller, MethodBase Callee)> Calls =
        NetCryptoAssembly.GetTypes()
            .SelectMany(type => type.GetMethods(AllDeclared).Cast<MethodBase>().Concat(type.GetConstructors(AllDeclared)))
            .SelectMany(caller => ReferencedBy(caller).OfType<MethodBase>().Select(callee => (caller, callee)))
            .ToList();

    [Fact]
    public void TheIlReader_SeesCallsItIsKnownToContain()
    {
        // Canary for the reader itself: if it silently stopped resolving calls, every "nothing
        // else calls X" assertion below would pass on an empty list.
        Calls.Should().Contain(call =>
            call.Caller.DeclaringType == typeof(Hash) && call.Caller.Name == nameof(Hash.Sha256)
            && call.Callee.DeclaringType == typeof(SHA256));
    }

    [Fact]
    public void OnlyDefaultRandomSource_CallsThePlatformGenerator()
    {
        var callers = Calls
            .Where(call => call.Callee.DeclaringType == typeof(RandomNumberGenerator))
            .Select(call => Describe(call.Caller))
            .Distinct();

        callers.Should().Equal(new[] { "NetCrypto.DefaultRandomSource.Fill" },
            "DefaultRandomSource is the single place NetCrypto's own code reaches the platform generator (FR-23)");
    }

    [Fact]
    public void DefaultRandomSourceFill_CallsThePlatformGeneratorAndNothingElse()
    {
        var fill = typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!;
        var platformFill = typeof(RandomNumberGenerator).GetMethod(
            nameof(RandomNumberGenerator.Fill), [typeof(Span<byte>)])!;

        var callees = Calls.Where(call => call.Caller == fill).Select(call => call.Callee);

        // The whole destination goes straight to the platform: no slicing, no other generator,
        // no post-processing.
        callees.Should().Equal(platformFill);
    }

    [Fact]
    public void DefaultRandomSourceFill_IsCalledOnlyFromTheKeyGenerator()
    {
        var fill = typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!;

        var callers = Calls
            .Where(call => call.Callee == fill)
            .Select(call => call.Caller.DeclaringType)
            .Distinct();

        callers.Should().Equal(typeof(DefaultKeyGenerator));
    }

    [Fact]
    public void TheTwoDrawMethods_ReferenceOnlyMembersOnAClosedList_AndEachDrawOnce()
    {
        // The two methods through which NetCrypto draws random bytes for a key. Calling the
        // default source is not enough: a method could call it, discard the result, and build
        // the key from a timestamp, a GUID, a hash code or reflection. So every member these two
        // methods reference must be on the list below. A change to either method that reaches for
        // anything else has to change this list, on purpose.
        //
        // What this does NOT show, and is not meant to: it does not constrain the helpers the two
        // methods call (BuildBlsKeyPair, CreateSecp256k1FromCandidates), instructions that name
        // no member (array element access, arithmetic), which backend members are used, or
        // whether the listed members are used correctly. A change that weakened a key using only
        // those would pass here. It is a tripwire for reaching for another source of bytes in
        // these two methods, not a proof of what they compute.
        var fill = typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!;
        var draws = Calls.Where(call => call.Callee == fill).Select(call => call.Caller).Distinct().ToList();
        draws.Select(method => method.Name).Should().BeEquivalentTo("GenerateSecp256k1", "GenerateBls");

        var named = new Dictionary<Type, string[]>
        {
            [typeof(DefaultKeyGenerator)] = ["PlatformRandom", "BuildBlsKeyPair", "CreateSecp256k1FromCandidates"],
            [typeof(DefaultRandomSource)] = [nameof(DefaultRandomSource.Fill)],
            [typeof(Span<byte>)] = [".ctor", "op_Implicit", "Clear"],
            [typeof(ReadOnlySpan<byte>)] = [".ctor", "op_Implicit"],
        };
        string[] backendNamespaces = ["NBitcoin.Secp256k1", "Nethermind.Crypto"];

        var unexpected = new List<string>();
        foreach (var draw in draws)
        {
            var references = ReferencedBy(draw).ToList();
            foreach (var member in references)
            {
                var owner = member.DeclaringType!;
                var allowed =
                    backendNamespaces.Any(backend => owner.Namespace == backend)
                    || (named.TryGetValue(owner, out var members) && members.Contains(member.Name));

                if (!allowed)
                    unexpected.Add($"{draw.Name} -> {owner.FullName}.{member.Name}");
            }

            // One call site for the draw: secp256k1 takes all its candidates at once, so there
            // is no second or seventeenth draw to bound.
            references.Count(member => member.Equals(fill)).Should().Be(1, $"{draw.Name} draws once");
        }

        unexpected.Should().BeEmpty("the two draw methods may reference only the members listed in this test");
    }

    [Fact]
    public void TheInterface_IsCalledOnlyByGetBytes_AndNothingInNetCryptoCallsGetBytes()
    {
        // Whatever type a smuggled source travels as — object, dynamic, a base interface — using
        // it as a random source ends in a call to IRandomSource.Fill or to the GetBytes helper.
        // NetCrypto's own code makes neither, anywhere, apart from the helper's one call.
        var interfaceFill = typeof(IRandomSource).GetMethod(nameof(IRandomSource.Fill))!;
        var getBytes = typeof(RandomSourceExtensions).GetMethod(nameof(RandomSourceExtensions.GetBytes))!;

        Calls.Where(call => call.Callee == interfaceFill).Select(call => Describe(call.Caller)).Distinct()
            .Should().Equal("NetCrypto.RandomSourceExtensions.GetBytes");
        Calls.Where(call => call.Callee == getBytes).Select(call => Describe(call.Caller))
            .Should().BeEmpty("the helper is for consumers; NetCrypto's own draws are fixed to DefaultRandomSource");
    }

    [Fact]
    public void NoNetCryptoCode_UsesTheNonCryptographicGenerator()
    {
        var uses = Calls
            .Where(call => typeof(Random).IsAssignableFrom(call.Callee.DeclaringType))
            .Select(call => $"{Describe(call.Caller)} -> {Describe(call.Callee)}");

        uses.Should().BeEmpty("System.Random is predictable and has no place in this library");
    }

    [Fact]
    public void KeyGeneration_RunsNoCodeThatCouldBeSwappedIn()
    {
        // A hook does not have to live on the key generator or mention IRandomSource: a settable
        // static in another class, a delegate handed over by a factory, or an overridable method
        // would do, and could be made to take effect only after some number of draws. So follow
        // every call key generation makes inside this assembly and require that none of that code
        // invokes a delegate, calls through the IRandomSource interface, dispatches to an
        // overridable NetCrypto method, or reads a static field that can be reassigned.
        // Every Generate* method on the generator is a starting point, so an added overload is
        // walked too rather than skipped.
        var roots = typeof(DefaultKeyGenerator).GetMethods(AllDeclared)
            .Where(method => method.Name.StartsWith(nameof(DefaultKeyGenerator.Generate), StringComparison.Ordinal))
            .ToList<MethodBase>();
        roots.Should().Contain(typeof(DefaultKeyGenerator).GetMethod(nameof(DefaultKeyGenerator.Generate), [typeof(KeyType)])!);
        var reached = new HashSet<MethodBase>(roots);
        var pending = new Queue<MethodBase>(roots);
        var replaceable = new List<string>();

        while (pending.TryDequeue(out var method))
        {
            foreach (var member in ReferencedBy(method))
            {
                switch (member)
                {
                    case MethodBase callee:
                        if (callee.Name == "Invoke" && typeof(Delegate).IsAssignableFrom(callee.DeclaringType))
                            replaceable.Add($"{Describe(method)} invokes a delegate ({callee.DeclaringType})");
                        if (callee.DeclaringType == typeof(IRandomSource))
                            replaceable.Add($"{Describe(method)} calls through IRandomSource");
                        if (callee.DeclaringType?.Assembly == NetCryptoAssembly)
                        {
                            if (callee.IsVirtual && !callee.IsFinal && !callee.DeclaringType.IsSealed)
                                replaceable.Add($"{Describe(method)} dispatches to overridable {Describe(callee)}");
                            if (reached.Add(callee))
                                pending.Enqueue(callee);
                        }

                        break;

                    case FieldInfo { IsStatic: true, IsInitOnly: false, IsLiteral: false } field
                        when field.DeclaringType?.Assembly == NetCryptoAssembly
                             // The compiler's own lambda caches: assigned once, by generated code.
                             && !field.DeclaringType.IsDefined(typeof(CompilerGeneratedAttribute), inherit: false):
                        replaceable.Add($"{Describe(method)} uses assignable static {field.DeclaringType.FullName}.{field.Name}");
                        break;
                }
            }
        }

        // Canary: the walk did follow the generator into its draws.
        reached.Should().Contain(typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!);
        replaceable.Should().BeEmpty(
            "everything key generation runs inside NetCrypto must be fixed at build time (FR-23 rule 1)");
    }

    private static string Describe(MethodBase method) => $"{method.DeclaringType!.FullName}.{method.Name}";

    // ── A minimal IL reader: just enough to list the methods and fields a method body references ──

    private static IEnumerable<MemberInfo> ReferencedBy(MethodBase method)
    {
        var il = method.GetMethodBody()?.GetILAsByteArray();
        if (il is null)
            yield break;

        var typeArguments = method.DeclaringType is { IsGenericType: true } declaring ? declaring.GetGenericArguments() : null;
        var methodArguments = method is MethodInfo { IsGenericMethod: true } generic ? generic.GetGenericArguments() : null;

        for (var position = 0; position < il.Length;)
        {
            // Two-byte opcodes are prefixed with 0xFE.
            var value = il[position] == 0xFE
                ? unchecked((short)(0xFE00 | il[position + 1]))
                : il[position];
            var opCode = OpCodesByValue[value];
            position += opCode.Size;

            if (opCode.OperandType is OperandType.InlineMethod or OperandType.InlineField or OperandType.InlineTok)
            {
                var token = BitConverter.ToInt32(il, position);
                var member = method.Module.ResolveMember(token, typeArguments, methodArguments);
                if (member is MethodBase or FieldInfo)
                    yield return member;
            }

            position += opCode.OperandType switch
            {
                OperandType.InlineNone => 0,
                OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
                OperandType.InlineVar => 2,
                OperandType.InlineI8 or OperandType.InlineR => 8,
                OperandType.InlineSwitch => 4 + 4 * BitConverter.ToInt32(il, position),
                _ => 4,
            };
        }
    }
}
