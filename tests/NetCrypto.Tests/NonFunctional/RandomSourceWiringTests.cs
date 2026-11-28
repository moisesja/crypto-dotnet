using System.Reflection;
using System.Reflection.Emit;
using System.Security.Cryptography;
using FluentAssertions;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// FR-23 — where NetCrypto's random bytes come from. No test can tell a good generator's output
/// from a predictable one's, so these tests read the compiled code instead: which methods call
/// the platform generator, and what the default source and the key generator's draws call.
/// </summary>
/// <remarks>
/// This pins the wiring, not the amount of entropy a key ends up with: code that drew correctly
/// and then discarded most of what it drew would pass here. <c>DefaultKeyGeneratorTests</c> covers
/// that side as far as a black-box test can.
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
            .SelectMany(caller => CalledBy(caller).Select(callee => (caller, callee)))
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
    public void TheKeyGeneratorsManagedDraws_GoThroughDefaultRandomSource()
    {
        var fill = typeof(DefaultRandomSource).GetMethod(nameof(DefaultRandomSource.Fill))!;

        var callers = Calls
            .Where(call => call.Callee == fill)
            .Select(call => call.Caller.DeclaringType)
            .Distinct();

        callers.Should().Equal(typeof(DefaultKeyGenerator));
    }

    [Fact]
    public void NoNetCryptoCode_UsesTheNonCryptographicGenerator()
    {
        var uses = Calls
            .Where(call => typeof(Random).IsAssignableFrom(call.Callee.DeclaringType))
            .Select(call => $"{Describe(call.Caller)} -> {Describe(call.Callee)}");

        uses.Should().BeEmpty("System.Random is predictable and has no place in this library");
    }

    private static string Describe(MethodBase method) => $"{method.DeclaringType!.FullName}.{method.Name}";

    // ── A minimal IL reader: just enough to list the methods a method body calls or references ──

    private static IEnumerable<MethodBase> CalledBy(MethodBase method)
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

            if (opCode.OperandType is OperandType.InlineMethod or OperandType.InlineTok)
            {
                var token = BitConverter.ToInt32(il, position);
                if (method.Module.ResolveMember(token, typeArguments, methodArguments) is MethodBase callee)
                    yield return callee;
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
