using System.Text.Json;
using FluentAssertions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace NetCrypto.ExternalStore.Tests;

/// <summary>
/// Issue #118 (owner decision): <see cref="KeyMutationOutcome"/>'s remarks say the receipt family
/// is closed, and it must be, to every assembly but NetCrypto. Before the fix, another assembly
/// could derive from it through the record's synthesized protected copy constructor and build a
/// receipt whose <see cref="KeyMutationOutcome.Kind"/> said <c>Generate</c> without being a
/// <see cref="KeyGeneratedOutcome"/>.
/// </summary>
/// <remarks>
/// The proof has to come from outside: NetCrypto grants <c>InternalsVisibleTo</c> to
/// <c>NetCrypto.Tests</c>, whose types may see <c>private protected</c> members, so a check there
/// would pass even if the family were open to everyone else (lesson L14). This assembly has no such
/// grant, and the derivations below are compiled against the real <c>NetCrypto.dll</c> as a
/// third party would compile them.
/// </remarks>
public class ClosedReceiptFamilyTests
{
    private static readonly MetadataReference[] References = BuildReferences();

    private static MetadataReference[] BuildReferences()
    {
        var platform = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
            .Split(Path.PathSeparator)
            .Where(path => path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            .Select(path => (MetadataReference)MetadataReference.CreateFromFile(path));
        var netCrypto = MetadataReference.CreateFromFile(typeof(KeyMutationOutcome).Assembly.Location);
        return [.. platform, netCrypto];
    }

    private static IReadOnlyList<Diagnostic> CompileErrors(string source)
    {
        var compilation = CSharpCompilation.Create(
            "ThirdParty",
            [CSharpSyntaxTree.ParseText(source)],
            References,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        using var output = new MemoryStream();
        var result = compilation.Emit(output);
        return result.Diagnostics.Where(d => d.Severity == DiagnosticSeverity.Error).ToArray();
    }

    [Fact]
    public void AnotherAssembly_CannotDeriveAReceipt_ThroughTheCopyConstructor()
    {
        // The derivation the defect allowed: chain to the protected copy constructor.
        const string source = """
            public sealed record Forged : NetCrypto.KeyMutationOutcome
            {
                public Forged(NetCrypto.KeyMutationOutcome original) : base(original) { }
            }
            """;

        var errors = CompileErrors(source);

        errors.Should().Contain(e => e.Id == "CS0534",
            "a type outside NetCrypto cannot implement the receipt family's private protected abstract member");
        errors.Should().ContainSingle(e => e.Id == "CS0534")
            .Which.GetMessage().Should().Contain("KeyMutationOutcome.ClosedToOtherAssemblies");
    }

    [Fact]
    public void AnotherAssembly_CannotDeriveAReceipt_EvenByTryingToOverrideTheClosingMember()
    {
        const string source = """
            public sealed record Forged : NetCrypto.KeyMutationOutcome
            {
                public Forged(NetCrypto.KeyMutationOutcome original) : base(original) { }
                private protected override void ClosedToOtherAssemblies() { }
            }
            """;

        // The override cannot reach the member, which is invisible outside NetCrypto, so the abstract
        // member stays unimplemented and the type is still incomplete.
        CompileErrors(source).Should().Contain(e => e.Id == "CS0534" && e.GetMessage().Contains("ClosedToOtherAssemblies"),
            "an override written outside NetCrypto does not implement the private protected member");
    }

    [Theory]
    [InlineData("protected")]
    [InlineData("protected internal")]
    [InlineData("internal")]
    public void AnotherAssembly_CannotCompleteAReceipt_WithAnOverrideOfAnyOtherAccessibility(string accessibility)
    {
        // Pins the closing member's accessibility from outside: were it protected or protected
        // internal, this override would compile and complete the type.
        var source = $$"""
            public sealed record Forged : NetCrypto.KeyMutationOutcome
            {
                public Forged(NetCrypto.KeyMutationOutcome original) : base(original) { }
                /// <summary>An attempted override.</summary>
                {{accessibility}} override void ClosedToOtherAssemblies() { }
            }
            """;

        CompileErrors(source).Should().Contain(e => e.Id == "CS0534" && e.GetMessage().Contains("ClosedToOtherAssemblies"),
            $"a {accessibility} override cannot implement a private protected member");
    }

    [Theory]
    [InlineData("KeyGeneratedOutcome")]
    [InlineData("KeyImportedOutcome")]
    [InlineData("KeyDeletionOutcome")]
    public void AnotherAssembly_CannotDeriveFromAnyReceipt_TheyAreSealed(string receipt)
    {
        // The base being closed is not enough if a concrete receipt is open: a type deriving from
        // KeyDeletionOutcome would be a receipt too, with its own Equals and PrintMembers.
        var source = $$"""
            public sealed record Forged : NetCrypto.{{receipt}}
            {
                public Forged(NetCrypto.{{receipt}} original) : base(original) { }
            }
            """;

        CompileErrors(source).Should().Contain(e => e.Id == "CS0509", $"{receipt} is sealed");
    }

    [Fact]
    public void TheClosingMember_IsPrivateProtectedAndAbstract_AsSeenFromOutside()
    {
        var member = typeof(KeyMutationOutcome).GetMethod(
            "ClosedToOtherAssemblies", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);

        member.Should().NotBeNull();
        member!.IsAbstract.Should().BeTrue();
        member.IsFamilyAndAssembly.Should().BeTrue("private protected: derived types in this assembly only");
        new[] { typeof(KeyGeneratedOutcome), typeof(KeyImportedOutcome), typeof(KeyDeletionOutcome) }
            .Should().OnlyContain(type => type.IsSealed);
    }

    [Fact]
    public void Controls_TheHarnessCompilesOrdinaryUseOfTheReceipts_AndOrdinaryRecordDerivation()
    {
        // Positive controls, so the failures above are about the receipt family and nothing else:
        // the references resolve, the receipts are usable from outside, and deriving through a
        // protected copy constructor is otherwise legal C#.
        const string usesTheReceipts = """
            public static class Reader
            {
                public static string Describe(NetCrypto.KeyMutationOutcome outcome) => outcome switch
                {
                    NetCrypto.KeyGeneratedOutcome generated => generated.Info.Alias,
                    NetCrypto.KeyImportedOutcome imported => imported.Info.Alias,
                    NetCrypto.KeyDeletionOutcome deletion => deletion.InstanceId.Value,
                    _ => outcome.Kind.ToString(),
                };

                public static NetCrypto.KeyDeletionOutcome Copy(NetCrypto.KeyDeletionOutcome deletion) => deletion with { };
            }
            """;
        const string ordinaryDerivation = """
            public abstract record Base { protected Base(int value) { Value = value; } public int Value { get; } }
            public sealed record Derived : Base { public Derived(Base original) : base(original) { } }
            """;

        CompileErrors(usesTheReceipts).Should().BeEmpty();
        CompileErrors(ordinaryDerivation).Should().BeEmpty();
    }

    [Fact]
    public void TheReceipts_StillCopyAndCompare()
    {
        var deletion = new KeyDeletionOutcome(new KeyOperationId("op"), DateTimeOffset.UnixEpoch, new KeyInstanceId("i"), deleted: true);
        var generated = new KeyGeneratedOutcome(new KeyOperationId("op"), DateTimeOffset.UnixEpoch, Info());

        (deletion with { }).Should().Be(deletion);
        (generated with { }).Should().Be(generated);
        generated.Should().NotBe((KeyMutationOutcome)deletion);
        generated.GetHashCode().Should().Be((generated with { }).GetHashCode());
    }

    [Fact]
    public void TheJsonShape_Is20s_TheInstanceIdLivesInInfo_ExceptOnTheDeleteReceipt()
    {
        // A wire-format change from 1.x (issue #118): with default System.Text.Json, a 1.x generate
        // or import receipt, and a KeyMutationResult, wrote a top-level "InstanceId" next to
        // "Info". 2.0 writes the id once, inside "Info"; a 1.x reader of a 2.0 payload gets
        // default(KeyInstanceId) for its top-level property. The delete receipt has no Info and
        // keeps its own "InstanceId".
        var operationId = new KeyOperationId("op");
        JsonElement Json(object value) => JsonDocument.Parse(JsonSerializer.Serialize(value, value.GetType())).RootElement;

        foreach (var (name, json) in new (string, JsonElement)[]
                 {
                     ("KeyGeneratedOutcome", Json(new KeyGeneratedOutcome(operationId, DateTimeOffset.UnixEpoch, Info()))),
                     ("KeyImportedOutcome", Json(new KeyImportedOutcome(operationId, DateTimeOffset.UnixEpoch, Info()))),
                     ("KeyMutationResult", Json(new KeyMutationResult(Info(), Replayed: false))),
                 })
        {
            json.TryGetProperty("InstanceId", out _).Should().BeFalse($"{name} has no top-level InstanceId in 2.0");
            json.GetProperty("Info").GetProperty("InstanceId").GetProperty("Value").GetString()
                .Should().Be("i", $"{name} carries the id as Info.InstanceId");
        }

        var deletion = Json(new KeyDeletionOutcome(operationId, DateTimeOffset.UnixEpoch, new KeyInstanceId("d"), deleted: true));
        deletion.GetProperty("InstanceId").GetProperty("Value").GetString().Should().Be("d");
        deletion.TryGetProperty("Info", out _).Should().BeFalse();
    }

    private static StoredKeyInfo Info() => new()
    {
        Alias = "k",
        KeyType = KeyType.Ed25519,
        PublicKey = new byte[32],
        InstanceId = new KeyInstanceId("i"),
    };
}
