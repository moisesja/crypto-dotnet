using System.Diagnostics;
using FluentAssertions;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issue #141 acceptance: issue and verify in one process, then reopen the stored state, present, and reject a
/// different holder secret or issuance reference in a fresh process.
/// </summary>
[Trait("Category", "NativeFFI")]
public sealed class BbsHolderStateProcessTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "netcrypto-holder-state-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task StateIssuedInOneProcessPresentsInAnother()
    {
        var state = Path.Combine(_root, "state");
        Directory.CreateDirectory(state);

        var issued = await RunProbeAsync("issue", state);
        issued.ExitCode.Should().Be(0, issued.Output);
        var issuer = ProcessId(issued.Output, "issued pid=");
        issuer.Should().NotBe(Environment.ProcessId);
        Directory.GetFiles(Path.Combine(state, "records")).Should().HaveCount(8, "three secrets and five issuances, and nothing else");

        // Control: the same public data without the stored records must not present.
        var bare = Path.Combine(_root, "bare");
        Directory.CreateDirectory(bare);
        File.Copy(Path.Combine(state, HolderStateProbe.PublicFile), Path.Combine(bare, HolderStateProbe.PublicFile));
        var control = await RunProbeAsync("present", bare);
        control.ExitCode.Should().Be(1, control.Output);
        control.Output.Should().Contain(nameof(KeyNotFoundException));

        var presented = await RunProbeAsync("present", state);
        presented.ExitCode.Should().Be(0, presented.Output);
        var presenter = ProcessId(presented.Output, "presented pid=");
        presenter.Should().NotBe(issuer).And.NotBe(Environment.ProcessId);
        presented.Output.Should().Contain($"issuer-pid={issuer}");
        foreach (var check in new[]
        {
            "the reopened issuance verifies the stored credential",
            "the verifier accepts the presentation derived after restart",
            "another holder secret is refused",
            "another holder's issuance is refused",
            "another issuance does not verify the credential",
            "a proof from another issuance does not verify",
            "the Pseudonym pseudonym is unchanged after restart",
            "the HolderBindingPseudonym pseudonym is unchanged after restart",
            "a bound pseudonym needs its holder secret",
            "a bound pseudonym refuses another holder secret",
            "no issuance opens without its secret",
        })
        {
            presented.Output.Should().Contain("PASS: " + check);
        }
        presented.Output.Should().NotContain("FAILED");
    }

    private static int ProcessId(string output, string marker)
    {
        var line = output.Split('\n').Single(line => line.StartsWith(marker, StringComparison.Ordinal));
        return int.Parse(line[marker.Length..].Split(' ')[0]);
    }

    private static async Task<(int ExitCode, string Output)> RunProbeAsync(string phase, string path)
    {
        var start = new ProcessStartInfo(DotnetHost())
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var argument in new[] { "exec", typeof(Program).Assembly.Location, "holder-state-probe", phase, path })
            start.ArgumentList.Add(argument);
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        await process.WaitForExitAsync(timeout.Token);
        return (process.ExitCode, (await output).Replace("\r", "") + await error);
    }

    // The test host may run under an apphost, so prefer the dotnet that started this test run.
    private static string DotnetHost()
    {
        var current = Environment.ProcessPath;
        if (current is not null && Path.GetFileNameWithoutExtension(current).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            return current;
        var host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH");
        return !string.IsNullOrEmpty(host) && File.Exists(host) ? host : "dotnet";
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }
}
