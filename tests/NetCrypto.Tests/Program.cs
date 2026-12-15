namespace NetCrypto.Tests;

/// <summary>
/// The test assembly's entry point. Test runners never call it. <see cref="Crypto.BbsHolderStateProcessTests"/>
/// starts this assembly as <c>dotnet NetCrypto.Tests.dll holder-state-probe &lt;phase&gt; &lt;path&gt;</c>, so
/// each phase of the issue #141 acceptance flow runs in its own process with the same build and native library.
/// </summary>
internal static class Program
{
    public static Task<int> Main(string[] args) => args is ["holder-state-probe", var phase, var path]
        ? Crypto.HolderStateProbe.RunAsync(phase, path)
        : Task.FromResult(0);
}
