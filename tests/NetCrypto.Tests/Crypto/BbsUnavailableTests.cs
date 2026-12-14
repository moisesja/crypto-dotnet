using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Acceptance tests for the PRD FR-5 BBS-absent supported mode (netcrypto-prd.md §FR-5,
/// concept decision 8): with the native zkryptium-ffi library absent,
/// <see cref="IBbsCryptoProvider.IsAvailable"/> is <c>false</c> and every
/// <see cref="IBbsCryptoProvider"/> operation throws <see cref="BbsUnavailableException"/>
/// carrying the original native-load error as <see cref="Exception.InnerException"/>.
/// These tests run ONLY in the no-native CI leg (filtered by Category=BbsAbsent, FR-22),
/// where no native payload is copied next to the test assembly.
/// </summary>
[Trait("Category", "BbsAbsent")]
public class BbsUnavailableTests
{
    private readonly DefaultBbsCryptoProvider _bbs = new();

    // Minimal well-formed arguments — correct SK (32) / PK (96) / signature (80) sizes, a
    // non-empty message list, one revealed index — so the unavailability check, which runs
    // before any argument validation, is the only thing that can throw.
    private static readonly byte[] WellFormedSecretKey = new byte[32];
    private static readonly byte[] WellFormedPublicKey = new byte[96];
    private static readonly byte[] WellFormedSignature = new byte[80];
    private static readonly List<byte[]> OneMessage = new() { "m"u8.ToArray() };
    private static readonly List<int> RevealIndexZero = new() { 0 };
    private static readonly byte[] Nonce = "nonce"u8.ToArray();
    // BLS12-381-SHA-256 proof size with zero undisclosed messages: 3*48 + 4*32 = 272.
    private static readonly byte[] WellFormedProof = new byte[272];

    // Issue #33: the shapes that used to be refused by an argument check. That check ran AFTER
    // the availability check, so these never reached it here; the tests pin that absent mode
    // answers them exactly as it answers every other BBS call.
    private static readonly List<byte[]> NoMessages = new();
    private static readonly List<int> NothingRevealed = new();

    [Fact]
    public void IsAvailable_WithoutNativeLibrary_ReturnsFalse()
    {
        _bbs.IsAvailable.Should().BeFalse("the no-native test leg ships no zkryptium-ffi payload");
    }

    [Fact]
    public void HolderBindingWithoutNativeLibraryReportsUnavailable()
    {
        _bbs.IsHolderBindingAvailable.Should().BeFalse();
        _bbs.IsPseudonymAvailable.Should().BeFalse();
        FluentActions.Invoking(() => _bbs.CreateHolderBindingSecret())
            .Should().Throw<BbsUnavailableException>().Which.InnerException.Should().NotBeNull();
        FluentActions.Invoking(() => _bbs.VerifyHolderBindingProof(WellFormedPublicKey, [], [], []))
            .Should().Throw<BbsUnavailableException>().Which.InnerException.Should().NotBeNull();
    }

    [Fact]
    public void Sign_WithoutNativeLibrary_ThrowsBbsUnavailableExceptionWithInnerException()
    {
        var act = () => _bbs.Sign(WellFormedSecretKey, OneMessage);

        act.Should().Throw<BbsUnavailableException>()
            .Which.InnerException.Should().NotBeNull(
                "the original native-load error must be preserved as InnerException");
    }

    [Fact]
    public void Verify_WithoutNativeLibrary_ThrowsBbsUnavailableExceptionWithInnerException()
    {
        var act = () => _bbs.Verify(WellFormedPublicKey, WellFormedSignature, OneMessage);

        act.Should().Throw<BbsUnavailableException>()
            .Which.InnerException.Should().NotBeNull(
                "the original native-load error must be preserved as InnerException");
    }

    [Fact]
    public void DeriveProof_WithoutNativeLibrary_ThrowsBbsUnavailableExceptionWithInnerException()
    {
        var act = () => _bbs.DeriveProof(
            WellFormedPublicKey, WellFormedSignature, OneMessage, RevealIndexZero, Nonce);

        act.Should().Throw<BbsUnavailableException>()
            .Which.InnerException.Should().NotBeNull(
                "the original native-load error must be preserved as InnerException");
    }

    [Fact]
    public void VerifyProof_WithoutNativeLibrary_ThrowsBbsUnavailableExceptionWithInnerException()
    {
        var act = () => _bbs.VerifyProof(
            WellFormedPublicKey, WellFormedProof, OneMessage, RevealIndexZero, Nonce);

        act.Should().Throw<BbsUnavailableException>()
            .Which.InnerException.Should().NotBeNull(
                "the original native-load error must be preserved as InnerException");
    }

    [Fact]
    public void Sign_ZeroMessages_WithoutNativeLibrary_ThrowsBbsUnavailableException()
    {
        var act = () => _bbs.Sign(WellFormedSecretKey, NoMessages);

        act.Should().Throw<BbsUnavailableException>().Which.InnerException.Should().NotBeNull();
    }

    [Fact]
    public void Verify_ZeroMessages_WithoutNativeLibrary_ThrowsBbsUnavailableException()
    {
        var act = () => _bbs.Verify(WellFormedPublicKey, WellFormedSignature, NoMessages);

        act.Should().Throw<BbsUnavailableException>().Which.InnerException.Should().NotBeNull();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void DeriveProof_RevealingNothing_WithoutNativeLibrary_ThrowsBbsUnavailableException(int messageCount)
    {
        var messages = messageCount == 0 ? NoMessages : OneMessage;

        var act = () => _bbs.DeriveProof(WellFormedPublicKey, WellFormedSignature, messages, NothingRevealed, Nonce);

        act.Should().Throw<BbsUnavailableException>().Which.InnerException.Should().NotBeNull();
    }

    [Fact]
    public void VerifyProof_RevealingNothing_WithoutNativeLibrary_ThrowsBbsUnavailableException()
    {
        var act = () => _bbs.VerifyProof(WellFormedPublicKey, WellFormedProof, NoMessages, NothingRevealed, Nonce);

        act.Should().Throw<BbsUnavailableException>().Which.InnerException.Should().NotBeNull();
    }

    [Fact]
    public void VerifyProof_OverTheProofMessageLimit_WithoutNativeLibrary_ThrowsBbsUnavailableException()
    {
        // Issue #56: the bound on the messages a proof covers is checked after the availability
        // check, so an oversized proof answers here as every other BBS call does.
        var limited = new DefaultBbsCryptoProvider { MaxProofMessageCount = 1 };
        var oversized = new byte[272 + 32 * 10];

        var act = () => limited.VerifyProof(WellFormedPublicKey, oversized, OneMessage, RevealIndexZero, Nonce);

        act.Should().Throw<BbsUnavailableException>().Which.InnerException.Should().NotBeNull();
    }

    [Fact]
    public void NullLists_WithoutNativeLibrary_AreStillArgumentNullExceptions()
    {
        // Null checks are the only argument validation that runs before the availability check.
        ((Action)(() => _bbs.Sign(WellFormedSecretKey, null!)))
            .Should().Throw<ArgumentNullException>().WithParameterName("messages");
        ((Action)(() => _bbs.DeriveProof(WellFormedPublicKey, WellFormedSignature, NoMessages, null!, Nonce)))
            .Should().Throw<ArgumentNullException>().WithParameterName("revealedIndices");
    }
}

/// <summary>Also run in isolation against the pinned holder-binding-only library.</summary>
[Trait("Category", "BbsAbsent")]
public sealed class BbsPseudonymUnavailableTests
{
    [Fact]
    public void AllPseudonymOperationsPreserveTheLoadError()
    {
        var bbs = new DefaultBbsCryptoProvider();
        var expectBlindOnly = Environment.GetEnvironmentVariable("NETCRYPTO_EXPECT_BLIND_ONLY") == "1";
        bbs.IsHolderBindingAvailable.Should().Be(expectBlindOnly, "the test host must load the intended native library");
        bbs.IsPseudonymAvailable.Should().BeFalse();
        // Supply correctly shaped local handles so validation reaches the capability probe.
        var scalar = new byte[32];
        var key = new byte[96];
        var signature = new byte[80];
        var profile = BbsPseudonymProfile.Pseudonym;
        using var secret = new BbsPseudonymSecret(scalar);
        using var commitment = new BbsPseudonymCommitment(secret, null, new byte[144], scalar);
        using var credential = new BbsPseudonymCredential(profile, null, key, signature, [], new byte[4], 0, new byte[64]);
        static void Unavailable(Action operation) =>
            operation.Should().Throw<BbsUnavailableException>().Which.InnerException.Should().NotBeNull();

        Unavailable(() => bbs.CreatePseudonymSecret());
        Unavailable(() => bbs.CreatePseudonymCommitment(secret));
        Unavailable(() => bbs.CreatePseudonymIssuerEntropy());
        Unavailable(() => bbs.SignPseudonym(scalar, profile, commitment.CommitmentWithProof, scalar, []));
        Unavailable(() => bbs.VerifyAndFinalizePseudonym(key, signature, commitment, scalar, []));
        Unavailable(() => bbs.DerivePseudonymProof(credential, "A"u8, []));
        Unavailable(() => bbs.VerifyPseudonymProof(key, profile, new byte[344], new byte[48], "A"u8, [], []));
    }

    [Fact]
    public async Task StoreOmitsCapabilityAndReportsUnsupported()
    {
        using var store = NetCrypto.Tests.KeyStore.CapableStoreTestSupport.NewBbsStore();
        var algorithm = KeyStoreAlgorithms.BbsPseudonymBls12381Sha256;
        (await store.GetCapabilitiesAsync()).Find(KeyType.Bls12381G2, KeyStoreOperation.BbsPseudonymSign, algorithm)
            .Should().BeNull();
        var request = new KeyBbsPseudonymSignRequest("issuer", new KeyInstanceId("instance"), algorithm,
            [], default, BbsPseudonymProfile.Pseudonym, new byte[144], new byte[32]);
        var error = await FluentActions.Awaiting(() => store.SignBbsPseudonymAsync(request))
            .Should().ThrowAsync<KeyStoreException>();
        error.Which.Error.Should().Be(KeyStoreError.Unsupported);
    }
}
