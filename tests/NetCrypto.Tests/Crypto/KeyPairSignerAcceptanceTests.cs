using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Acceptance test for PRD FR-7 (signing and key-store abstractions), netcrypto-prd.md §FR-7:
/// <see cref="KeyPairSigner.SignAsync"/> output verifies via
/// <see cref="ICryptoProvider.Verify(KeyType, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
/// for Ed25519 and P-256. The key-store half of FR-7 (the store-backed signer never reads private
/// key material) is <c>KeyInstanceSignerAcceptanceTests</c>.
/// </summary>
public class KeyPairSignerAcceptanceTests
{
    private readonly DefaultKeyGenerator _keyGen = new();
    private readonly DefaultCryptoProvider _crypto = new();

    // FR-7 acceptance criterion (netcrypto-prd.md §FR-7): "KeyPairSigner.SignAsync output verifies
    // via ICryptoProvider.Verify for Ed25519 and P-256."
    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.P256)]
    public async Task SignAsync_KeyPairSigner_OutputVerifiesViaDefaultCryptoProvider(KeyType keyType)
    {
        var keyPair = _keyGen.Generate(keyType);
        var signer = new KeyPairSigner(keyPair, _crypto);
        var data = "FR-7 acceptance payload"u8.ToArray();

        var signature = await signer.SignAsync(data);

        _crypto.Verify(keyType, keyPair.PublicKey, data, signature).Should().BeTrue();
    }
}
