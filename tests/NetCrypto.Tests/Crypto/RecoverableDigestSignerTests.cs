using System.Globalization;
using System.Numerics;
using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// FR-12b acceptance tests for <see cref="IRecoverableDigestSigner"/> /
/// <see cref="RecoverableSignature"/> through <see cref="KeyPairSigner"/>, the in-memory
/// implementation over <see cref="Secp256k1Recoverable"/> (issue #21).
/// The FR-12 boundary is unchanged: raw recovery id only, no keccak, no EVM v-encoding.
/// </summary>
/// <remarks>
/// The key-store paths live with the request-based surface that replaced the alias-only one
/// (issue #118): <see cref="ICapableKeyStore.SignDigestAsync(KeySignDigestRequest, CancellationToken)"/>
/// in <c>RecoverableDigestRequestTests</c>, and <see cref="KeyInstanceSigner"/>, the signer
/// <see cref="ICapableKeyStore.CreateSignerAsync(string, KeyInstanceId, KeyStoreAlgorithmId, CancellationToken)"/>
/// returns, in <c>KeyInstanceSignerTests</c> and <c>KeyInstanceSignerAcceptanceTests</c>.
/// </remarks>
public class RecoverableDigestSignerTests
{
    // secp256k1 group order n, per SEC 2 §2.4.1 ("Recommended Parameters secp256k1").
    private static readonly BigInteger CurveOrderN = BigInteger.Parse(
        "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        NumberStyles.HexNumber);

    private static readonly BigInteger HalfCurveOrder = CurveOrderN / 2;

    private readonly DefaultKeyGenerator _keyGen = new();
    private readonly DefaultCryptoProvider _crypto = new();

    // --- Round-trip through the in-repo oracle: recovered key == signer's public key ---

    [Fact]
    public async Task KeyPairSigner_SignDigestAsync_RecoversToSignerPublicKey()
    {
        var rng = new Random(42);
        for (var i = 0; i < 20; i++)
        {
            using var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);
            var digest = new byte[32];
            rng.NextBytes(digest);

            var (signature64, recoveryId) = await signer.SignDigestAsync(digest);

            signature64.Should().HaveCount(64, "iteration {0}", i);
            recoveryId.Should().BeInRange(0, 3, "iteration {0}", i);
            Secp256k1Recoverable.RecoverPublicKey(digest, signature64, recoveryId, compressed: true)
                .Should().Equal(signer.PublicKey.ToArray(), "iteration {0}", i);
        }
    }

    // --- Low-S and RFC 6979 determinism ---

    [Fact]
    public async Task SignDigestAsync_AlwaysProducesLowS()
    {
        var rng = new Random(2026);
        using var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);

        for (var i = 0; i < 50; i++)
        {
            var digest = new byte[32];
            rng.NextBytes(digest);

            var (signature64, _) = await signer.SignDigestAsync(digest);

            var s = new BigInteger(signature64.AsSpan(32, 32), isUnsigned: true, isBigEndian: true);
            s.Should().BeGreaterThan(BigInteger.Zero, "iteration {0}", i);
            (s <= HalfCurveOrder).Should().BeTrue("low-S normalization requires S <= n/2 (iteration {0})", i);
        }
    }

    [Fact]
    public async Task SignDigestAsync_IsDeterministic_SameDigestSameSignatureAndRecid()
    {
        using var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);
        var digest = new byte[32];
        new Random(1337).NextBytes(digest);

        var first = await signer.SignDigestAsync(digest);
        var second = await signer.SignDigestAsync(digest);

        second.Signature64.Should().Equal(first.Signature64, "RFC 6979 nonces make signing deterministic");
        second.RecoveryId.Should().Be(first.RecoveryId);
    }

    // --- External known-good vector (EIP-155 example) through the abstraction ---

    [Fact]
    public async Task SignDigestAsync_Eip155ExampleTransaction_MatchesPublishedVector()
    {
        // Known vector from EIP-155 "Example" (https://eips.ethereum.org/EIPS/eip-155): the
        // example transaction's signing hash, signed with private key 0x4646…46, yields
        // (v, r, s) = (37, 18515461264373351373200002665853028612451056578545711640558177340181847433846,
        // 46948507304638947509940763649030358759909902576025900602547168820602576006531);
        // v = 37 on chain id 1 ⇒ raw recid = v - 35 - 2·chainId = 0. The abstraction must return
        // the same bytes as the FR-12 primitive — pinned against the published values, not
        // writer/reader parity. The key-store path reproduces the same vector through the request
        // member: RecoverableDigestRequestTests.SignDigestAsync_Eip155ExampleTransaction_MatchesThePublishedVector_ThroughTheRequestPath.
        var privateKey = Convert.FromHexString("4646464646464646464646464646464646464646464646464646464646464646");
        var signingHash = Convert.FromHexString("daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53");
        var expectedR = ToBigEndian32(BigInteger.Parse(
            "18515461264373351373200002665853028612451056578545711640558177340181847433846"));
        var expectedS = ToBigEndian32(BigInteger.Parse(
            "46948507304638947509940763649030358759909902576025900602547168820602576006531"));

        using var signer = new KeyPairSigner(_keyGen.FromPrivateKey(KeyType.Secp256k1, privateKey), _crypto);
        var direct = await signer.SignDigestAsync(signingHash);

        direct.Signature64.AsSpan(0, 32).ToArray().Should().Equal(expectedR);
        direct.Signature64.AsSpan(32, 32).ToArray().Should().Equal(expectedS);
        direct.RecoveryId.Should().Be(0);
    }

    // --- Negative matrix: digest length (NFR-3 — parameter-named, before any crypto op) ---

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public async Task KeyPairSigner_SignDigestAsync_WrongDigestLength_ThrowsArgumentException(int length)
    {
        using var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);

        var act = () => signer.SignDigestAsync(new byte[length]);

        (await act.Should().ThrowAsync<ArgumentException>()).WithParameterName("digest32");
    }

    // --- Negative matrix: key type and disposal ---

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.P256)]
    public async Task KeyPairSigner_SignDigestAsync_NonSecp256k1_ThrowsNotSupported(KeyType keyType)
    {
        using var signer = new KeyPairSigner(_keyGen.Generate(keyType), _crypto);

        var act = () => signer.SignDigestAsync(new byte[32]);

        (await act.Should().ThrowAsync<NotSupportedException>())
            .WithMessage($"*{keyType}*", "the message must name the offending key type");
    }

    [Fact]
    public async Task KeyPairSigner_SignDigestAsync_Disposed_ThrowsObjectDisposed()
    {
        var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);
        signer.Dispose();

        var act = () => signer.SignDigestAsync(new byte[32]);

        await act.Should().ThrowAsync<ObjectDisposedException>();
    }

    // --- Digest content is opaque: an all-zero digest is a valid ECDSA input ---

    [Fact]
    public async Task SignDigestAsync_AllZeroDigest_SignsAndRecovers()
    {
        using var signer = new KeyPairSigner(_keyGen.Generate(KeyType.Secp256k1), _crypto);
        var digest = new byte[32];

        var (signature64, recoveryId) = await signer.SignDigestAsync(digest);

        Secp256k1Recoverable.RecoverPublicKey(digest, signature64, recoveryId, compressed: true)
            .Should().Equal(signer.PublicKey.ToArray());
    }

    /// <summary>Converts a non-negative BigInteger to exactly 32 big-endian bytes.</summary>
    private static byte[] ToBigEndian32(BigInteger value)
    {
        var raw = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        raw.Length.Should().BeLessThanOrEqualTo(32);
        var padded = new byte[32];
        raw.CopyTo(padded, 32 - raw.Length);
        return padded;
    }
}
