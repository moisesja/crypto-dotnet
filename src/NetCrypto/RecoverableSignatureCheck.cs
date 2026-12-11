using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// The return-path check for a recoverable secp256k1 signature that some other component
/// produced (FR-7b rule 11, NFR-6.2): shape, low-S, and recovery to an expected public key.
/// Shared by <see cref="CapableInMemoryKeyStore"/>, which checks its producer's output,
/// <see cref="KeyInstanceSigner"/>, which checks its store's, and <see cref="KeyPairSigner"/>,
/// which checks its own against its key pair's public half.
/// </summary>
internal static class RecoverableSignatureCheck
{
    // n/2 for secp256k1, the same constant KeyStoreSigner uses.
    private static readonly BigInteger HalfCurveOrder = BigInteger.Parse(
        "07FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0",
        NumberStyles.HexNumber);

    /// <summary>
    /// Checks <paramref name="produced"/> and returns a copy of it that nothing else references.
    /// </summary>
    /// <remarks>
    /// The signature bytes are copied before any check beyond their length, so a producer that
    /// keeps the array it returned cannot change the bytes after they pass, or the value handed
    /// back. Recovery runs through <see cref="Secp256k1Recoverable.RecoverPublicKey"/>, in the
    /// SEC1 form of <paramref name="expectedPublicKey"/> (33 bytes: compressed; otherwise
    /// uncompressed), and the result is compared byte for byte.
    /// </remarks>
    /// <param name="digest32">The digest the caller asked to have signed: the checker's own copy, never the producer's.</param>
    /// <param name="expectedPublicKey">The public key the signature must recover to.</param>
    /// <param name="produced">What the producer returned.</param>
    /// <returns>A new <see cref="RecoverableSignature"/> over a private copy of the signature bytes.</returns>
    /// <exception cref="CryptographicException">
    /// The signature is not 64 bytes (including <c>null</c>), the recovery id is outside 0–3,
    /// <c>S</c> is above <c>n/2</c>, nothing can be recovered from it, or what it recovers to is
    /// not <paramref name="expectedPublicKey"/>.
    /// </exception>
    internal static RecoverableSignature CopyAndCheck(
        ReadOnlySpan<byte> digest32, ReadOnlySpan<byte> expectedPublicKey, RecoverableSignature produced)
    {
        if (produced.Signature64 is not { Length: 64 } || produced.RecoveryId is < 0 or > 3)
            throw new CryptographicException(
                "The recoverable signature is malformed (expected a 64-byte R‖S and a recovery id in 0–3).");

        var signature = (byte[])produced.Signature64.Clone();

        var s = new BigInteger(signature.AsSpan(32, 32), isUnsigned: true, isBigEndian: true);
        if (s > HalfCurveOrder)
            throw new CryptographicException(
                "The recoverable signature is not low-S normalized (expected S ≤ n/2).");

        byte[] recovered;
        try
        {
            recovered = Secp256k1Recoverable.RecoverPublicKey(
                digest32, signature, produced.RecoveryId, compressed: expectedPublicKey.Length == 33);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            // A zero or unreduced R or S, or a point that does not exist. Reported as an
            // integrity failure of the producer, never as an argument fault of the caller.
            throw new CryptographicException(
                "No public key can be recovered from the recoverable signature.", ex);
        }

        if (!recovered.AsSpan().SequenceEqual(expectedPublicKey))
            throw new CryptographicException(
                "The recoverable signature does not recover to the expected public key.");

        return new RecoverableSignature(signature, produced.RecoveryId);
    }
}
