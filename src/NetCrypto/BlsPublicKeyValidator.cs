using Bls = Nethermind.Crypto.Bls;

namespace NetCrypto;

/// <summary>
/// Validates a BLS12-381 public key the way draft-irtf-cfrg-bbs-signatures-10 §4.2.4.6
/// (<c>octets_to_pubkey</c>, for G2) and draft-irtf-cfrg-bls-signature-05 §2.5
/// (<c>KeyValidate</c>, for either group) require: the bytes are the canonical compressed
/// encoding of a point on the curve, the point is in the prime-order subgroup, and it is not the
/// identity.
/// </summary>
/// <remarks>
/// <para>
/// The work is done by blst, through Nethermind.Crypto.Bls, which ships inside that package for
/// every supported runtime. The zkryptium library is never involved, so the result is the same
/// whether or not the native BBS library is present.
/// </para>
/// <para>
/// Decoding (<c>TryDecode</c>) enforces the encoding rules of draft-10 Appendix B.2.2: the
/// compression flag must be set; the flag combinations 0x20, 0x60 and 0xE0 are refused; an
/// encoding with the infinity flag must be all zeros otherwise; each coordinate must be below p;
/// and the point must satisfy the curve equation. It does <em>not</em> reject the identity or a
/// point outside the subgroup (except G1 points with x = 0, which blst refuses as not in the
/// group), so those two checks follow it. A rejected key costs no more than a valid one.
/// </para>
/// </remarks>
internal static class BlsPublicKeyValidator
{
    private const int G1Length = 48;
    private const int G2Length = 96;

    /// <summary>
    /// Returns <c>null</c> when <paramref name="publicKey"/> is a valid public key for
    /// <paramref name="keyType"/>, otherwise a short reason suitable for an exception message.
    /// </summary>
    /// <param name="keyType"><see cref="KeyType.Bls12381G1"/> or <see cref="KeyType.Bls12381G2"/>.</param>
    /// <param name="publicKey">The candidate public key.</param>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is not a BLS12-381 key type
    /// (a programming error in the caller, never caller input).</exception>
    internal static string? Problem(KeyType keyType, ReadOnlySpan<byte> publicKey)
    {
        return keyType switch
        {
            KeyType.Bls12381G1 => G1Problem(publicKey),
            KeyType.Bls12381G2 => G2Problem(publicKey),
            _ => throw new ArgumentException($"{keyType} is not a BLS12-381 key type.", nameof(keyType)),
        };
    }

    private static string? G1Problem(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != G1Length)
            return $"must be {G1Length} bytes, got {publicKey.Length}";

        var point = new Bls.P1Affine();
        if (!point.TryDecode(publicKey, out var error))
            return DecodeProblem(error);
        if (point.IsInf())
            return IdentityProblem;
        if (!point.InGroup())
            return SubgroupProblem;
        return null;
    }

    private static string? G2Problem(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != G2Length)
            return $"must be {G2Length} bytes, got {publicKey.Length}";

        var point = new Bls.P2Affine();
        if (!point.TryDecode(publicKey, out var error))
            return DecodeProblem(error);
        if (point.IsInf())
            return IdentityProblem;
        if (!point.InGroup())
            return SubgroupProblem;
        return null;
    }

    private const string IdentityProblem = "it is the identity point";
    private const string SubgroupProblem = "the point is not in the prime-order subgroup";

    private static string DecodeProblem(Bls.ERROR error) =>
        error == Bls.ERROR.POINTNOTONCURVE ? "not a point on the curve"
        : error == Bls.ERROR.POINTNOTINGROUP ? SubgroupProblem
        : "not the canonical compressed encoding of a point";
}
