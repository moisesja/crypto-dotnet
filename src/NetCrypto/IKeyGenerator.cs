namespace NetCrypto;

/// <summary>Generates, restores and derives cryptographic key pairs.</summary>
/// <remarks>
/// A <see cref="KeyPair"/> an implementation returns belongs to the caller, which may dispose it
/// at any time. The request-based <c>GenerateAsync</c> and <c>ImportAsync</c> of
/// <see cref="CapableInMemoryKeyStore"/> check its shape, copy it, and dispose it. An implementation must not keep
/// using, or return again, a pair it has returned.
/// </remarks>
public interface IKeyGenerator
{
    /// <summary>Generate a new random key pair for the given key type.</summary>
    /// <exception cref="DllNotFoundException">The default BLS implementation cannot load blst for key generation.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is outside the enum.
    /// <see cref="DefaultKeyGenerator"/> names <paramref name="keyType"/>.</exception>
    KeyPair Generate(KeyType keyType);

    /// <summary>Restore a key pair from an existing private key.</summary>
    /// <exception cref="DllNotFoundException">The default BLS implementation cannot load blst
    /// when importing a 32-byte private key.</exception>
    /// <exception cref="ArgumentException"><paramref name="keyType"/> is outside the enum, or
    /// <paramref name="privateKey"/> is not a valid private key for it.
    /// <see cref="DefaultKeyGenerator"/> names the parameter at fault, <paramref name="keyType"/>
    /// when both are.</exception>
    KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey);

    /// <summary>
    /// Create a public-only key reference from a public key in its canonical encoding
    /// (compressed SEC1 point for the NIST and secp256k1 types, compressed point for BLS12-381).
    /// Implementations validate the length; for the NIST and secp256k1 types, curve membership;
    /// and for <see cref="KeyType.Bls12381G1"/> and <see cref="KeyType.Bls12381G2"/>, that the key
    /// is the canonical compressed encoding of a point in the prime-order subgroup other than the
    /// identity (draft-irtf-cfrg-bbs-signatures-10 §4.2.4.6; <c>KeyValidate</c> in
    /// draft-irtf-cfrg-bls-signature). They throw <see cref="ArgumentException"/> with parameter
    /// name <c>publicKey</c> on invalid input.
    /// </summary>
    /// <exception cref="TypeInitializationException">The default BLS validator reached the native
    /// point check and Nethermind.Crypto.Bls could not initialize, for example because blst could not load.</exception>
    PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey);

    /// <summary>Derive an X25519 key agreement key from an Ed25519 key pair.</summary>
    KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair);

    /// <summary>
    /// Derive an X25519 public key from an Ed25519 public key using the birational map.
    /// Used during did:key resolution when only the public key is available.
    /// </summary>
    PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey);
}
