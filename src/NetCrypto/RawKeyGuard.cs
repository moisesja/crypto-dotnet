using Bls = Nethermind.Crypto.Bls;

namespace NetCrypto;

/// <summary>
/// Up-front validation for raw key/scalar byte inputs, shared by <see cref="DefaultCryptoProvider"/>
/// and <see cref="DefaultKeyGenerator"/>. Converts a malformed caller input into a parameter-named
/// <see cref="System.ArgumentException"/> <em>before</em> it reaches a cryptographic backend that
/// would otherwise surface a non-contract exception — NSec's <c>FormatException</c>, Nethermind
/// BLS's <c>BlsException</c>, or a platform <c>CryptographicException</c> on EC key import (NFR-3:
/// bad input must produce <c>ArgumentException</c>, never a leaked backend type).
/// </summary>
internal static class RawKeyGuard
{
    // When a caller-constructed pair is invalid in both ways, preserve the operation's original diagnostic.
    internal static ArgumentException InvalidProviderKey(KeyType keyType, KeyStoreOperation operation, int size) =>
        KeyStoreAlgorithmTable.All.Any(spec => spec.KeyType == keyType && spec.Operation == operation)
            ? new ArgumentException($"A {keyType} private key must be {size} bytes.", "privateKey")
            : UnsupportedOperation(keyType, operation);

    // Every arm names keyType: the public parameter of ICryptoProvider.Sign and DeriveSharedSecret
    // that carries the key type the operation cannot use (NFR-3).
    internal static ArgumentException UnsupportedOperation(KeyType keyType, KeyStoreOperation operation) =>
        operation switch
        {
            KeyStoreOperation.KeyAgreement => new ArgumentException(
                $"Key type {keyType} is not ECDH-capable. Supported: X25519, P-256, P-384, P-521.", nameof(keyType)),
            KeyStoreOperation.Sign when keyType == KeyType.X25519 =>
                new ArgumentException("X25519 is a key agreement algorithm, not a signing algorithm.", nameof(keyType)),
            _ => new ArgumentException($"Unsupported key type for signing: {keyType}", nameof(keyType))
        };

    /// <summary>
    /// Throw a parameter-named <see cref="System.ArgumentException"/> if <paramref name="value"/>
    /// is not exactly <paramref name="expected"/> bytes long.
    /// </summary>
    internal static void RequireLength(ReadOnlySpan<byte> value, int expected, string paramName, string label)
    {
        if (value.Length != expected)
            throw new ArgumentException(
                $"{label} must be {expected} bytes, but was {value.Length}.", paramName);
    }

    internal static void LoadBlsSecretKey(Bls.SecretKey sk, ReadOnlySpan<byte> privateKey)
    {
        RequireLength(privateKey, 32, nameof(privateKey), "BLS12-381 private key");
        try
        {
            sk.FromBendian(privateKey);
        }
        catch (Bls.BlsException ex)
        {
            throw new ArgumentException("Invalid BLS12-381 private key.", nameof(privateKey), ex);
        }
    }
}
