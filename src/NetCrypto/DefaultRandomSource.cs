using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// Default implementation of <see cref="IRandomSource"/>: random bytes from the platform's
/// cryptographically secure generator.
/// </summary>
/// <remarks>
/// <para>
/// A wrapper over the BCL <see cref="RandomNumberGenerator"/>, so consumers depend on NetCrypto
/// rather than binding to <c>System.Security.Cryptography</c> directly. What stands behind that
/// generator is the platform's choice: CNG on Windows, OpenSSL on Linux, the system's
/// CommonCrypto on macOS.
/// </para>
/// <para>
/// This is the only place NetCrypto's own code calls that generator: its managed draws (the
/// secp256k1 and BLS12-381 key generation paths of <see cref="DefaultKeyGenerator"/>) come
/// through this type.
/// </para>
/// <para>
/// Stateless and thread-safe; one instance may be shared by any number of callers.
/// </para>
/// </remarks>
public sealed class DefaultRandomSource : IRandomSource
{
    /// <inheritdoc />
    /// <exception cref="CryptographicException">The platform's generator failed.</exception>
    public void Fill(Span<byte> destination) => RandomNumberGenerator.Fill(destination);
}
