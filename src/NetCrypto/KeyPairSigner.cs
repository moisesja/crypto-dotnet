using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// Wraps a raw <see cref="KeyPair"/> for in-memory signing (simple path).
/// </summary>
/// <remarks>
/// By default the signer <b>owns</b> the wrapped key pair: <see cref="Dispose"/> disposes it,
/// zeroizing the private key material. Pass <c>ownsKeyPair: false</c> to the three-argument
/// constructor when the key pair's lifecycle is managed elsewhere. Callers that never dispose
/// keep the pre-1.2.0 behavior unchanged. For ordinary signing the injected provider receives
/// a temporary private-key copy, which the signer wipes when the call finishes. Signing requires
/// the raw key length (48 bytes for P-384, 66 for P-521, 32 for the other supported types).
/// For a signing algorithm, a different length raises <see cref="ArgumentException"/> naming <c>privateKey</c> before
/// the provider is invoked, even if a custom provider accepts that representation.
/// Both signing methods check their cancellation token once, after the signer's own checks and
/// before the private key is borrowed or signing begins. For <see cref="SignDigestAsync"/> those
/// checks include the key type, which the key pair's public metadata answers. A key that is not
/// secp256k1 is therefore reported before the cancellation. A token cancelled by then throws
/// <see cref="OperationCanceledException"/>, and nothing is signed. A fault that only borrowing
/// the private key can reveal is not reached with a cancelled token. One example is a key pair
/// its owner disposed elsewhere. A signing call that has started is not interrupted.
/// </remarks>
public sealed class KeyPairSigner : ISigner, IRecoverableDigestSigner, IDisposable
{
    private readonly KeyPair _keyPair;
    private readonly ICryptoProvider _crypto;
    private readonly bool _ownsKeyPair;
    private volatile bool _disposed;

    /// <summary>
    /// Creates a signer that signs with the given key pair using the given crypto provider.
    /// The signer takes ownership of <paramref name="keyPair"/>: disposing the signer disposes
    /// (zeroizes) the key pair.
    /// </summary>
    public KeyPairSigner(KeyPair keyPair, ICryptoProvider crypto)
        : this(keyPair, crypto, ownsKeyPair: true)
    {
    }

    /// <summary>
    /// Creates a signer that signs with the given key pair using the given crypto provider.
    /// </summary>
    /// <param name="keyPair">The key pair to sign with.</param>
    /// <param name="crypto">The crypto provider that performs the signing.</param>
    /// <param name="ownsKeyPair">When true (the two-argument constructor's default), disposing
    /// the signer disposes — zeroizes — <paramref name="keyPair"/>; when false the caller keeps
    /// ownership of the key pair's lifecycle.</param>
    public KeyPairSigner(KeyPair keyPair, ICryptoProvider crypto, bool ownsKeyPair)
    {
        _keyPair = keyPair ?? throw new ArgumentNullException(nameof(keyPair));
        _crypto = crypto ?? throw new ArgumentNullException(nameof(crypto));
        _ownsKeyPair = ownsKeyPair;
    }

    /// <inheritdoc />
    public KeyType KeyType => _keyPair.KeyType;

    /// <inheritdoc />
    public ReadOnlyMemory<byte> PublicKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _keyPair.PublicKey;
        }
    }

    /// <inheritdoc />
    public string MultibasePublicKey
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _keyPair.MultibasePublicKey;
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// Unlike <see cref="SignDigestAsync"/>, this method does not check that the key pair's public
    /// half belongs to its private half. <see cref="ISigner"/> makes no such promise, and the check
    /// would cost either a verification per signature or a public-key derivation per signer. A
    /// pair from <see cref="DefaultKeyGenerator"/> always matches.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">The signer has been disposed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before
    /// signing began. A disposed signer reports that first; a fault that only borrowing the
    /// private key can reveal is not reached.</exception>
    public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();

        var sig = _keyPair.WithProviderKey(KeyStoreOperation.Sign,
            privateKey => _crypto.Sign(_keyPair.KeyType, privateKey, data.Span));
        return Task.FromResult(sig);
    }

    /// <inheritdoc />
    /// <remarks>
    /// Deterministic: this signer signs through <see cref="Secp256k1Recoverable.Sign"/>, with
    /// RFC 6979 nonces, so the same key and digest always give the same signature and recovery id.
    /// It reads both halves of the key pair in place, in one borrow, so no call copies the
    /// private key or a public half of any length. A public half that is neither 33 nor 65 bytes
    /// can never be what a secp256k1 signature recovers to, so it is refused before anything is
    /// signed. Otherwise, before returning, it checks that the signature recovers, over its own
    /// copy of the digest, to <see cref="PublicKey"/> byte for byte, as
    /// <see cref="IRecoverableDigestSigner"/> promises: as compressed SEC1 when the key pair's
    /// public half is 33 bytes, and as uncompressed SEC1 when it is 65. A <see cref="KeyPair"/> whose public half belongs to another
    /// key, or holds the right key in another encoding (hybrid <c>0x06</c>/<c>0x07</c>, raw
    /// <c>x‖y</c>, a stray prefix or trailing byte), therefore gets a
    /// <see cref="CryptographicException"/>, never a signature that does not recover to
    /// <see cref="PublicKey"/>.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">The signer has been disposed.</exception>
    /// <exception cref="CryptographicException">The signature does not recover to
    /// <see cref="PublicKey"/>: the key pair's public half belongs to another key, or is not a
    /// compressed (33-byte) or uncompressed (65-byte) SEC1 encoding.</exception>
    /// <exception cref="ArgumentException">The key pair's private key is not a valid secp256k1
    /// scalar (not 32 bytes, zero, or not below the curve order); the exception names
    /// <c>privateKey</c>, the key pair's, not a parameter of this method. A public half that is
    /// neither 33 nor 65 bytes is reported first, as <see cref="CryptographicException"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before
    /// signing began. A disposed signer, a digest that is not 32 bytes, and a key that is not
    /// secp256k1 are reported first; a fault that only borrowing the private key can reveal is
    /// not reached.</exception>
    public Task<RecoverableSignature> SignDigestAsync(ReadOnlyMemory<byte> digest32, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (digest32.Length != 32)
            throw new ArgumentException($"Digest must be 32 bytes, got {digest32.Length}.", nameof(digest32));
        if (_keyPair.KeyType != KeyType.Secp256k1)
            throw new NotSupportedException(
                $"Recoverable digest signing requires a secp256k1 key; this signer holds {_keyPair.KeyType}.");
        ct.ThrowIfCancellationRequested();

        // One snapshot of the digest, so the check below covers exactly the bytes that were signed.
        var digest = digest32.ToArray();

        // One borrow of both halves, in place. Reading KeyPair.PrivateKey would leave an unzeroed
        // private-key copy on the heap per signature, and reading KeyPair.PublicKey would copy a
        // public half of whatever length the pair's creator supplied, on every call.
        return Task.FromResult(_keyPair.WithKeyMaterial(
            (_, publicKey, privateKey) => SignAndCheck(publicKey, privateKey, digest)));
    }

    /// <summary>
    /// Signs <paramref name="digest"/> and checks the result against the key pair's public half,
    /// both read in place during one borrow. The interface promises a signature that recovers to
    /// <see cref="PublicKey"/>, and a <see cref="KeyPair"/>'s public half is whatever its creator
    /// supplied, so it is checked rather than assumed.
    /// </summary>
    private static RecoverableSignature SignAndCheck(
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> privateKey, byte[] digest)
    {
        // A secp256k1 signature recovers to a compressed (33-byte) or uncompressed (65-byte) SEC1
        // point. A public half of any other length can never match, so it is refused before
        // anything is signed for it.
        if (publicKey.Length is not (33 or 65))
            throw new CryptographicException(
                $"This signer's key pair holds a {publicKey.Length}-byte public half; a secp256k1 signature recovers " +
                "to a 33-byte compressed or 65-byte uncompressed SEC1 point, so it cannot recover to PublicKey.");

        var (signature, recoveryId) = Secp256k1Recoverable.Sign(privateKey, digest);
        try
        {
            return RecoverableSignatureCheck.CopyAndCheck(
                digest, publicKey, new RecoverableSignature(signature, recoveryId));
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException(
                "The signature does not recover to this signer's PublicKey: the key pair's public half belongs " +
                "to another key, or is not a compressed or uncompressed SEC1 encoding.", ex);
        }
    }

    /// <summary>
    /// Disposes the signer; when it owns the wrapped key pair (the default), the key pair is
    /// disposed too, zeroizing its private key material. Idempotent.
    /// </summary>
    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        if (_ownsKeyPair)
            _keyPair.Dispose();
    }
}
