using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// Wraps a raw <see cref="KeyPair"/> for in-memory signing (simple path).
/// </summary>
/// <remarks>
/// By default the signer <b>owns</b> the wrapped key pair: <see cref="Dispose"/> disposes it,
/// zeroizing its backing arrays. Pass <c>ownsKeyPair: false</c> to the three-argument
/// constructor when the key pair's lifecycle is managed elsewhere. Callers that never dispose
/// keep the pre-1.2.0 behavior unchanged. Both signing methods take a temporary private-key
/// snapshot under the pair's lock and release that acquisition before signing.
/// A signing call can finish after the pair is disposed. Each path wipes its private snapshot
/// after signing returns or throws. Ordinary calls that share a key pair can invoke the injected
/// provider concurrently. Signing requires
/// the raw key length (48 bytes for P-384, 66 for P-521, 32 for the other supported types).
/// For a signing algorithm, a different length raises <see cref="ArgumentException"/> naming <c>privateKey</c> before
/// the provider is invoked, even if a custom provider accepts that representation. For
/// <see cref="KeyType.X25519"/>, which has no signing algorithm, a key of a different length in a live
/// pair instead makes <see cref="SignAsync"/> raise the <see cref="ArgumentException"/> that
/// <see cref="DefaultCryptoProvider"/> raises for that key type, naming <c>keyType</c>, the key pair's,
/// not a parameter of this class. A 32-byte X25519 key reaches the provider, and
/// <see cref="DefaultCryptoProvider"/> rejects it the same way. A key type outside the enum is refused
/// in a live pair before the provider is invoked, whatever the key's length, with the
/// <see cref="ArgumentException"/> <see cref="DefaultCryptoProvider"/> raises for that value, also
/// naming <c>keyType</c>. (<see cref="SignDigestAsync"/>,
/// after its own disposal and digest-length checks, refuses any key that is not secp256k1 with
/// <see cref="NotSupportedException"/>.)
/// Both signing methods check their cancellation token once, after the signer's own checks and
/// before the private-key snapshot or signing begins. For <see cref="SignDigestAsync"/> those
/// checks include the key type, which the key pair's public metadata answers. A key that is not
/// secp256k1 is therefore reported before the cancellation. A token cancelled by then throws
/// <see cref="OperationCanceledException"/>, and nothing is signed. Cancellation takes
/// precedence over faults during the snapshot, such as a key pair disposed by its owner. A signing call that has started is not interrupted.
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
    /// <remarks>The key pair's <see cref="KeyPair.MultibasePublicKey"/>, which says how to decode it.</remarks>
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
    /// <exception cref="ObjectDisposedException">The signer is disposed at entry, which is
    /// reported before any check on the key itself, or the key pair is disposed when the snapshot
    /// acquires its lock. An in-flight provider call can finish after
    /// the pair is disposed because it has its own temporary key copy.</exception>
    /// <exception cref="ThreadInterruptedException">The calling thread was interrupted while
    /// waiting to take the key pair's lock.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before
    /// signing began. A disposed signer is reported first. Cancellation takes precedence over
    /// faults during the private-key snapshot.</exception>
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
    /// It validates the lengths and copies both key halves under the pair's lock, then releases
    /// the lock before signing. The 32-byte private snapshot is wiped when signing returns or
    /// throws. A public half whose length is neither 33 nor 65 bytes is refused before signing.
    /// Before returning, it checks that the signature recovers over its own copy of the digest
    /// to the public snapshot byte for byte, as <see cref="IRecoverableDigestSigner"/> promises.
    /// It uses compressed SEC1 when the key
    /// pair's public half is 33 bytes, and as uncompressed SEC1 when it is 65. A
    /// <see cref="KeyPair"/> whose public half belongs to another
    /// key, or holds the right key in another encoding (hybrid <c>0x06</c>/<c>0x07</c>, raw
    /// <c>x‖y</c>, a stray prefix or trailing byte), therefore gets a
    /// <see cref="CryptographicException"/>, never a signature that does not recover to
    /// <see cref="PublicKey"/>.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">The signer is disposed at entry or the key pair
    /// is disposed when the snapshot acquires its lock. Once the snapshot is taken, signing and
    /// recovery verification can finish after the pair is disposed.</exception>
    /// <exception cref="ThreadInterruptedException">The calling thread was interrupted while
    /// waiting to take the key pair's lock.</exception>
    /// <exception cref="CryptographicException">The key pair's public half is neither 33 nor 65
    /// bytes, refused before anything is signed; or the signature does not recover to
    /// <see cref="PublicKey"/>, because the public half belongs to another key or is not a
    /// compressed or uncompressed SEC1 encoding of this one.</exception>
    /// <exception cref="ArgumentException">The key pair's private key is not a valid secp256k1
    /// scalar (not 32 bytes, zero, or not below the curve order); the exception names
    /// <c>privateKey</c>, the key pair's, not a parameter of this method. A public half that is
    /// neither 33 nor 65 bytes is reported first, as <see cref="CryptographicException"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before
    /// signing began. A disposed signer, a digest that is not 32 bytes, and a key that is not
    /// secp256k1 are reported first. Cancellation takes precedence over faults during the
    /// snapshot or signing, such as a disposed pair or an invalid public length or private
    /// scalar.</exception>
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

        Span<byte> privateKey = stackalloc byte[Secp256k1Recoverable.PrivateKeySizeBytes];
        Span<byte> publicKey = stackalloc byte[Secp256k1Recoverable.UncompressedPublicKeySizeBytes];
        int publicKeyLength;
        byte[] signature;
        int recoveryId;
        try
        {
            publicKeyLength = _keyPair.CopyRecoverableSigningKey(privateKey, publicKey);
            (signature, recoveryId) = Secp256k1Recoverable.Sign(privateKey, digest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }

        // The interface promises a signature that recovers to PublicKey, and a KeyPair's public
        // half is whatever its creator supplied, so it is checked rather than assumed, with the
        // lock released.
        try
        {
            return Task.FromResult(RecoverableSignatureCheck.CopyAndCheck(
                digest, publicKey[..publicKeyLength], new RecoverableSignature(signature, recoveryId)));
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
    /// disposed too, zeroizing its backing arrays. In-flight signing can finish with a snapshot.
    /// Idempotent.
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
