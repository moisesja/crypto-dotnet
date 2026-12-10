using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// Dictionary-backed key store for unit tests and development. NOT for production use.
/// </summary>
/// <remarks>
/// <para>
/// The store owns the private key material it holds: <see cref="DeleteAsync"/> zeroizes the
/// evicted key pair (delete destroys the key, it does not merely unlist it) and
/// <see cref="Dispose"/> zeroizes every remaining pair. Consequently a <see cref="KeyPair"/>
/// handed to <see cref="ImportAsync"/> is owned by the store from that point on — do not keep
/// using it independently, and do not import the same instance under two aliases. Deleting or
/// disposing concurrently with an in-flight operation on the same alias is a race the caller
/// must avoid. For signing and key agreement, the injected provider receives a temporary copy
/// of the private key, which the store wipes on return or exception. Both operations require
/// the raw key length (48 bytes for P-384, 66 for P-521, 32 for the other supported types).
/// For a supported operation, a different length raises <see cref="ArgumentException"/> naming <c>privateKey</c> before
/// the provider is invoked, including when using a signer created by the store.
/// </para>
/// <para>
/// Every operation checks its cancellation token once, after argument validation and the
/// disposal check and before it reads, stores, generates, or deletes a key or invokes a
/// provider. A token cancelled by then throws <see cref="OperationCanceledException"/> and the
/// call has no effect: a key pair passed to <see cref="ImportAsync"/> stays the caller's. A fault
/// that depends on the stored key or that only the generator or provider can detect — a missing
/// alias, a malformed peer key, a stored key that cannot do ECDH — is not reached. A provider
/// call in progress is not interrupted.
/// </para>
/// </remarks>
public sealed class InMemoryKeyStore : IKeyStore, IDisposable
{
    // Not readonly: Dispose swaps in an empty dictionary to drop its references to the pairs.
    private ConcurrentDictionary<string, (KeyPair KeyPair, StoredKeyInfo Info)> _keys = new();
    private readonly IKeyGenerator _keyGenerator;
    private readonly ICryptoProvider _cryptoProvider;
    private volatile bool _disposed;

    /// <summary>Creates an in-memory key store backed by the given key generator and crypto provider.</summary>
    public InMemoryKeyStore(IKeyGenerator keyGenerator, ICryptoProvider cryptoProvider)
    {
        _keyGenerator = keyGenerator ?? throw new ArgumentNullException(nameof(keyGenerator));
        _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));
    }

    /// <inheritdoc />
    public Task<StoredKeyInfo> GenerateAsync(string alias, KeyType keyType, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(alias);
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();

        var keyPair = _keyGenerator.Generate(keyType);

        // A pair the dictionary does not hold under this alias is this call's to wipe, so a
        // failure destroys it rather than orphan it: a duplicate alias, and an exception such as
        // an interrupted wait for one of the dictionary's own locks (#122). TryAdd can also throw
        // after it has stored the entry, when an interrupt ends its wait to grow the table, so the
        // cleanup asks the dictionary (a lock-free read) rather than trusting that TryAdd
        // returned false.
        var added = false;
        try
        {
            var info = new StoredKeyInfo
            {
                Alias = alias,
                KeyType = keyType,
                PublicKey = keyPair.PublicKey
            };

            added = _keys.TryAdd(alias, (keyPair, info));
            if (!added)
                throw new InvalidOperationException($"Key alias '{alias}' already exists.");

            return Task.FromResult(info);
        }
        finally
        {
            if (!added && !(_keys.TryGetValue(alias, out var stored) && ReferenceEquals(stored.KeyPair, keyPair)))
                keyPair?.Dispose();
        }
    }

    /// <inheritdoc />
    public Task<StoredKeyInfo> ImportAsync(string alias, KeyPair keyPair, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(alias);
        ArgumentNullException.ThrowIfNull(keyPair);
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();

        var info = new StoredKeyInfo
        {
            Alias = alias,
            KeyType = keyPair.KeyType,
            PublicKey = keyPair.PublicKey
        };

        if (!_keys.TryAdd(alias, (keyPair, info)))
            throw new InvalidOperationException($"Key alias '{alias}' already exists.");

        return Task.FromResult(info);
    }

    /// <inheritdoc />
    public Task<StoredKeyInfo?> GetInfoAsync(string alias, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(alias);
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();

        if (_keys.TryGetValue(alias, out var entry))
            return Task.FromResult<StoredKeyInfo?>(entry.Info);

        return Task.FromResult<StoredKeyInfo?>(null);
    }

    /// <inheritdoc />
    public Task<byte[]> SignAsync(string alias, ReadOnlyMemory<byte> data, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(alias);
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();

        if (!_keys.TryGetValue(alias, out var entry))
            throw new KeyNotFoundException($"Key alias '{alias}' not found.");

        var signature = entry.KeyPair.WithProviderKey(KeyStoreOperation.Sign,
            privateKey => _cryptoProvider.Sign(entry.KeyPair.KeyType, privateKey, data.Span));
        return Task.FromResult(signature);
    }

    /// <inheritdoc />
    public Task<RecoverableSignature> SignDigestAsync(string alias, ReadOnlyMemory<byte> digest32, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(alias);
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (digest32.Length != 32)
            throw new ArgumentException($"Digest must be 32 bytes, got {digest32.Length}.", nameof(digest32));
        ct.ThrowIfCancellationRequested();

        if (!_keys.TryGetValue(alias, out var entry))
            throw new KeyNotFoundException($"Key alias '{alias}' not found.");
        if (entry.KeyPair.KeyType != KeyType.Secp256k1)
            throw new NotSupportedException(
                $"Recoverable digest signing requires a secp256k1 key; alias '{alias}' holds {entry.KeyPair.KeyType}.");

        // Borrow instead of reading KeyPair.PrivateKey: the clone-per-read getter would leave one
        // unzeroed private-key copy on the heap per signature.
        var (signature, recoveryId) = entry.KeyPair.WithPrivateKey(
            privateKey => Secp256k1Recoverable.Sign(privateKey, digest32.Span));
        return Task.FromResult(new RecoverableSignature(signature, recoveryId));
    }

    /// <inheritdoc />
    public Task<ISigner> CreateSignerAsync(string alias, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(alias);
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();

        if (!_keys.TryGetValue(alias, out var entry))
            throw new KeyNotFoundException($"Key alias '{alias}' not found.");

        ISigner signer = new KeyStoreSigner(this, alias, entry.Info.KeyType, entry.Info.PublicKey);
        return Task.FromResult(signer);
    }

    /// <inheritdoc />
    public Task<byte[]> DeriveSharedSecretAsync(string alias, ReadOnlyMemory<byte> peerPublicKey, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(alias);
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();

        if (!_keys.TryGetValue(alias, out var entry))
            throw new KeyNotFoundException($"Key alias '{alias}' not found.");

        // The stored private scalar is read here but never returned: only the raw shared secret Z
        // leaves the store, mirroring SignAsync. A real HSM-backed store runs the agreement in-enclave.
        byte[] z;
        try
        {
            z = entry.KeyPair.WithProviderKey(KeyStoreOperation.KeyAgreement,
                privateKey => _cryptoProvider.DeriveSharedSecret(entry.KeyPair.KeyType, privateKey, peerPublicKey.Span));
        }
        catch (ArgumentException ex) when (ex.ParamName == "publicKey")
        {
            // The provider validates the peer key under its own parameter name ("publicKey"). Re-surface
            // it under THIS method's parameter so the caller sees the argument it actually passed; the
            // provider's detailed message is preserved on the inner exception. (A non-ECDH stored key
            // throws with ParamName "keyType" and is intentionally left to propagate unchanged.)
            throw new ArgumentException(
                "The peer public key is invalid for the stored key's algorithm.", nameof(peerPublicKey), ex);
        }
        catch (CryptographicException ex)
        {
            // A peer point that is the right length but unusable — off-curve, low-order, or with
            // no solution on the curve — reaches the platform/NSec backend and comes back as a
            // CryptographicException. NFR-3 reserves that type for genuine crypto failures and
            // forbids it doubling as the catch-all for malformed input, so it is re-surfaced as
            // the parameter-named ArgumentException this method's contract already promises.
            throw new ArgumentException(
                "The peer public key is invalid for the stored key's algorithm.", nameof(peerPublicKey), ex);
        }
        return Task.FromResult(z);
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<string>> ListAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();

        IReadOnlyList<string> aliases = _keys.Keys.ToList();
        return Task.FromResult(aliases);
    }

    /// <inheritdoc />
    public Task<bool> DeleteAsync(string alias, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(alias);
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();

        var removed = _keys.TryRemove(alias, out var entry);
        if (removed)
            entry.KeyPair.Dispose(); // delete destroys the key material, not just the directory entry
        return Task.FromResult(removed);
    }

    /// <summary>
    /// Zeroizes every stored key pair and marks the store disposed. Idempotent; subsequent
    /// operations throw <see cref="ObjectDisposedException"/>.
    /// </summary>
    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;

        // Keys, TryRemove and Clear take the dictionary's internal locks, and a wait for one can be
        // ended by an interrupt after the store is already marked disposed, leaving its keys
        // unwiped for good (#122). So the dictionary is detached with an atomic swap, which waits
        // for nothing, and wiped by enumerating it, which takes no lock; KeyPair.Dispose waits
        // through an interrupt itself. The store then holds no reference to a disposed pair, so a
        // signer that outlives the store does not keep the pairs alive (PR #124 review).
        var keys = Interlocked.Exchange(ref _keys, new ConcurrentDictionary<string, (KeyPair KeyPair, StoredKeyInfo Info)>());
        foreach (var entry in keys)
            entry.Value.KeyPair.Dispose();
    }
}
