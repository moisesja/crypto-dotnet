using System.Security.Cryptography;
using System.Text;
using NetCrypto;

/// <summary>
/// An example <see cref="IBbsHolderStateStore"/> that protects holder records at rest. NetCrypto hands a store
/// plaintext records, so encrypting them is the store's job. This one seals each record with AES-256-GCM before
/// passing it to an inner store, and binds the record id as associated data, so a record moved to another id
/// fails to open.
/// </summary>
/// <remarks>
/// The sample generates its key in memory. A real wallet gets it from the platform: an OS keychain or keystore,
/// DPAPI, or a data key unwrapped by a KMS. The inner store can then be any blob store: files, a database, cloud
/// storage. Sealing gives confidentiality and binds each record to its id. It does not detect rollback: a deleted
/// or older sealed record restored under its id opens again.
/// </remarks>
internal sealed class SealedHolderStateStore(IBbsHolderStateStore inner, byte[] key) : IBbsHolderStateStore
{
    private const int NonceSize = AesGcmCipher.NonceSizeBytes;
    private const int TagSize = AesGcmCipher.TagSizeBytes;

    public async Task CreateAsync(string id, ReadOnlyMemory<byte> record, CancellationToken ct = default)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var (ciphertext, tag) = AesGcmCipher.Encrypt(key, nonce, record.Span, Encoding.UTF8.GetBytes(id));
        byte[] sealedRecord = [.. nonce, .. tag, .. ciphertext];
        await inner.CreateAsync(id, sealedRecord, ct);
    }

    public async Task<byte[]?> ReadAsync(string id, CancellationToken ct = default)
    {
        var sealedRecord = await inner.ReadAsync(id, ct);
        if (sealedRecord is null)
            return null;
        if (sealedRecord.Length < NonceSize + TagSize)
            throw new CryptographicException("The sealed record is truncated.");
        var plaintext = AesGcmCipher.Decrypt(key, sealedRecord.AsSpan(0, NonceSize), sealedRecord.AsSpan(NonceSize + TagSize),
            sealedRecord.AsSpan(NonceSize, TagSize), Encoding.UTF8.GetBytes(id));
        // Hand NetCrypto a fresh pinned array, which it owns and wipes, and wipe the decrypted copy at once.
        var pinned = GC.AllocateArray<byte>(plaintext.Length, pinned: true);
        plaintext.CopyTo(pinned, 0);
        CryptographicOperations.ZeroMemory(plaintext);
        return pinned;
    }

    public Task<bool> DeleteAsync(string id, CancellationToken ct = default) => inner.DeleteAsync(id, ct);
}
