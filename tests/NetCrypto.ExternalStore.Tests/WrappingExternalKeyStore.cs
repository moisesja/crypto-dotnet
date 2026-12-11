using NetCrypto;

namespace NetCrypto.ExternalStore.Tests;

/// <summary>
/// The smallest honest out-of-assembly <see cref="ICapableKeyStore"/>: it advertises exactly one
/// capability — Ed25519 import — and implements the routed import through
/// <see cref="TransferableKeyMaterial.Consume{T}"/>, in the shape issue #28 was raised from (a
/// BYOK ceremony that must read the private key exactly once to wrap it for a remote custodian,
/// then never see it again).
/// </summary>
/// <remarks>
/// <para>
/// Every other member throws: this is not a reference store and must never be mistaken for one.
/// The point of the type is the <em>compile</em>: an assembly with no
/// <c>InternalsVisibleTo</c> grant can implement the import half of the contract at all.
/// </para>
/// <para>
/// <b>The "wrap" is a stand-in, not cryptography.</b> A real custody provider would wrap under
/// AES-KWP + RSA-OAEP against the custodian's wrapping key. Here it is a keyed XOR, chosen
/// precisely because it is trivially invertible: a test can unwrap and assert the exact secret
/// bytes crossed the boundary, which is what distinguishes "the store read the key" from "the
/// store read a zeroized buffer".
/// </para>
/// </remarks>
public sealed class WrappingExternalKeyStore : ICapableKeyStore
{
    private static readonly DefaultKeyGenerator Generator = new();

    /// <summary>
    /// The import capability's advertised bound, which for <see cref="KeyStoreOperation.Import"/> is
    /// the UTF-8 length of the alias. The same constant drives the shared alias validator, so the
    /// store never stores an alias beyond the limit it publishes.
    /// </summary>
    public const int MaxAliasBytes = 256;

    private readonly object _gate = new();
    private readonly byte[] _wrappingKey;
    private readonly Action<bool>? _afterReplayMiss;
    private readonly Dictionary<string, (byte[] Wrapped, StoredKeyInfo Info)> _custody = [];
    private int _readerEntries;

    // FR-7b rule 5: mutation identity is (NamespaceId, KeyMutationKind, KeyOperationId) — this
    // store has one namespace and implements one mutation kind, so the ledger keys on the
    // operation id alone. The fingerprint is a value tuple (no delimiter-joined string, so no
    // field-boundary collisions) over what a replay is allowed to look at: alias, key type, and
    // the PUBLIC half. The private half is never part of it — a recognized replay must be
    // decided without reading the secret (rule 7).
    private readonly Dictionary<KeyOperationId, ((string Alias, KeyType KeyType, string PublicKeyHex) Fingerprint, KeyMutationResult Result)> _ledger = [];

    public WrappingExternalKeyStore(byte[] wrappingKey, Action<bool>? afterReplayMiss = null)
    {
        ArgumentNullException.ThrowIfNull(wrappingKey);
        if (wrappingKey.Length == 0)
            throw new ArgumentException("The wrapping key must not be empty.", nameof(wrappingKey));

        _wrappingKey = (byte[])wrappingKey.Clone();
        _afterReplayMiss = afterReplayMiss;
    }

    /// <summary>How many times a reader delegate of this store has been entered. Never above 1
    /// per import — the external-assembly counterpart of the library's internal read counter.</summary>
    public int ReaderEntries
    {
        get
        {
            lock (_gate)
                return _readerEntries;
        }
    }

    public KeyStoreNamespaceId NamespaceId { get; } = new("external-test");

    public Task<KeyStoreCapabilitySet> GetCapabilitiesAsync(CancellationToken ct = default) =>
        Task.FromResult(new KeyStoreCapabilitySet(
            "r1", [new KeyStoreCapability(KeyType.Ed25519, KeyStoreOperation.Import, null, MaxAliasBytes)]));

    /// <summary>
    /// The routed import. This method is the whole reason #28 exists: before the widening it
    /// could not be written outside the NetCrypto assembly at all.
    /// </summary>
    public Task<KeyMutationResult> ImportAsync(KeyImportRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        // The same alias rule as the lookup below, checked before the replay lookup and the read:
        // an alias GetInfoAsync would refuse can never be stored, and a refused import leaves the
        // material unread and usable. Like the reference store, the fault names `request`.
        RequireValidAlias(request.Alias, nameof(request));

        // The in-memory gate stands in for a real backend's atomic transaction. It serializes
        // the replay lookup, alias check, acceptance read, custody write, and receipt write, so
        // concurrent exact retries cannot both consume material or observe a partial commit.
        lock (_gate)
            return Task.FromResult(ImportLocked(request));
    }

    private KeyMutationResult ImportLocked(KeyImportRequest request)
    {
        // The idempotency decision comes first, from public material only. Reading KeyType /
        // PublicKey on consumed material throws the documented ObjectDisposedException.
        var fingerprint = (request.Alias, request.Material.KeyType,
            Convert.ToHexString(request.Material.PublicKey));

        if (_ledger.TryGetValue(request.OperationId, out var prior))
        {
            // Same operation id, different request: a conflict, never a silent overwrite or a
            // false success. The material was not accepted, so it stays usable for a retry
            // under a fresh id (FR-7b rule 5).
            if (prior.Fingerprint != fingerprint)
                throw new KeyStoreException(KeyStoreError.IdempotencyConflict,
                    "The operation id was already used for a different import request.");

            // Same operation id, same request: a genuine replay (the retry after a lost
            // acknowledgement). Destroy the material WITHOUT reading it (FR-7b rule 7) and
            // hand back the original receipt.
            request.Material.Discard();
            return prior.Result with { Replayed = true };
        }

        // Test-only scheduling probe. The bool proves the entire miss-to-commit path is under
        // the transaction gate; on a reverse-patched unsynchronized implementation the test
        // uses this point to hold every caller after the miss, making the regression failure
        // deterministic rather than scheduler-dependent.
        _afterReplayMiss?.Invoke(Monitor.IsEntered(_gate));

        // A fresh operation id colliding on the alias is a definite pre-acceptance failure:
        // refused BEFORE the read, so the material stays usable — the same duplicate-alias
        // signal the reference store documents.
        if (_custody.ContainsKey(request.Alias))
            throw new InvalidOperationException($"Key alias '{request.Alias}' already exists.");

        var instanceId = new KeyInstanceId($"inst-{request.Alias}");

        // The one sanctioned read. The delegate is this store's acceptance path; the material
        // latches unreadable on the way out whether or not the wrap below succeeds.
        KeyMaterialReader<(byte[] Wrapped, byte[] PublicKey, KeyType KeyType)> reader =
            (keyType, publicKey, privateKey) =>
            {
                _readerEntries++;

                // FR-7b obligation 13: the public key a store publishes is the verification
                // identity downstream code trusts, so it is derived from the secret rather than
                // believed from the caller's copy. Doing it here, inside the one read, is the
                // only chance — the buffer is gone the moment this returns. That an out-of-
                // assembly store can satisfy this obligation entirely through public API is part
                // of what #28 had to make true.
                using var derived = Generator.FromPrivateKey(keyType, privateKey);
                if (!derived.PublicKey.AsSpan().SequenceEqual(publicKey))
                    throw new ArgumentException(
                        "The transferred public key does not belong to the transferred private key.",
                        nameof(request));

                return (Wrap(privateKey), derived.PublicKey, keyType);
            };

        var accepted = request.Material.Consume(reader);

        var info = new StoredKeyInfo
        {
            Alias = request.Alias,
            KeyType = accepted.KeyType,
            PublicKey = accepted.PublicKey,
            InstanceId = instanceId,
        };
        var result = new KeyMutationResult(info, Replayed: false);

        // Both writes happen under _gate, so no concurrent caller can observe custody without
        // the receipt that makes an exact retry recognizable (or vice versa).
        _custody[request.Alias] = (accepted.Wrapped, info);
        _ledger[request.OperationId] = (fingerprint, result);

        return result;
    }

    /// <summary>Unwraps what custody holds — the test's proof that the true secret crossed.</summary>
    public byte[] Unwrap(string alias)
    {
        lock (_gate)
            return Wrap(_custody[alias].Wrapped);
    }

    private byte[] Wrap(ReadOnlySpan<byte> material)
    {
        var wrapped = new byte[material.Length];
        for (int i = 0; i < material.Length; i++)
            wrapped[i] = (byte)(material[i] ^ _wrappingKey[i % _wrappingKey.Length]);
        return wrapped;
    }

    // --- everything else is deliberately unimplemented; see the class remarks ---

    private static Task<T> NotThisStore<T>() =>
        throw new NotSupportedException("This store implements import only.");

    public Task<KeyMutationResult> GenerateAsync(KeyGenerateRequest request, CancellationToken ct = default) => NotThisStore<KeyMutationResult>();
    public Task<KeyDeleteResult> DeleteAsync(KeyDeleteRequest request, CancellationToken ct = default) => NotThisStore<KeyDeleteResult>();
    public Task<KeyMutationOutcome?> GetMutationOutcomeAsync(KeyMutationKind kind, KeyOperationId operationId, CancellationToken ct = default) => NotThisStore<KeyMutationOutcome?>();
    public Task<StoredKeyInfo?> GetInfoAsync(string alias, KeyInstanceId instanceId, CancellationToken ct = default) => NotThisStore<StoredKeyInfo?>();
    public Task<byte[]> SignAsync(KeySignRequest request, CancellationToken ct = default) => NotThisStore<byte[]>();
    public Task<byte[]> SignBbsAsync(KeyBbsSignRequest request, CancellationToken ct = default) => NotThisStore<byte[]>();
    public Task<byte[]> DeriveSharedSecretAsync(KeyAgreementRequest request, CancellationToken ct = default) => NotThisStore<byte[]>();
    public Task<RecoverableSignature> SignDigestAsync(KeySignDigestRequest request, CancellationToken ct = default) => NotThisStore<RecoverableSignature>();
    public Task<ISigner> CreateSignerAsync(string alias, KeyInstanceId instanceId, KeyStoreAlgorithmId algorithm, CancellationToken ct = default) => NotThisStore<ISigner>();

    // Discovery is implemented: every key in custody, with the instance id the import minted for
    // it, and the alias-only lookup through which a caller learns that id.
    public Task<IReadOnlyList<StoredKeyInfo>> ListKeysAsync(CancellationToken ct = default)
    {
        lock (_gate)
            return Task.FromResult<IReadOnlyList<StoredKeyInfo>>([.. _custody.Values.Select(entry => entry.Info)]);
    }

    public Task<StoredKeyInfo?> GetInfoAsync(string alias, CancellationToken ct = default)
    {
        // ICapableKeyStore.GetInfoAsync(alias): an invalid alias is an argument fault naming
        // `alias`, reported first; then the token; only a valid alias that holds nothing is null.
        RequireValidAlias(alias, nameof(alias));
        ct.ThrowIfCancellationRequested();
        lock (_gate)
            return Task.FromResult(_custody.TryGetValue(alias, out var entry) ? entry.Info : null);
    }

    // The one alias rule for import and lookup: non-null, non-empty, well-formed UTF-16 without
    // control characters, and at most MaxAliasBytes in UTF-8. Null is ArgumentNullException,
    // anything else ArgumentException, both naming paramName.
    private static void RequireValidAlias(string alias, string paramName)
    {
        ArgumentException.ThrowIfNullOrEmpty(alias, paramName);
        for (var i = 0; i < alias.Length; i++)
        {
            if (char.IsHighSurrogate(alias[i]) && i + 1 < alias.Length && char.IsLowSurrogate(alias[i + 1]))
            {
                i++;
                continue;
            }
            if (char.IsControl(alias[i]) || char.IsSurrogate(alias[i]))
                throw new ArgumentException("The alias must be well-formed UTF-16 without control characters.", paramName);
        }

        // Measured after the well-formedness check, so the count is of the alias's real encoding.
        var byteCount = System.Text.Encoding.UTF8.GetByteCount(alias);
        if (byteCount > MaxAliasBytes)
            throw new ArgumentException(
                $"The alias is {byteCount} UTF-8 bytes; this store accepts at most {MaxAliasBytes}.", paramName);
    }
}
