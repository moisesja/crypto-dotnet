using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

// RS0026 (do not add multiple overloads with optional parameters) guards against an added
// overload silently changing how existing source resolves. It cannot apply here: every member
// below is on a type introduced in this release, so there is no existing source calling it, and
// the request-bearing overloads take types that did not exist before either. The legacy
// IKeyStore overloads they sit beside are inherited unchanged — IKeyStore itself gains no
// member, which is the whole point of shipping this as a derived interface.
#pragma warning disable RS0026

namespace NetCrypto;

/// <summary>
/// The reference <see cref="ICapableKeyStore"/>: a dictionary-backed store implementing the
/// whole custody contract end to end. For unit tests, development, and as executable
/// documentation for authors of real backends (Azure Key Vault, AWS KMS, PKCS#11). NOT for
/// production use.
/// </summary>
/// <remarks>
/// <para>
/// It is deliberately a sibling of <see cref="InMemoryKeyStore"/> rather than a change to it:
/// its request-based operations add capability and instance checks. Both stores own the key
/// material they hold. Deletion destroys the key and disposal zeroizes what remains.
/// </para>
/// <para>
/// What it demonstrates, in the order a backend author will need it: GUID-based
/// <see cref="KeyInstanceId"/>s that make alias rebinding detectable; namespace enforcement on
/// every member, including the inherited <see cref="IKeyStore"/> ones; a mutation ledger keyed
/// by <c>(namespace, kind, operation id)</c> holding a canonical request fingerprint next to
/// each receipt; <see cref="TransferableKeyMaterial"/> acceptance with pinned-buffer
/// zeroization; the ECDSA encoding identifiers wired through the format-bearing
/// <see cref="ICryptoProvider.Sign(KeyType, ReadOnlySpan{byte}, ReadOnlySpan{byte}, EcdsaSignatureFormat)"/>
/// overload; and BBS advertised only when the process can actually perform it.
/// </para>
/// <para>
/// For signing and key agreement, each injected provider receives a temporary copy of the private key. The
/// store wipes that copy on success or failure and keeps the stored key isolated from writes.
/// Provider-backed signing (including BBS) and agreement require the raw key length: 48 bytes
/// for P-384, 66 for P-521 and 32 for the other supported types. For a supported operation, a different
/// length is rejected before provider invocation. The request-based overloads report
/// <see cref="KeyStoreError.Unavailable"/>. The alias-based overloads throw
/// <see cref="ArgumentException"/> naming <c>privateKey</c>. Recoverable digest signing
/// (<see cref="SignDigestAsync(KeySignDigestRequest, CancellationToken)"/>) involves no injected
/// provider: the library's own <see cref="Secp256k1Recoverable.Sign"/> reads the stored key in
/// place, and the store checks its result like any other.
/// </para>
/// <para>
/// Request-based signing, BBS signing, and agreement report provider argument faults naming
/// <c>privateKey</c> and provider-thrown <see cref="KeyStoreException"/> instances as
/// <see cref="KeyStoreError.Unavailable"/> with no outer retry hint. The original exception is
/// retained for diagnosis. For agreement, a provider argument fault naming <c>publicKey</c>
/// is reported as an argument fault on the request.
/// </para>
/// <para>
/// <b>Threading.</b> Every operation takes the backend's single lock, so operations against one
/// backend are serialized — including the signature computation itself. That is the correct
/// trade for a reference implementation: the idempotency contract requires ledger read,
/// decision, and commit to be one indivisible step, and a finer-grained scheme is exactly where
/// that would break. A real backend gets its atomicity from its own transaction.
/// </para>
/// <para>
/// <b>Cancellation.</b> Discovery, the queries (<see cref="GetInfoAsync(string, KeyInstanceId, CancellationToken)"/>,
/// <see cref="GetMutationOutcomeAsync"/> and <see cref="ListKeysAsync"/>), signing, recoverable
/// digest signing, BBS signing, key agreement, signer creation
/// (<see cref="CreateSignerAsync(string, KeyInstanceId, KeyStoreAlgorithmId, CancellationToken)"/>),
/// and every inherited <see cref="IKeyStore"/> member check the token after the checks the store
/// makes on the call itself (arguments, store disposal, algorithm, capability, input bounds) and
/// before they copy the input for the provider, read a stored key, generate a key, or invoke a
/// provider. All of them except discovery, which does not touch the backend, report a disposed
/// backend at that check, before the cancellation. Each of them that then takes the backend
/// lock checks again once it holds the lock: store disposal, then backend disposal, then the
/// token. So a store or backend disposed while the call waited is reported, and a token
/// cancelled while it waited is honored. The exception is the legacy
/// <see cref="GenerateAsync(string, KeyType, CancellationToken)"/>: it generates the key before
/// it takes the lock, so it checks the token only before it generates, and under the lock it
/// re-checks disposal only. A token found cancelled at either check throws
/// <see cref="OperationCanceledException"/> and the call has no effect;
/// a <see cref="KeyPair"/> passed to the legacy import stays the caller's. The store's own
/// checks take precedence, so an invalid request still reports its own fault with a cancelled
/// token. A fault that only the stored key or the provider can reveal — an alias that holds no
/// key, a stored key that cannot perform the operation, a peer key that is not a valid point for
/// the curve — is not reached. Providers, and the recoverable digest signer, take no token, so
/// once one has been invoked the store does not stop the call for cancellation. The request-based mutations instead check the
/// token only inside the backend lock, after the replay lookup and before anything changes, so a
/// recognized replay is still answered (see the cancellation rule on
/// <see cref="ICapableKeyStore"/>). They check it twice there: before they read the injected
/// clock, and again once it has returned, so a token cancelled while the clock ran is honored
/// too, if the store and backend are still live. They too re-check store and backend disposal first thing
/// under the lock, before the replay lookup, so a store or backend disposed while one waited is
/// reported before any read or change. A transferred import's material is then left unread and
/// still the caller's.
/// </para>
/// <para>
/// <b>Keys the legacy generate does not keep.</b> The legacy
/// <see cref="GenerateAsync(string, KeyType, CancellationToken)"/> generates its key pair before
/// it takes the lock. The pair stays the method's to wipe until the backend stores it. Any
/// failure between generation and storage disposes it, so its private key is wiped rather than
/// abandoned. That covers a store or backend disposed in that window (for example while the call
/// waits for the lock), an alias that already exists, and an exception such as an interrupted
/// wait.
/// </para>
/// <para>
/// <b>Which errors it can raise.</b> Of the portable taxonomy, this store produces
/// <see cref="KeyStoreError.Unsupported"/>, <see cref="KeyStoreError.IdempotencyConflict"/>,
/// and <see cref="KeyStoreError.Unavailable"/> (for a provider, digest-signer, key-generator or
/// time-provider failure, including a backend result that fails a return-path check). It never produces
/// <see cref="KeyStoreError.AccessDenied"/>, <see cref="KeyStoreError.Throttled"/>, or
/// <see cref="KeyStoreError.OutcomeUnknown"/>: there is no remote call to be denied, throttled,
/// or lost, and its commit is a single locked write, so an accepted mutation is never
/// ambiguous. Callers must still handle all six — a real backend produces them all.
/// </para>
/// </remarks>
public sealed class CapableInMemoryKeyStore : ICapableKeyStore, IDisposable
{
    /// <summary>The namespace a store created without an explicit one operates in.</summary>
    internal const string DefaultNamespaceValue = "default";

    internal const int MaxAliasBytes = 512;
    internal const int MaxSignInputBytes = 1024 * 1024;
    internal const int MaxAgreementInputBytes = 256;
    internal const int MaxBbsInputBytes = 1024 * 1024;
    internal const int MaxBbsMessageCount = 4096;

    /// <summary>The <see cref="KeyStoreOperation.SignDigest"/> bound: a digest is always exactly 32 bytes.</summary>
    internal const int MaxDigestInputBytes = 32;

    // Two snapshots, because the only thing that varies is whether this process can do BBS —
    // and IBbsCryptoProvider.IsAvailable is fixed for the process lifetime, which is what makes
    // a per-instance-stable Revision honest.
    private static readonly KeyStoreCapabilitySet CapabilitiesWithBbs = BuildCapabilities(bbsAvailable: true);
    private static readonly KeyStoreCapabilitySet CapabilitiesWithoutBbs = BuildCapabilities(bbsAvailable: false);

    private readonly InMemoryKeyStoreBackend _backend;
    private readonly bool _ownsBackend;
    private readonly KeyStoreNamespaceId _namespaceId;
    private readonly IKeyGenerator _keyGenerator;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly IBbsCryptoProvider? _bbsProvider;
    private readonly TimeProvider _timeProvider;
    private readonly KeyStoreCapabilitySet _capabilities;
    private volatile bool _disposed;

    /// <summary>
    /// Test hook: called with each key pair this store creates as its own copy of key-generator
    /// output, the moment the copy exists and before it is validated. The library never sets it.
    /// The copy is what the store stores, so without this a test cannot see whether a copy the
    /// backend did not end up holding was wiped. Tests also use the moment to act as a hostile
    /// generator could.
    /// </summary>
    internal Action<KeyPair>? OwnedCopyCreated { get; init; }

    /// <summary>
    /// Test hook: replaces the producer
    /// <see cref="SignDigestAsync(KeySignDigestRequest, CancellationToken)"/> calls, which is
    /// otherwise <see cref="Secp256k1Recoverable.Sign"/>. It receives the stored private key and
    /// the store's producer copy of the digest, in that order. The library never sets it. Without
    /// it the store's own producer cannot return a malformed, high-S, or wrong-key signature, so
    /// a test could not show that the store checks the result rather than trusting it.
    /// </summary>
    internal Func<ReadOnlySpan<byte>, ReadOnlySpan<byte>, (byte[] Signature64, int RecoveryId)>? RecoverableSignOverride { get; init; }

    /// <summary>
    /// Creates a store with its own private backend in the default namespace — the shape most
    /// tests want.
    /// </summary>
    /// <param name="keyGenerator">Used to mint keys for <see cref="KeyStoreOperation.Generate"/>.</param>
    /// <param name="cryptoProvider">Used for signing and key agreement.</param>
    /// <param name="bbsProvider">
    /// Used for <see cref="KeyStoreOperation.BbsSign"/>. When <c>null</c>, or when its
    /// <see cref="IBbsCryptoProvider.IsAvailable"/> is <c>false</c>, BBS is simply not
    /// advertised and BBS requests are refused with <see cref="KeyStoreError.Unsupported"/>.
    /// </param>
    /// <exception cref="ArgumentNullException">A required dependency is <c>null</c>.</exception>
    public CapableInMemoryKeyStore(
        IKeyGenerator keyGenerator, ICryptoProvider cryptoProvider, IBbsCryptoProvider? bbsProvider = null)
        : this(new InMemoryKeyStoreBackend(), new KeyStoreNamespaceId(DefaultNamespaceValue),
            keyGenerator, cryptoProvider, bbsProvider, timeProvider: null, ownsBackend: true)
    {
    }

    /// <summary>
    /// Creates a store over a shared backend in an explicit namespace — the shape that models a
    /// real multi-tenant backend, and the only way to observe namespace isolation or a receipt
    /// outliving the store instance that wrote it.
    /// </summary>
    /// <param name="backend">
    /// The shared state. Not disposed by this store: the backend outlives any one store over
    /// it, which is the point of sharing it.
    /// </param>
    /// <param name="namespaceId">The least-privilege scope this instance may touch.</param>
    /// <param name="keyGenerator">Used to mint keys for <see cref="KeyStoreOperation.Generate"/>.</param>
    /// <param name="cryptoProvider">Used for signing and key agreement.</param>
    /// <param name="bbsProvider">Used for <see cref="KeyStoreOperation.BbsSign"/>; may be <c>null</c>.</param>
    /// <param name="timeProvider">
    /// Supplies the timestamps on mutation receipts. Defaults to
    /// <see cref="TimeProvider.System"/>. Read at most once per request-based mutation call, under
    /// the backend lock and before the mutation changes anything. A replay, an already-cancelled
    /// call and a duplicate alias do not read it. An exception it throws is reported as
    /// <see cref="KeyStoreException"/> with <see cref="KeyStoreError.Unavailable"/> and the
    /// original as the inner exception. Two pass through instead, checked by exception filters:
    /// an <see cref="OperationCanceledException"/> when the caller's token is cancelled, and an
    /// <see cref="ObjectDisposedException"/> when this store or its backend is disposed. Either
    /// way the mutation itself changes nothing and records no receipt. A caller's token cancelled
    /// while the clock runs is honored when it returns, if the store and backend are still live,
    /// with <see cref="OperationCanceledException"/> and no change. If the clock also disposed
    /// either one, the call reports <see cref="ObjectDisposedException"/> instead.
    /// </param>
    /// <exception cref="ArgumentNullException">A required dependency is <c>null</c>.</exception>
    /// <exception cref="ArgumentException"><paramref name="namespaceId"/> is empty or malformed.</exception>
    public CapableInMemoryKeyStore(
        InMemoryKeyStoreBackend backend,
        KeyStoreNamespaceId namespaceId,
        IKeyGenerator keyGenerator,
        ICryptoProvider cryptoProvider,
        IBbsCryptoProvider? bbsProvider = null,
        TimeProvider? timeProvider = null)
        : this(backend, namespaceId, keyGenerator, cryptoProvider, bbsProvider, timeProvider, ownsBackend: false)
    {
    }

    private CapableInMemoryKeyStore(
        InMemoryKeyStoreBackend backend,
        KeyStoreNamespaceId namespaceId,
        IKeyGenerator keyGenerator,
        ICryptoProvider cryptoProvider,
        IBbsCryptoProvider? bbsProvider,
        TimeProvider? timeProvider,
        bool ownsBackend)
    {
        _backend = backend ?? throw new ArgumentNullException(nameof(backend));
        _keyGenerator = keyGenerator ?? throw new ArgumentNullException(nameof(keyGenerator));
        _cryptoProvider = cryptoProvider ?? throw new ArgumentNullException(nameof(cryptoProvider));
        KeyStoreIdentifier.Require(namespaceId.Value, nameof(namespaceId), "namespace id");
        _namespaceId = namespaceId;
        _bbsProvider = bbsProvider;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _ownsBackend = ownsBackend;
        // BBS is advertised only when this store can both produce and independently verify the
        // result. Asking the injected producer to verify its own output is not an integrity check:
        // a provider that fabricates a signature can bless it too. In the supported no-native
        // mode the reference store therefore omits BBS even when a third-party producer reports
        // itself available; a real adapter may advertise it when it supplies its own independent
        // trust path outside this reference implementation.
        _capabilities = bbsProvider is { IsAvailable: true } && BbsVerificationProvider.IsAvailable
            ? CapabilitiesWithBbs
            : CapabilitiesWithoutBbs;
    }

    /// <inheritdoc />
    public KeyStoreNamespaceId NamespaceId => _namespaceId;

    // ---------------------------------------------------------------- discovery

    /// <inheritdoc />
    public Task<KeyStoreCapabilitySet> GetCapabilitiesAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(_capabilities);
    }

    // ---------------------------------------------------------------- mutations

    /// <inheritdoc />
    public Task<KeyMutationResult> GenerateAsync(KeyGenerateRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        KeyStoreIdentifier.Require(request.OperationId.Value, nameof(request), $"{nameof(KeyGenerateRequest)}.{nameof(KeyGenerateRequest.OperationId)}");
        KeyStoreIdentifier.RequireAlias(request.Alias, MaxAliasBytes, nameof(request), $"{nameof(KeyGenerateRequest)}.{nameof(KeyGenerateRequest.Alias)}");
        RequireDefinedKeyType(request.KeyType, nameof(request));
        ObjectDisposedException.ThrowIf(_disposed, this);

        RequireCapability(request.KeyType, KeyStoreOperation.Generate, algorithm: null);

        var fingerprint = ComputeFingerprint(
            KeyMutationKind.Generate, Utf8(request.Alias), Utf8(request.KeyType.ToString()));

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposed();

            var ledgerKey = LedgerKey(KeyMutationKind.Generate, request.OperationId);
            if (_backend.Ledger.TryGetValue(ledgerKey, out var recorded))
            {
                RequireSameRequest(recorded, fingerprint, KeyMutationKind.Generate, request.OperationId);
                var previous = (KeyGeneratedOutcome)recorded.Outcome;
                return Task.FromResult(new KeyMutationResult(previous.Info, previous.InstanceId, Replayed: true));
            }

            // Nothing has happened yet. An already-cancelled call stops here, before the clock is
            // read; ReadCommitTime checks the token again once the clock has returned. Past that
            // second check the store invokes the generator, injected code whose effects outside
            // the store it cannot undo, so that is where acceptance begins and cancellation is not
            // consulted again.
            ct.ThrowIfCancellationRequested();

            if (_backend.Keys.ContainsKey(KeyKey(request.Alias)))
                throw new InvalidOperationException($"Key alias '{request.Alias}' already exists.");

            // Before the generator runs, so a clock failure generates, stores and records nothing.
            var recordedAt = ReadCommitTime(ct);

            // The store's own validated copy; the generator's instance is already wiped.
            var keyPair = GenerateValidatedKeyPair(request.KeyType, out var publicKey);

            // Until the backend holds the copy, any failure wipes it rather than orphaning it
            // unzeroed (FR-18).
            var stored = false;
            try
            {
                // The generator is injected code running under this lock, and it can dispose the
                // store or its backend; Dispose is not refused by the operation scope. Committing
                // now would report success from a disposed store, or hand the key to a backend
                // whose Dispose has already run, where nothing would ever wipe it.
                ThrowIfDisposed();

                var instanceId = NewInstanceId();
                var info = NewInfo(request.Alias, request.KeyType, publicKey, instanceId);
                var outcome = new KeyGeneratedOutcome(request.OperationId, recordedAt, info, instanceId);

                _backend.Keys[KeyKey(request.Alias)] = new InMemoryKeyStoreBackend.StoredEntry(keyPair, info, instanceId);
                stored = true;
                _backend.Ledger[ledgerKey] = new InMemoryKeyStoreBackend.LedgerEntry(fingerprint, outcome, Deleted: false);

                return Task.FromResult(new KeyMutationResult(info, instanceId, Replayed: false));
            }
            finally
            {
                if (!stored)
                    keyPair.Dispose();
            }
        }
    }

    /// <inheritdoc />
    public Task<KeyMutationResult> ImportAsync(KeyImportRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Material, nameof(request));
        KeyStoreIdentifier.Require(request.OperationId.Value, nameof(request), $"{nameof(KeyImportRequest)}.{nameof(KeyImportRequest.OperationId)}");
        KeyStoreIdentifier.RequireAlias(request.Alias, MaxAliasBytes, nameof(request), $"{nameof(KeyImportRequest)}.{nameof(KeyImportRequest.Alias)}");
        ObjectDisposedException.ThrowIf(_disposed, this);

        var material = request.Material;

        // Public metadata only, and read before any decision is taken: the replay check below
        // must be answerable without ever touching the secret.
        var keyType = material.KeyType;
        var publicKey = material.PublicKey;

        RequireCapability(keyType, KeyStoreOperation.Import, algorithm: null);

        var fingerprint = ComputeFingerprint(
            KeyMutationKind.Import, Utf8(request.Alias), Utf8(keyType.ToString()), publicKey);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposed();

            var ledgerKey = LedgerKey(KeyMutationKind.Import, request.OperationId);
            if (_backend.Ledger.TryGetValue(ledgerKey, out var recorded))
            {
                // A conflicting id leaves the material untouched — the caller's request was
                // never accepted, so they keep their one retry.
                RequireSameRequest(recorded, fingerprint, KeyMutationKind.Import, request.OperationId);

                // A genuine replay: the secret is already in the store, so this copy is
                // destroyed rather than read. Destroying is not reading — the store never sees
                // the material of a replayed import.
                material.Discard();
                var previous = (KeyImportedOutcome)recorded.Outcome;
                return Task.FromResult(new KeyMutationResult(previous.Info, previous.InstanceId, Replayed: true));
            }

            ct.ThrowIfCancellationRequested();

            if (_backend.Keys.ContainsKey(KeyKey(request.Alias)))
                throw new InvalidOperationException($"Key alias '{request.Alias}' already exists.");

            // Before acceptance, so a clock failure leaves the material unread and the caller's,
            // and stores and records nothing.
            var recordedAt = ReadCommitTime(ct);

            // Acceptance. From here the caller's material is spent, whatever happens next —
            // including the mismatch below, which is deliberate: the store has seen the secret,
            // so handing the caller a second chance with it would be the wrong trade.
            // The store's own validated copy of the pair the generator derived; the generator's
            // instance is already wiped.
            var keyPair = ConsumeAndDerive(material, nameof(request));

            // As in GenerateAsync: until the backend holds the copy, any failure wipes it (FR-18).
            // The material stays consumed either way.
            var stored = false;
            try
            {
                // The generator may have disposed the store or its backend. This comes after
                // acceptance, so the material is spent, as for any failure after acceptance
                // (FR-7b rule 7), and no receipt is written.
                ThrowIfDisposed();

                var instanceId = NewInstanceId();
                var info = NewInfo(request.Alias, keyPair, instanceId);
                var outcome = new KeyImportedOutcome(request.OperationId, recordedAt, info, instanceId);

                _backend.Keys[KeyKey(request.Alias)] = new InMemoryKeyStoreBackend.StoredEntry(keyPair, info, instanceId);
                stored = true;
                _backend.Ledger[ledgerKey] = new InMemoryKeyStoreBackend.LedgerEntry(fingerprint, outcome, Deleted: false);

                return Task.FromResult(new KeyMutationResult(info, instanceId, Replayed: false));
            }
            finally
            {
                if (!stored)
                    keyPair.Dispose();
            }
        }
    }

    /// <inheritdoc />
    public Task<KeyDeleteResult> DeleteAsync(KeyDeleteRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        KeyStoreIdentifier.Require(request.OperationId.Value, nameof(request), $"{nameof(KeyDeleteRequest)}.{nameof(KeyDeleteRequest.OperationId)}");
        KeyStoreIdentifier.RequireAlias(request.Alias, MaxAliasBytes, nameof(request), $"{nameof(KeyDeleteRequest)}.{nameof(KeyDeleteRequest.Alias)}");
        KeyStoreIdentifier.Require(request.InstanceId.Value, nameof(request), $"{nameof(KeyDeleteRequest)}.{nameof(KeyDeleteRequest.InstanceId)}");
        ObjectDisposedException.ThrowIf(_disposed, this);

        var fingerprint = ComputeFingerprint(
            KeyMutationKind.Delete, Utf8(request.Alias), Utf8(request.InstanceId.Value));

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposed();

            var ledgerKey = LedgerKey(KeyMutationKind.Delete, request.OperationId);
            if (_backend.Ledger.TryGetValue(ledgerKey, out var recorded))
            {
                RequireSameRequest(recorded, fingerprint, KeyMutationKind.Delete, request.OperationId);
                return Task.FromResult(new KeyDeleteResult(recorded.Deleted, Replayed: true));
            }

            ct.ThrowIfCancellationRequested();

            // Before the key is removed or wiped, so a clock failure leaves the key in place and
            // records nothing, and a retry under the same operation id is a fresh attempt.
            var recordedAt = ReadCommitTime(ct);

            var deleted = false;
            if (_backend.Keys.TryGetValue(KeyKey(request.Alias), out var entry)
                && entry.InstanceId == request.InstanceId)
            {
                _backend.Keys.Remove(KeyKey(request.Alias));
                entry.KeyPair.Dispose(); // delete destroys the key material, not just the entry
                deleted = true;
            }

            var outcome = new KeyDeletionOutcome(request.OperationId, recordedAt, request.InstanceId, deleted);
            _backend.Ledger[ledgerKey] = new InMemoryKeyStoreBackend.LedgerEntry(fingerprint, outcome, deleted);

            return Task.FromResult(new KeyDeleteResult(deleted, Replayed: false));
        }
    }

    /// <inheritdoc />
    public Task<KeyMutationOutcome?> GetMutationOutcomeAsync(
        KeyMutationKind kind, KeyOperationId operationId, CancellationToken ct = default)
    {
        if (!Enum.IsDefined(kind))
            throw new ArgumentException($"Mutation kind {(int)kind} is not a defined {nameof(KeyMutationKind)}.", nameof(kind));
        KeyStoreIdentifier.Require(operationId.Value, nameof(operationId), "operation id");
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            return Task.FromResult(
                _backend.Ledger.TryGetValue(LedgerKey(kind, operationId), out var recorded) ? recorded.Outcome : null);
        }
    }

    // ---------------------------------------------------------------- queries

    /// <inheritdoc />
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before the store read the key, including while the call waited for the store's lock. An invalid alias or instance id, a store or backend disposed before the store read the key, including while the call waited for the lock, reports its own fault first.</exception>
    public Task<StoredKeyInfo?> GetInfoAsync(string alias, KeyInstanceId instanceId, CancellationToken ct = default)
    {
        KeyStoreIdentifier.RequireAlias(alias, MaxAliasBytes, nameof(alias), "alias");
        KeyStoreIdentifier.Require(instanceId.Value, nameof(instanceId), "key instance id");
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            if (_backend.Keys.TryGetValue(KeyKey(alias), out var entry) && entry.InstanceId == instanceId)
                return Task.FromResult<StoredKeyInfo?>(entry.Info);

            return Task.FromResult<StoredKeyInfo?>(null);
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// This store returns the keys ordered by alias, compared ordinally, in a new array on every
    /// call, so changing the returned collection changes neither the store nor a later listing.
    /// Every key this store holds has an instance id, including keys stored through the legacy
    /// <see cref="GenerateAsync(string, KeyType, CancellationToken)"/> and
    /// <see cref="ImportAsync(string, KeyPair, CancellationToken)"/>; for those, the id is the one
    /// the returned <see cref="StoredKeyInfo"/> carried. Like
    /// <see cref="ListAsync(CancellationToken)"/>, the result is unbounded.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">This store or its backend is disposed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before the store read its keys, including while the call waited for the store's lock. A store or backend disposed before the store read its keys, including while the call waited for the lock, reports its own fault first.</exception>
    public Task<IReadOnlyList<StoredKeyInfo>> ListKeysAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            IReadOnlyList<StoredKeyInfo> keys = _backend.Keys
                .Where(pair => string.Equals(pair.Key.Namespace, _namespaceId.Value, StringComparison.Ordinal))
                .OrderBy(pair => pair.Key.Alias, StringComparer.Ordinal)
                .Select(pair => pair.Value.Info)
                .ToArray();
            return Task.FromResult(keys);
        }
    }

    // ---------------------------------------------------------------- operations

    /// <inheritdoc />
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before the store read the key, including while the call waited for the store's lock; or the provider threw it after <paramref name="ct"/> was cancelled. An invalid request, a store or backend disposed before the store read the key, including while the call waited for the lock, reports its own fault first.</exception>
    public Task<byte[]> SignAsync(KeySignRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        KeyStoreIdentifier.RequireAlias(request.Alias, MaxAliasBytes, nameof(request), $"{nameof(KeySignRequest)}.{nameof(KeySignRequest.Alias)}");
        KeyStoreIdentifier.Require(request.InstanceId.Value, nameof(request), $"{nameof(KeySignRequest)}.{nameof(KeySignRequest.InstanceId)}");
        ObjectDisposedException.ThrowIf(_disposed, this);

        var spec = ResolveAlgorithm(request.Algorithm, KeyStoreOperation.Sign, nameof(request),
            $"{nameof(KeySignRequest)}.{nameof(KeySignRequest.Algorithm)}");
        var capability = RequireCapability(spec.KeyType, KeyStoreOperation.Sign, spec.Algorithm);
        RequireWithinBound(request.Data.Length, capability.MaxInputBytes, nameof(request), "signing input");

        // The token is checked twice. Here, after the store's own checks on the request, it fails
        // fast before the snapshot. Under the lock, before the key lookup, it catches a token
        // cancelled while the call waited. Providers take no token, so once one has been
        // invoked, cancellation no longer stops the call.
        ThrowIfDisposedOrCancelled(ct);

        // Snapshot once. A ReadOnlyMemory<byte> is a live window onto the caller's array, so
        // without this "signs the exact supplied bytes" is undefined under concurrent mutation —
        // and the output check below has to verify against the very bytes that were signed.
        var data = request.Data.ToArray();

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            var entry = RequireEntry(request.Alias, request.InstanceId);
            RequireKeyMatchesAlgorithm(entry, spec);

            var signature = RouteToProvider(
                entry.KeyPair, KeyStoreOperation.Sign,
                privateKey => _cryptoProvider.Sign(spec.KeyType, privateKey, data, spec.Format),
                nameof(request),
                "signing",
                ct,
                callerInputParameterName: null);

            var checkedSignature = CheckedSignature(signature, spec);
            RequireSpeaksForTheAdvertisedKey(entry, spec, data, checkedSignature);
            return Task.FromResult(checkedSignature);
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// <para>
    /// The producer is the library's own <see cref="Secp256k1Recoverable.Sign"/> (RFC 6979 nonces,
    /// low-S), not the injected <see cref="ICryptoProvider"/>, and it reads the stored private key
    /// in place through <see cref="KeyPair.WithPrivateKey{T}"/>, so the store makes no copy of the key.
    /// Signatures from this store are therefore deterministic: the same key and digest give the
    /// same bytes and recovery id.
    /// </para>
    /// <para>
    /// The store still checks every result before returning it, as rule 11 requires: 64 bytes,
    /// recovery id 0–3, <c>S</c> at most <c>n/2</c>, and recovery, through
    /// <see cref="Secp256k1Recoverable.RecoverPublicKey"/>, to the public key this store
    /// advertises for the instance. It checks against its own copy of the digest and hands the
    /// producer a separate one, and it copies the produced signature before it checks low-S and
    /// recovery. A result
    /// that fails, such as one from a pair stored through the legacy
    /// <see cref="ImportAsync(string, KeyPair, CancellationToken)"/> whose halves do not belong
    /// together, is reported as <see cref="KeyStoreError.Unavailable"/>.
    /// </para>
    /// <para>
    /// A failure inside the producer, including a stored private key that is not a valid
    /// secp256k1 scalar, is <see cref="KeyStoreError.Unavailable"/> with the original as the inner
    /// exception. Two exceptions pass through instead, checked by exception filters: an
    /// <see cref="OperationCanceledException"/> when <paramref name="ct"/> is cancelled, and an
    /// <see cref="ObjectDisposedException"/> when this store or its backend is disposed.
    /// </para>
    /// <para>
    /// The digest's fixed 32-byte length is part of the request's shape, so a digest of another
    /// length is reported with the alias and instance id, ahead of a disposed store. (The data
    /// bound of <see cref="SignAsync(KeySignRequest, CancellationToken)"/> comes from the
    /// capability the request's algorithm selects, so it is checked after store disposal.)
    /// </para>
    /// </remarks>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before the store read the key, including while the call waited for the store's lock; or the producer threw it after <paramref name="ct"/> was cancelled. An invalid request, a store or backend disposed before the store read the key, including while the call waited for the lock, reports its own fault first.</exception>
    public Task<RecoverableSignature> SignDigestAsync(KeySignDigestRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        KeyStoreIdentifier.RequireAlias(request.Alias, MaxAliasBytes, nameof(request), $"{nameof(KeySignDigestRequest)}.{nameof(KeySignDigestRequest.Alias)}");
        KeyStoreIdentifier.Require(request.InstanceId.Value, nameof(request), $"{nameof(KeySignDigestRequest)}.{nameof(KeySignDigestRequest.InstanceId)}");
        if (request.Digest32.Length != MaxDigestInputBytes)
            throw new ArgumentException(
                $"{nameof(KeySignDigestRequest)}.{nameof(KeySignDigestRequest.Digest32)} must be exactly " +
                $"{MaxDigestInputBytes} bytes, got {request.Digest32.Length}.", nameof(request));
        ObjectDisposedException.ThrowIf(_disposed, this);

        // Same placement as SignAsync: after the store's own checks on the request, before the
        // snapshot. The key type, and so the capability, is known only once the key is read.
        ThrowIfDisposedOrCancelled(ct);

        // Two copies (NFR-6.3). The store checks the result against its own snapshot; the
        // producer gets a separate one, so a producer that writes to what it was handed and signs
        // the rewrite fails the check instead of passing it with its own evidence.
        var digest = request.Digest32.ToArray();
        var producerDigest = (byte[])digest.Clone();

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            var entry = RequireEntry(request.Alias, request.InstanceId);
            RequireCapability(entry.Info.KeyType, KeyStoreOperation.SignDigest, algorithm: null);

            var produce = RecoverableSignOverride ?? Secp256k1Recoverable.Sign;
            (byte[] Signature64, int RecoveryId) produced;
            try
            {
                produced = entry.KeyPair.WithPrivateKey(privateKey => produce(privateKey, producerDigest));
            }
            // The same classification RouteToProvider applies (#46): only a cancellation the
            // caller made and a disposal that happened pass through.
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (ObjectDisposedException) when (_disposed || _backend.Disposed)
            {
                throw;
            }
            catch (Exception ex)
            {
                // The request was validated in full above, so nothing the producer throws is the
                // caller's fault: an invalid stored scalar, the re-entry refusal, anything else.
                throw new KeyStoreException(
                    KeyStoreError.Unavailable, "The key store could not complete recoverable digest signing.", ex);
            }

            try
            {
                return Task.FromResult(RecoverableSignatureCheck.CopyAndCheck(
                    digest, entry.Info.PublicKey, new RecoverableSignature(produced.Signature64, produced.RecoveryId)));
            }
            catch (CryptographicException ex)
            {
                throw new KeyStoreException(
                    KeyStoreError.Unavailable,
                    "The recoverable signature produced does not speak for the public key this store " +
                    $"advertises for alias '{entry.Info.Alias}'.", ex);
            }
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// Returns a <see cref="KeyInstanceSigner"/> built with the capability this store advertises
    /// for the key type and algorithm, so the signer refuses data over the same
    /// <see cref="KeyStoreCapability.MaxInputBytes"/> before copying it. The algorithm is resolved
    /// and checked against this store's capabilities before the key is read, so an unadvertised
    /// algorithm is reported
    /// ahead of a cancelled token; that the key's type matches the algorithm is checked once the
    /// key is read. The legacy <see cref="ImportAsync(string, KeyPair, CancellationToken)"/> stores
    /// a public key as given. An EC public key stored that way in uncompressed SEC1 form is valid,
    /// and the signer keeps it in that form. One the signer cannot verify against (for an EC key
    /// type, not a valid SEC1 point on the curve; for Ed25519 or BLS12-381, a length its type does
    /// not allow) is reported as <see cref="KeyStoreError.Unavailable"/>.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">This store or its backend is disposed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before the store read the key, including while the call waited for the store's lock. An invalid argument, a store disposed before the call, an unadvertised algorithm, or a store or backend disposed before the store read the key, including while the call waited for the lock, reports its own fault first.</exception>
    public Task<ISigner> CreateSignerAsync(
        string alias, KeyInstanceId instanceId, KeyStoreAlgorithmId algorithm, CancellationToken ct = default)
    {
        KeyStoreIdentifier.RequireAlias(alias, MaxAliasBytes, nameof(alias), "alias");
        KeyStoreIdentifier.Require(instanceId.Value, nameof(instanceId), "key instance id");
        KeyStoreIdentifier.Require(algorithm.Value, nameof(algorithm), "algorithm id");
        ObjectDisposedException.ThrowIf(_disposed, this);

        var spec = ResolveAlgorithm(algorithm, KeyStoreOperation.Sign, nameof(algorithm), "algorithm id");
        var capability = RequireCapability(spec.KeyType, KeyStoreOperation.Sign, spec.Algorithm);

        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            var entry = RequireEntry(alias, instanceId);
            RequireKeyMatchesAlgorithm(entry, spec);

            ISigner signer;
            try
            {
                signer = new KeyInstanceSigner(this, entry.Info, capability);
            }
            catch (ArgumentException ex)
            {
                // Every argument was validated above, so this is the stored metadata: the legacy
                // ImportAsync(alias, KeyPair) stores a pair as given, so its public key can be one
                // the key type does not allow. That is the store's state, not the caller's fault,
                // and the signer could not verify anything against it.
                throw new KeyStoreException(
                    KeyStoreError.Unavailable,
                    $"The key stored under alias '{alias}' has public metadata a signer cannot verify against.", ex);
            }

            return Task.FromResult(signer);
        }
    }

    /// <inheritdoc />
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before the store read the key, including while the call waited for the store's lock; or the provider threw it after <paramref name="ct"/> was cancelled. An invalid request, including any message in it, a store or backend disposed before the store read the key, including while the call waited for the lock, reports its own fault first.</exception>
    public Task<byte[]> SignBbsAsync(KeyBbsSignRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Messages, nameof(request));
        KeyStoreIdentifier.RequireAlias(request.Alias, MaxAliasBytes, nameof(request), $"{nameof(KeyBbsSignRequest)}.{nameof(KeyBbsSignRequest.Alias)}");
        KeyStoreIdentifier.Require(request.InstanceId.Value, nameof(request), $"{nameof(KeyBbsSignRequest)}.{nameof(KeyBbsSignRequest.InstanceId)}");

        // Read Count exactly once, and check it here — before the capability lookup, so an
        // argument fault stays an argument fault rather than being masked by "unsupported" on a
        // platform that cannot do BBS at all (NFR-3: validate the caller's input first). The
        // count needs its own bound: Messages is a caller-supplied list whose Count is untrusted
        // (it may lie in either direction), the snapshot allocates from it, and MaxInputBytes
        // cannot help because a count of zero-byte messages stays "within" any byte bound — an
        // absurd Count must fail here, never as an OutOfMemoryException at the allocation.
        // Zero is not absurd: an empty message set is valid BBS input (draft-10 §3.5.1), signed
        // over the header alone, and takes the same path as any other request from here on.
        int count;
        try
        {
            count = request.Messages.Count;
        }
        catch (Exception ex)
        {
            throw new ArgumentException(
                $"{nameof(KeyBbsSignRequest)}.{nameof(KeyBbsSignRequest.Messages)} has an unreadable Count property.",
                nameof(request), ex);
        }
        if (count < 0)
            throw new ArgumentException(
                $"{nameof(KeyBbsSignRequest)}.{nameof(KeyBbsSignRequest.Messages)} reports a negative Count ({count}).",
                nameof(request));
        if (count > MaxBbsMessageCount)
            throw new ArgumentException(
                $"A BBS signature covers at most {MaxBbsMessageCount} messages in this store, got {count}.",
                nameof(request));
        ObjectDisposedException.ThrowIf(_disposed, this);

        var spec = ResolveAlgorithm(request.Algorithm, KeyStoreOperation.BbsSign, nameof(request),
            $"{nameof(KeyBbsSignRequest)}.{nameof(KeyBbsSignRequest.Algorithm)}");
        var capability = RequireCapability(spec.KeyType, KeyStoreOperation.BbsSign, spec.Algorithm);

        // Bound before copying. A 32 MiB message must not allocate a second 32 MiB buffer merely
        // to discover that it violates the advertised 1 MiB limit. Messages is a caller-supplied
        // IReadOnlyList, so read Count once and each indexed element once; an indexer that cannot
        // honor its own Count is malformed request shape, not a leaked IndexOutOfRangeException.
        long total = request.Header.Length;
        RequireWithinBound(total, capability.MaxInputBytes, nameof(request), "BBS message and header input");

        var messages = new byte[count][];
        for (var i = 0; i < count; i++)
        {
            ReadOnlyMemory<byte> message;
            try
            {
                message = request.Messages[i];
            }
            catch (Exception ex)
            {
                throw new ArgumentException(
                    $"{nameof(KeyBbsSignRequest)}.{nameof(KeyBbsSignRequest.Messages)} does not contain " +
                    $"the {count} elements reported by its Count property.", nameof(request), ex);
            }

            // Sum in a long before the copy. Count is capped at 4096, so even int-sized elements
            // cannot overflow long; the check stops reading the list at the first excess.
            total += message.Length;
            RequireWithinBound(total, capability.MaxInputBytes, nameof(request), "BBS message and header input");
            messages[i] = message.ToArray();
        }

        // After the whole message list has been validated, before the header snapshot and the
        // provider's copies.
        ThrowIfDisposedOrCancelled(ct);

        var header = request.Header.ToArray();
        // The producing provider receives its own deep copy. byte[] elements remain mutable even
        // when exposed through IReadOnlyList<byte[]>; sharing them with the independent verifier
        // would let a hostile provider rewrite the payload, sign the rewrite, and pass the
        // return-path check against its own altered bytes.
        var providerMessages = new byte[count][];
        for (var i = 0; i < count; i++)
            providerMessages[i] = messages[i].ToArray();
        // The header gets the same treatment, for the same reason (NFR-6.3): the provider sees it
        // as a read-only span, but the array behind a span can be written to through
        // MemoryMarshal just as the array behind a ReadOnlyMemory can be recovered. Verifying
        // against the buffer the provider was handed would check its rewrite, not the request —
        // and over an empty message list the header is the whole signed statement. This stops a
        // provider that writes to what it was handed; it cannot stop one that does address
        // arithmetic from there to this method's own snapshot (FR-7b rule 11).
        var providerHeader = (byte[])header.Clone();

        var bbs = _bbsProvider
            ?? throw new KeyStoreException(KeyStoreError.Unsupported, "This store has no BBS provider configured.");

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            var entry = RequireEntry(request.Alias, request.InstanceId);
            RequireKeyMatchesAlgorithm(entry, spec);

            var signature = RouteToProvider(
                entry.KeyPair, KeyStoreOperation.BbsSign,
                privateKey => bbs.Sign(privateKey, providerMessages, providerHeader),
                nameof(request),
                "BBS signing",
                ct,
                // The store validates the shape of the messages and header before forwarding them.
                callerInputParameterName: null);

            var checkedSignature = CheckedResult(signature, BbsSignatureLength, "BBS signature");

            // NFR-6.2 for the BBS path, with the same trust separation as the ECDSA path. The
            // capability gate guarantees this independent verifier is available before any BBS
            // request reaches here; there is deliberately no same-provider fallback.
            bool verified;
            try
            {
                verified = BbsVerificationProvider.Verify(
                    entry.Info.PublicKey, checkedSignature, messages, header);
            }
            catch (Exception ex)
            {
                throw new KeyStoreException(
                    KeyStoreError.Unavailable,
                    "The BBS provider returned a signature that could not be checked against the public " +
                    $"key this store advertises for alias '{entry.Info.Alias}'.", ex);
            }

            if (!verified)
                throw new KeyStoreException(
                    KeyStoreError.Unavailable,
                    "The BBS provider returned a signature that does not verify under the public key this " +
                    $"store advertises for alias '{entry.Info.Alias}'.");

            return Task.FromResult(checkedSignature);
        }
    }

    /// <inheritdoc />
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled before the store read the key, including while the call waited for the store's lock; or the provider threw it after <paramref name="ct"/> was cancelled. An invalid request, a store or backend disposed before the store read the key, including while the call waited for the lock, reports its own fault first.</exception>
    public Task<byte[]> DeriveSharedSecretAsync(KeyAgreementRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        KeyStoreIdentifier.RequireAlias(request.Alias, MaxAliasBytes, nameof(request), $"{nameof(KeyAgreementRequest)}.{nameof(KeyAgreementRequest.Alias)}");
        KeyStoreIdentifier.Require(request.InstanceId.Value, nameof(request), $"{nameof(KeyAgreementRequest)}.{nameof(KeyAgreementRequest.InstanceId)}");
        ObjectDisposedException.ThrowIf(_disposed, this);

        var spec = ResolveAlgorithm(request.Algorithm, KeyStoreOperation.KeyAgreement, nameof(request),
            $"{nameof(KeyAgreementRequest)}.{nameof(KeyAgreementRequest.Algorithm)}");
        var capability = RequireCapability(spec.KeyType, KeyStoreOperation.KeyAgreement, spec.Algorithm);
        RequireWithinBound(request.PeerPublicKey.Length, capability.MaxInputBytes, nameof(request), "peer public key");

        // Same placement as SignAsync.
        ThrowIfDisposedOrCancelled(ct);

        // Snapshot for the same reason SignAsync does: the peer key is a live window onto the
        // caller's array, and the provider must see exactly what was bounds-checked.
        var peerPublicKey = request.PeerPublicKey.ToArray();

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            var entry = RequireEntry(request.Alias, request.InstanceId);
            RequireKeyMatchesAlgorithm(entry, spec);

            // The stored private scalar is read here but never returned: only the raw shared
            // secret Z leaves the store, mirroring SignAsync.
            var z = RouteToProvider(
                entry.KeyPair, KeyStoreOperation.KeyAgreement,
                privateKey => _cryptoProvider.DeriveSharedSecret(spec.KeyType, privateKey, peerPublicKey),
                nameof(request),
                "key agreement",
                ct,
                callerInputParameterName: "publicKey",
                callerSuppliedKeyMaterial: true);

            return Task.FromResult(CheckedResult(z, ExpectedSharedSecretLength(spec), "shared secret"));
        }
    }

    // ---------------------------------------------------------------- IKeyStore (legacy surface)

    /// <inheritdoc />
    /// <remarks>
    /// Scoped to <see cref="NamespaceId"/> like every other member, and it still mints a
    /// <see cref="KeyInstanceId"/> so the returned info carries one. It is <b>not</b> idempotent
    /// — the legacy signature has nowhere to put an operation id — so use
    /// <see cref="GenerateAsync(KeyGenerateRequest, CancellationToken)"/> where a retry is
    /// possible.
    /// </remarks>
    public Task<StoredKeyInfo> GenerateAsync(string alias, KeyType keyType, CancellationToken ct = default)
    {
        KeyStoreIdentifier.RequireAlias(alias, MaxAliasBytes, nameof(alias), "alias");
        RequireDefinedKeyType(keyType, nameof(keyType));
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        // Scope entered before the generator runs, matching the request-based path — a
        // reentrant key generator is refused on both.
        using var operation = OperationScope.Enter();
        var keyPair = _keyGenerator.Generate(keyType);

        // The freshly generated pair has not escaped, so it is this method's to wipe until the
        // backend stores it. Every failure before insertion destroys it rather than orphan it:
        // a duplicate alias, and a store or backend disposed while the call waited for the lock.
        var stored = false;
        try
        {
            lock (_backend.Gate)
            {
                ThrowIfDisposed();
                if (_backend.Keys.ContainsKey(KeyKey(alias)))
                    throw new InvalidOperationException($"Key alias '{alias}' already exists.");

                var instanceId = NewInstanceId();
                var info = NewInfo(alias, keyPair, instanceId);
                _backend.Keys[KeyKey(alias)] = new InMemoryKeyStoreBackend.StoredEntry(keyPair, info, instanceId);
                stored = true;
                return Task.FromResult(info);
            }
        }
        finally
        {
            if (!stored)
                keyPair?.Dispose();
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// The store owns the key pair from this point on: it is zeroized on delete or dispose. For
    /// a transfer that also revokes the caller's own access to the secret, use
    /// <see cref="ImportAsync(KeyImportRequest, CancellationToken)"/> with a
    /// <see cref="TransferableKeyMaterial"/>.
    /// </remarks>
    public Task<StoredKeyInfo> ImportAsync(string alias, KeyPair keyPair, CancellationToken ct = default)
    {
        KeyStoreIdentifier.RequireAlias(alias, MaxAliasBytes, nameof(alias), "alias");
        ArgumentNullException.ThrowIfNull(keyPair);
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            if (_backend.Keys.ContainsKey(KeyKey(alias)))
                throw new InvalidOperationException($"Key alias '{alias}' already exists.");

            var instanceId = NewInstanceId();
            var info = NewInfo(alias, keyPair, instanceId);
            _backend.Keys[KeyKey(alias)] = new InMemoryKeyStoreBackend.StoredEntry(keyPair, info, instanceId);
            return Task.FromResult(info);
        }
    }

    /// <inheritdoc />
    public Task<StoredKeyInfo?> GetInfoAsync(string alias, CancellationToken ct = default)
    {
        KeyStoreIdentifier.RequireAlias(alias, MaxAliasBytes, nameof(alias), "alias");
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            return Task.FromResult(_backend.Keys.TryGetValue(KeyKey(alias), out var entry) ? entry.Info : null);
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// Signs with the algorithm bound to the key type and, for the NIST curves, the DER default
    /// — unchanged from <see cref="InMemoryKeyStore"/>, which also means <b>no return-path
    /// identity check</b>: this overload does not verify the produced signature against the
    /// advertised public key, and it carries no <see cref="KeyInstanceId"/> guard. Use
    /// <see cref="SignAsync(KeySignRequest, CancellationToken)"/> to choose the encoding and get
    /// both integrity checks.
    /// </remarks>
    public Task<byte[]> SignAsync(string alias, ReadOnlyMemory<byte> data, CancellationToken ct = default)
    {
        KeyStoreIdentifier.RequireAlias(alias, MaxAliasBytes, nameof(alias), "alias");
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            if (!_backend.Keys.TryGetValue(KeyKey(alias), out var entry))
                throw new KeyNotFoundException($"Key alias '{alias}' not found.");

            var signature = entry.KeyPair.WithProviderKey(KeyStoreOperation.Sign,
                privateKey => _cryptoProvider.Sign(entry.KeyPair.KeyType, privateKey, data.Span));
            return Task.FromResult(signature);
        }
    }

    /// <inheritdoc />
    public Task<RecoverableSignature> SignDigestAsync(string alias, ReadOnlyMemory<byte> digest32, CancellationToken ct = default)
    {
        KeyStoreIdentifier.RequireAlias(alias, MaxAliasBytes, nameof(alias), "alias");
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (digest32.Length != 32)
            throw new ArgumentException($"Digest must be 32 bytes, got {digest32.Length}.", nameof(digest32));
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            if (!_backend.Keys.TryGetValue(KeyKey(alias), out var entry))
                throw new KeyNotFoundException($"Key alias '{alias}' not found.");
            if (entry.KeyPair.KeyType != KeyType.Secp256k1)
                throw new NotSupportedException(
                    $"Recoverable digest signing requires a secp256k1 key; alias '{alias}' holds {entry.KeyPair.KeyType}.");

            var (signature, recoveryId) = entry.KeyPair.WithPrivateKey(
                privateKey => Secp256k1Recoverable.Sign(privateKey, digest32.Span));
            return Task.FromResult(new RecoverableSignature(signature, recoveryId));
        }
    }

    /// <inheritdoc />
    public Task<ISigner> CreateSignerAsync(string alias, CancellationToken ct = default)
    {
        KeyStoreIdentifier.RequireAlias(alias, MaxAliasBytes, nameof(alias), "alias");
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            if (!_backend.Keys.TryGetValue(KeyKey(alias), out var entry))
                throw new KeyNotFoundException($"Key alias '{alias}' not found.");

            ISigner signer = new KeyStoreSigner(this, alias, entry.Info.KeyType, entry.Info.PublicKey);
            return Task.FromResult(signer);
        }
    }

    /// <inheritdoc />
    public Task<byte[]> DeriveSharedSecretAsync(string alias, ReadOnlyMemory<byte> peerPublicKey, CancellationToken ct = default)
    {
        KeyStoreIdentifier.RequireAlias(alias, MaxAliasBytes, nameof(alias), "alias");
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            if (!_backend.Keys.TryGetValue(KeyKey(alias), out var entry))
                throw new KeyNotFoundException($"Key alias '{alias}' not found.");

            byte[] z;
            try
            {
                z = entry.KeyPair.WithProviderKey(KeyStoreOperation.KeyAgreement,
                    privateKey => _cryptoProvider.DeriveSharedSecret(entry.KeyPair.KeyType, privateKey, peerPublicKey.Span));
            }
            catch (ArgumentException ex) when (ex.ParamName == "publicKey")
            {
                // Re-surface the provider's parameter-named failure under THIS method's
                // parameter, exactly as InMemoryKeyStore does.
                throw new ArgumentException(
                    "The peer public key is invalid for the stored key's algorithm.", nameof(peerPublicKey), ex);
            }
            catch (CryptographicException ex)
            {
                // An off-curve, low-order, or otherwise unusable peer point reaches the backend
                // as a CryptographicException. NFR-3 forbids that type doubling as the catch-all
                // for malformed input, and this is new surface, so it does not inherit the
                // older store's leak. (Verbatim migration covers valid-input behavior; on
                // invalid input the NFR wins.)
                throw new ArgumentException(
                    "The peer public key is invalid for the stored key's algorithm.", nameof(peerPublicKey), ex);
            }

            return Task.FromResult(z);
        }
    }

    /// <inheritdoc />
    /// <remarks>Lists only the aliases in this instance's <see cref="NamespaceId"/>.</remarks>
    public Task<IReadOnlyList<string>> ListAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            IReadOnlyList<string> aliases = _backend.Keys.Keys
                .Where(key => string.Equals(key.Namespace, _namespaceId.Value, StringComparison.Ordinal))
                .Select(key => key.Alias)
                .ToList();
            return Task.FromResult(aliases);
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// Destroys whatever instance the alias currently holds. Not idempotent, and it cannot
    /// express "delete only if this is still the key I mean" — use
    /// <see cref="DeleteAsync(KeyDeleteRequest, CancellationToken)"/> for either.
    /// </remarks>
    public Task<bool> DeleteAsync(string alias, CancellationToken ct = default)
    {
        KeyStoreIdentifier.RequireAlias(alias, MaxAliasBytes, nameof(alias), "alias");
        ObjectDisposedException.ThrowIf(_disposed, this);
        ThrowIfDisposedOrCancelled(ct);

        using var operation = OperationScope.Enter();
        lock (_backend.Gate)
        {
            ThrowIfDisposedOrCancelled(ct);
            if (!_backend.Keys.Remove(KeyKey(alias), out var entry))
                return Task.FromResult(false);

            entry.KeyPair.Dispose(); // delete destroys the key material, not just the entry
            return Task.FromResult(true);
        }
    }

    /// <summary>
    /// Marks this store disposed. A store that created its own backend also disposes it,
    /// zeroizing every key it held; a store over a shared backend leaves the backend alone, so
    /// other namespaces keep working. Idempotent.
    /// </summary>
    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;

        if (_ownsBackend)
            _backend.Dispose();
    }

    /// <summary>
    /// Whether this store or its backend is disposed. <see cref="KeyInstanceSigner"/> lets an
    /// <see cref="ObjectDisposedException"/> from this store through only when this is
    /// <c>true</c>, as this store's own exception filters do for one from a provider.
    /// </summary>
    internal bool IsDisposed => _disposed || _backend.Disposed;

    // ---------------------------------------------------------------- internals

    private const int BbsSignatureLength = 80;

    // Verification oracles for the NFR-6 return-path check. Deliberately NOT the injected
    // providers: a provider that produced a forged signature would happily verify it too.
    private static readonly DefaultCryptoProvider VerificationProvider = new();
    private static readonly DefaultBbsCryptoProvider BbsVerificationProvider = new();
    private static readonly DefaultKeyGenerator KeyVerificationGenerator = new();

    // Replacement fallback would encode every unpaired surrogate — and U+FFFD itself — to the
    // same three bytes, so two distinct requests could share a fingerprint and one caller's
    // mutation would silently replay another's. Identifiers and aliases are already screened for
    // ill-formed UTF-16 at the boundary; this makes a lossy encode impossible rather than merely
    // unreachable.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    // Set for the duration of one store operation on the current thread. Monitor is reentrant,
    // so without this a provider that calls back into the store walks straight through the
    // backend lock — and a nested delete would zeroize the pinned buffer that the in-flight
    // KeyPair.WithPrivateKey borrow is still reading from.
    [ThreadStatic]
    private static bool _inOperation;

    private readonly struct OperationScope : IDisposable
    {
        internal static OperationScope Enter()
        {
            if (_inOperation)
                throw new InvalidOperationException(
                    "A key store operation re-entered the store on the same thread. A crypto provider, " +
                    "key generator, or time provider must not call back into the store that invoked it.");

            _inOperation = true;
            return default;
        }

        public void Dispose() => _inOperation = false;
    }

    /// <summary>
    /// The single read of transferred import material: derives the public key from the secret
    /// rather than believing the caller's copy — <see cref="StoredKeyInfo.PublicKey"/> is the
    /// identity downstream DID/VC code publishes and verifies against, and an unchecked import
    /// lets it be set to a key unrelated to the one that will actually sign.
    /// </summary>
    private KeyPair ConsumeAndDerive(TransferableKeyMaterial material, string paramName)
    {
        // The reader's result is the store's own copy of the imported secret. The reader hands it
        // to this method's cleanup before it returns, and this method gives it to the caller only
        // after Consume has returned, so a failure anywhere in between wipes the copy instead of
        // losing it with the return value.
        KeyPair? produced = null;
        try
        {
            material.Consume((type, publicBytes, privateBytes) =>
            {
                KeyPair? derived = null;
                byte[] derivedPublicKey;
                try
                {
                    derived = _keyGenerator.FromPrivateKey(type, privateBytes)
                        ?? throw new InvalidOperationException("The key generator returned null.");
                }
                catch (ArgumentException ex) when (ex.ParamName == "privateKey")
                {
                    throw new ArgumentException(
                        $"The transferred material is not a valid {type} private key.", paramName, ex);
                }
                catch (Exception ex)
                {
                    derived?.Dispose();
                    // The material has already been accepted and exposed to the injected generator,
                    // so it remains consumed. Exceptions not explicitly attributing the forwarded
                    // privateKey are backend failures — including ObjectDisposedException from a
                    // vendor session, fabricated cancellation, and internal argument faults.
                    throw new KeyStoreException(
                        KeyStoreError.Unavailable,
                        "The key generator failed while ingesting the imported material.", ex);
                }

                KeyPair owned;
                try
                {
                    // The store's own copy, then independent proof that its public and private halves
                    // correspond (see OwnValidatedCopy). This is validation of backend output, not of
                    // the caller's forwarded privateKey, so even an ArgumentException("privateKey")
                    // from the independent derivation is Unavailable rather than a request fault.
                    owned = OwnValidatedCopy(derived, type, out derivedPublicKey);
                }
                catch (Exception ex)
                {
                    throw new KeyStoreException(
                        KeyStoreError.Unavailable,
                        "The key generator returned unusable imported key material.", ex);
                }

                if (derivedPublicKey.AsSpan().SequenceEqual(publicBytes))
                {
                    produced = owned;
                    return true;
                }

                owned.Dispose();
                throw new ArgumentException(
                    "The transferred public key does not belong to the transferred private key.", paramName);
            });

            var result = produced!;
            produced = null;
            return result;
        }
        finally
        {
            produced?.Dispose();
        }
    }

    private (string Namespace, string Alias) KeyKey(string alias) => (_namespaceId.Value, alias);

    private (string Namespace, KeyMutationKind Kind, string OperationId) LedgerKey(
        KeyMutationKind kind, KeyOperationId operationId) => (_namespaceId.Value, kind, operationId.Value);

    private static KeyInstanceId NewInstanceId() => new(Guid.NewGuid().ToString("N"));

    private static StoredKeyInfo NewInfo(string alias, KeyPair keyPair, KeyInstanceId instanceId) =>
        NewInfo(alias, keyPair.KeyType, keyPair.PublicKey, instanceId);

    private static StoredKeyInfo NewInfo(
        string alias, KeyType keyType, byte[] publicKey, KeyInstanceId instanceId) => new()
    {
        Alias = alias,
        KeyType = keyType,
        PublicKey = publicKey,
        InstanceId = instanceId,
    };

    /// <summary>
    /// Runs the injected key generator and returns the store's own validated copy of what it
    /// returned (NFR-6, FR-7b rule 11), for <see cref="GenerateAsync(KeyGenerateRequest, CancellationToken)"/>.
    /// </summary>
    /// <remarks>
    /// Rejects a generator that throws, and a result that is <c>null</c>, of another key type,
    /// already disposed, malformed, or whose public half is not derived from its private half.
    /// The failure is reported as <see cref="KeyStoreError.Unavailable"/> with the original
    /// exception as the inner exception. The generator's instance is disposed on every path, and
    /// a rejected copy is always disposed. On success the caller owns the returned copy and must dispose it on
    /// every path that does not store it. See <see cref="OwnValidatedCopy"/>.
    /// </remarks>
    /// <param name="keyType">The validated key type to generate.</param>
    /// <param name="publicKey">The copy's public key, proven to derive from its private key.</param>
    private KeyPair GenerateValidatedKeyPair(KeyType keyType, out byte[] publicKey)
    {
        try
        {
            var returned = _keyGenerator.Generate(keyType)
                ?? throw new InvalidOperationException("The key generator returned null.");
            return OwnValidatedCopy(returned, keyType, out publicKey);
        }
        catch (Exception ex)
        {
            // Generate receives a validated enum and no cancellation token is delegated to the
            // generator. Every exception from this call is therefore backend-originated: an
            // ObjectDisposedException is the generator's disposed session, an
            // OperationCanceledException is fabricated cancellation, and an ArgumentException
            // describes generator configuration rather than caller input. A generator that calls,
            // on this thread, a store member that takes the backend lock is refused by the
            // operation scope, and that refusal is reported here too. The scope does not refuse
            // Dispose; the callers re-check disposal before they commit.
            throw new KeyStoreException(
                KeyStoreError.Unavailable, $"The key generator failed to create a {keyType} key.", ex);
        }
    }

    /// <summary>
    /// Checks the shape of a pair the key generator returned, copies it into a pair that only
    /// this store references, disposes the generator's instance, and then validates the copy.
    /// Returns the copy, which the caller owns. Throws the validation failure unwrapped; the
    /// caller classifies it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The generator may keep the instance it returned. Validating that instance and then
    /// storing it, or copying it later, would let a generator change what the store keeps after
    /// validation: dispose it, return it again so two aliases share one object, or write through
    /// a span it is lent. So the store copies first, in one borrow, and validates only the copy:
    /// what it validates is what it stores.
    /// </para>
    /// <para>
    /// In that same borrow, before allocating anything sized by the pair, it checks the key type and both backing
    /// lengths against the algorithm table for the requested type (<see cref="KeyTypeExtensions.IsValidKeyLength"/>
    /// and the raw private-key length), not against anything the pair claims. A pair of another
    /// type or shape is refused without a copy, so a generator's output cannot choose the size of
    /// the pinned allocation the store makes under its backend lock. The independent
    /// cryptographic check then runs on the copy.
    /// </para>
    /// <para>
    /// The copy stays under this method's cleanup until the generator's instance has been
    /// disposed and the copy validated, so a failure at either step wipes it. Disposing the
    /// instance waits for its lock, which the generator can hold, and an interrupt does not end
    /// that wait (see <see cref="KeyPair.Dispose"/>). On import the copy also has to leave
    /// <see cref="TransferableKeyMaterial.Consume{T}"/>; the caller, <see cref="ConsumeAndDerive"/>,
    /// keeps it under its own cleanup until that call has returned.
    /// </para>
    /// <para> The request paths never store the generator's
    /// instance, so disposing it cannot wipe a key they stored. The legacy
    /// <see cref="GenerateAsync(string, KeyType, CancellationToken)"/> and
    /// <see cref="ImportAsync(string, KeyPair, CancellationToken)"/> still store the pair they are
    /// given, so a pair one of them stored can be wiped if a generator later returns that same
    /// instance here (issue #118 removes the legacy surface). An instance returned again after this
    /// disposed it cannot be borrowed. Neither can a pair the generator disposed before the copy.
    /// The <see cref="ObjectDisposedException"/> reaches the caller's classification like any other
    /// validation failure. Request calls on one backend run the generator under its lock, so a
    /// second call there gets the instance only after this disposed it. Two stores over different
    /// backends can each copy one instance before either disposes it: the store does not track
    /// instance identity across backends, and no store can detect equal bytes in two instances.
    /// </para>
    /// </remarks>
    private KeyPair OwnValidatedCopy(KeyPair returned, KeyType expectedType, out byte[] publicKey)
    {
        KeyPair? owned = null;
        try
        {
            try
            {
                owned = returned.WithKeyMaterial((type, publicHalf, privateHalf) =>
                {
                    // Shape before any allocation, with the lengths taken from the algorithm
                    // table for the requested type, never from the pair.
                    if (type != expectedType)
                        throw new InvalidOperationException(
                            $"The key generator returned {type} for a {expectedType} request.");
                    if (!expectedType.IsValidKeyLength(publicHalf.Length)
                        || privateHalf.Length != expectedType.PrivateKeyLength())
                        throw new InvalidOperationException(
                            $"The key generator returned a {expectedType} pair with a {publicHalf.Length}-byte " +
                            $"public key and a {privateHalf.Length}-byte private key.");

                    return new KeyPair(type, publicHalf, privateHalf);
                });
                OwnedCopyCreated?.Invoke(owned);
            }
            finally
            {
                // Retire the generator's instance while the copy is still under the outer
                // cleanup: this takes the instance's lock, which the generator can hold.
                returned.Dispose();
            }

            // Reading and independently deriving the public half are part of validating the
            // backend result. A generator can return a disposed pair, or pair key A's public
            // half with key B's private half, without throwing from Generate itself.
            publicKey = RequireConsistentKeyPair(owned, expectedType);
            var validated = owned;
            owned = null;
            return validated;
        }
        finally
        {
            owned?.Dispose();
        }
    }

    private static byte[] RequireConsistentKeyPair(KeyPair keyPair, KeyType expectedType)
    {
        if (keyPair.KeyType != expectedType)
            throw new InvalidOperationException(
                $"The key generator returned {keyPair.KeyType} for a {expectedType} request.");

        var advertisedPublicKey = keyPair.PublicKey;
        var matches = keyPair.WithPrivateKey(privateKey =>
        {
            using var independentlyDerived = KeyVerificationGenerator.FromPrivateKey(expectedType, privateKey);
            return CryptographicOperations.FixedTimeEquals(
                independentlyDerived.PublicKey, advertisedPublicKey);
        });

        if (!matches)
            throw new InvalidOperationException(
                $"The key generator returned mismatched {expectedType} public and private key material.");

        return advertisedPublicKey;
    }

    private static byte[] Utf8(string value) => StrictUtf8.GetBytes(value);

    private static void RequireDefinedKeyType(KeyType keyType, string paramName)
    {
        if (!Enum.IsDefined(keyType))
            throw new ArgumentException($"Key type {(int)keyType} is not a defined {nameof(NetCrypto.KeyType)}.", paramName);
    }

    private static void RequireWithinBound(long actual, int maxInputBytes, string paramName, string what)
    {
        if (actual > maxInputBytes)
            throw new ArgumentException(
                $"The {what} is {actual} bytes, exceeding this store's advertised maximum of {maxInputBytes}.",
                paramName);
    }

    /// <summary>
    /// Reports a disposed store, then a disposed backend, the same order every entry point uses.
    /// Every path that takes the backend lock calls this first thing under it, so a store or
    /// backend disposed while the call waited for the lock is reported before anything is read
    /// or changed. On the mutation paths that is also before the replay lookup.
    /// </summary>
    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        // The backend's flag is written under the lock and is volatile. Read before the lock, it
        // makes a disposed backend fail fast and decides that an already-cancelled call reports
        // disposal. Read under the lock, it decides for a call that waited.
        ObjectDisposedException.ThrowIf(_backend.Disposed, this);
    }

    /// <summary>
    /// <see cref="ThrowIfDisposed"/>, then the caller's cancellation. Called before the lock and
    /// again once the lock is held, so a token cancelled while the call waited for the lock is
    /// honored, and disposal is still reported ahead of it.
    /// </summary>
    private void ThrowIfDisposedOrCancelled(CancellationToken ct)
    {
        ThrowIfDisposed();
        ct.ThrowIfCancellationRequested();
    }

    /// <summary>
    /// Reads the injected clock for a request-based mutation's receipt. Each request mutation
    /// calls this at most once, under the backend lock, after its replay lookup, its token check
    /// and (on generate and import) its duplicate-alias check, and before it changes anything. A
    /// clock failure therefore leaves the mutation with no effect and no receipt. Once the clock
    /// returns, it checks store disposal, backend disposal and the caller's token, in the order
    /// every entry point uses, so a token cancelled while the clock ran is honored before anything
    /// changes, if the store and backend are still live.
    /// </summary>
    /// <remarks>
    /// The classification mirrors <see cref="RouteToProvider"/> (#46). An
    /// <see cref="OperationCanceledException"/> passes through only when the caller's token is
    /// cancelled, and an <see cref="ObjectDisposedException"/> only when this store or its backend
    /// is disposed. Exception filters check both. Everything else is
    /// <see cref="KeyStoreError.Unavailable"/> with the original as the inner exception and no
    /// retry hint. That includes a <see cref="KeyStoreException"/> the
    /// clock throws: its classification and retry hint describe the clock, not this store. The
    /// clock takes no caller input, so nothing it throws is an argument fault.
    /// </remarks>
    /// <param name="ct">The caller's token, so a cancellation claim can be checked against it.</param>
    private DateTimeOffset ReadCommitTime(CancellationToken ct)
    {
        DateTimeOffset now;
        try
        {
            now = _timeProvider.GetUtcNow();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (ObjectDisposedException) when (_disposed || _backend.Disposed)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new KeyStoreException(
                KeyStoreError.Unavailable,
                "The time provider failed to supply the mutation's receipt time. The mutation was not applied.", ex);
        }

        // The clock is injected code running under the backend lock, and the operation scope
        // does not refuse Dispose: it may have disposed the store or its backend. It may also
        // have run long enough for the caller to cancel. Nothing has changed yet, so this is the
        // last point at which cancellation is honored (FR-7b rule 6): the callers go straight on
        // to the generator, the material's acceptance, or the removal.
        ThrowIfDisposedOrCancelled(ct);
        return now;
    }

    private KeyStoreCapability RequireCapability(
        KeyType keyType, KeyStoreOperation operation, KeyStoreAlgorithmId? algorithm)
    {
        return _capabilities.Find(keyType, operation, algorithm)
            ?? throw new KeyStoreException(
                KeyStoreError.Unsupported,
                $"This store does not advertise {operation} for {keyType}" +
                $"{(algorithm is { } id ? $" with algorithm '{id.Value}'" : string.Empty)}.");
    }

    private static KeyStoreAlgorithmSpec ResolveAlgorithm(
        KeyStoreAlgorithmId algorithm, KeyStoreOperation operation, string paramName, string memberPath)
    {
        KeyStoreIdentifier.Require(algorithm.Value, paramName, memberPath);

        if (!KeyStoreAlgorithmTable.TryResolve(algorithm.Value, out var spec) || spec.Operation != operation)
            throw new KeyStoreException(
                KeyStoreError.Unsupported,
                $"Algorithm '{algorithm.Value}' is not an algorithm this store advertises for {operation}.");

        return spec;
    }

    private InMemoryKeyStoreBackend.StoredEntry RequireEntry(string alias, KeyInstanceId instanceId)
    {
        if (!_backend.Keys.TryGetValue(KeyKey(alias), out var entry))
            throw new KeyNotFoundException($"Key alias '{alias}' not found.");

        // The instance check is what generalizes the KeyStoreSigner alias-rebinding defense to
        // the whole surface: an alias that was deleted and re-created holds a different key, and
        // a stale reference must fail rather than silently speak for it.
        if (entry.InstanceId != instanceId)
            throw new KeyNotFoundException(
                $"Key alias '{alias}' no longer holds key instance '{instanceId.Value}'; " +
                "the alias may have been deleted and re-created.");

        return entry;
    }

    private static void RequireKeyMatchesAlgorithm(
        InMemoryKeyStoreBackend.StoredEntry entry, KeyStoreAlgorithmSpec spec)
    {
        if (entry.Info.KeyType != spec.KeyType)
            throw new KeyStoreException(
                KeyStoreError.Unsupported,
                $"Algorithm '{spec.Algorithm.Value}' requires a {spec.KeyType} key, but alias " +
                $"'{entry.Info.Alias}' holds {entry.Info.KeyType}.");
    }

    private static void RequireSameRequest(
        InMemoryKeyStoreBackend.LedgerEntry recorded, byte[] fingerprint, KeyMutationKind kind, KeyOperationId operationId)
    {
        if (!recorded.Fingerprint.AsSpan().SequenceEqual(fingerprint))
            throw new KeyStoreException(
                KeyStoreError.IdempotencyConflict,
                $"Operation id '{operationId.Value}' was already used in this namespace for a different " +
                $"{kind} request. Mint a new operation id, or replay the original request unchanged.");
    }

    private byte[] ComputeFingerprint(KeyMutationKind kind, params ReadOnlySpan<byte[]> parts)
    {
        // Length-prefixed so no two distinct field sequences can produce the same bytes: a
        // naive delimiter-joined encoding would let an alias containing the delimiter forge a
        // collision and silently replay somebody else's mutation.
        var buffer = new List<byte>();
        Append(buffer, Utf8(_namespaceId.Value));
        Append(buffer, Utf8(kind.ToString()));
        foreach (var part in parts)
            Append(buffer, part);

        return Hash.Sha256(CollectionsMarshal.AsSpan(buffer));

        static void Append(List<byte> target, ReadOnlySpan<byte> part)
        {
            Span<byte> length = stackalloc byte[4];
            BinaryPrimitives.WriteInt32BigEndian(length, part.Length);
            target.AddRange(length);
            target.AddRange(part);
        }
    }

    /// <summary>
    /// Borrows an isolated private-key copy and translates failures around the injected provider
    /// call. Translated exceptions retain the original as their inner exception.
    /// </summary>
    /// <param name="keyPair">The key pair owned by the store.</param>
    /// <param name="operation">The operation the provider performs using the key.</param>
    /// <param name="use">Invokes the provider with the isolated private key.</param>
    /// <param name="paramName">The calling member's own parameter, for caller-attributable faults.</param>
    /// <param name="what">What was being attempted, for the message.</param>
    /// <param name="ct">The caller's token, so a cancellation claim can be checked against it.</param>
    /// <param name="callerInputParameterName">
    /// The provider parameter for a caller input whose rejection can be attributed to the request.
    /// Use <see langword="null"/> when the store handles all caller argument checks.
    /// </param>
    /// <param name="callerSuppliedKeyMaterial">
    /// Whether the operation forwards caller-supplied <em>key</em> material (a peer public key).
    /// Agreement historically maps a provider <see cref="CryptographicException"/> to
    /// <see cref="ArgumentException"/> to cover off-curve and low-order peer points.
    /// Signing operations report this exception as a backend failure.
    /// </param>
    private byte[] RouteToProvider(
        KeyPair keyPair, KeyStoreOperation operation, Func<ReadOnlySpan<byte>, byte[]> use,
        string paramName, string what, CancellationToken ct, string? callerInputParameterName,
        bool callerSuppliedKeyMaterial = false)
    {
        try
        {
            return keyPair.WithProviderKey(operation, use);
        }
        // Only honor a cancellation claim the caller actually made: a provider inventing one
        // would otherwise report a rollback that never happened ("cancellation never lies").
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (ObjectDisposedException) when (_disposed || _backend.Disposed)
        {
            throw;
        }
        catch (ArgumentException ex) when (callerInputParameterName is not null
            && ex.ParamName == callerInputParameterName)
        {
            throw new ArgumentException(
                $"The request is invalid for the stored key's algorithm ({what}).", paramName, ex);
        }
        catch (CryptographicException ex) when (callerSuppliedKeyMaterial)
        {
            // Agreement providers may use this exception for an unusable peer point.
            throw new ArgumentException(
                $"The supplied key material is invalid for the stored key's algorithm ({what}).", paramName, ex);
        }
        catch (Exception ex)
        {
            throw new KeyStoreException(
                KeyStoreError.Unavailable, $"The key store could not complete {what}.", ex);
        }
    }

    /// <summary>
    /// NFR-6.2: assert that produced output really speaks for the identity this store advertises
    /// for the key, before the value reaches the caller.
    /// </summary>
    /// <remarks>
    /// Length is not identity. A provider is an arbitrary injected implementation, and a
    /// length-only check accepts a signature made under a completely different key — the exact
    /// failure <see cref="KeyStoreSigner"/> already defends against on the recoverable path,
    /// where a signature happens to encode its own signer. Verification runs through a private
    /// <see cref="DefaultCryptoProvider"/> rather than the injected one, so a provider cannot
    /// both forge the signature and bless it.
    /// </remarks>
    private static void RequireSpeaksForTheAdvertisedKey(
        InMemoryKeyStoreBackend.StoredEntry entry, KeyStoreAlgorithmSpec spec, byte[] data, byte[] signature)
    {
        bool verified;
        try
        {
            verified = VerificationProvider.Verify(
                spec.KeyType, entry.Info.PublicKey, data, signature, spec.Format);
        }
        catch (Exception ex)
        {
            throw new KeyStoreException(
                KeyStoreError.Unavailable,
                "The cryptographic provider returned a signature that could not be checked against " +
                $"the public key this store advertises for alias '{entry.Info.Alias}'.", ex);
        }

        if (!verified)
            throw new KeyStoreException(
                KeyStoreError.Unavailable,
                "The cryptographic provider returned a signature that does not verify under the public " +
                $"key this store advertises for alias '{entry.Info.Alias}'.");
    }

    /// <summary>
    /// Validates and defensively copies a provider result before it reaches the caller (NFR-6):
    /// a provider may return a wrongly-sized buffer and may retain and later mutate the array it
    /// returned. The length is checked before the copy, so an oversized result costs none. Only
    /// the verified private copy is handed out.
    /// </summary>
    /// <param name="result">What the provider returned.</param>
    /// <param name="expectedLength">The exact length the algorithm fixes, if it fixes one.</param>
    /// <param name="what">What the result is, for the message.</param>
    /// <param name="maxLength">An upper bound, for an encoding whose length is not fixed.</param>
    private static byte[] CheckedResult(byte[] result, int? expectedLength, string what, int? maxLength = null)
    {
        if (result is null || result.Length == 0)
            throw new KeyStoreException(
                KeyStoreError.Unavailable, $"The cryptographic provider returned an empty {what}.");

        if (expectedLength is { } expected && result.Length != expected)
            throw new KeyStoreException(
                KeyStoreError.Unavailable,
                $"The cryptographic provider returned a {result.Length}-byte {what}; " +
                $"the requested algorithm produces {expected} bytes.");

        if (maxLength is { } max && result.Length > max)
            throw new KeyStoreException(
                KeyStoreError.Unavailable,
                $"The cryptographic provider returned a {result.Length}-byte {what}; " +
                $"the requested algorithm produces at most {max} bytes.");

        return (byte[])result.Clone();
    }

    /// <summary>
    /// <see cref="CheckedResult"/> for a signature under a <see cref="KeyStoreOperation.Sign"/>
    /// identifier: the exact length the identifier fixes or, for DER, its upper bound, from the
    /// table <see cref="KeyInstanceSigner"/> uses too.
    /// </summary>
    private static byte[] CheckedSignature(byte[] signature, KeyStoreAlgorithmSpec spec)
    {
        var length = KeyStoreAlgorithmTable.SignatureLengthOf(spec);
        return length.Exact
            ? CheckedResult(signature, length.Bound, "signature")
            : CheckedResult(signature, expectedLength: null, "signature", maxLength: length.Bound);
    }

    private static int? ExpectedSharedSecretLength(KeyStoreAlgorithmSpec spec) => spec.Algorithm.Value switch
    {
        "ecdh-x25519" => 32,
        "ecdh-p256" => 32,
        "ecdh-p384" => 48,
        "ecdh-p521" => 66,
        _ => null,
    };

    private static KeyStoreCapabilitySet BuildCapabilities(bool bbsAvailable)
    {
        var capabilities = new List<KeyStoreCapability>();

        // Every key type the process can mint and hold can be generated and imported; neither
        // operation selects an algorithm, so the bound is on the alias.
        foreach (var keyType in Enum.GetValues<KeyType>())
        {
            capabilities.Add(new KeyStoreCapability(keyType, KeyStoreOperation.Generate, null, MaxAliasBytes));
            capabilities.Add(new KeyStoreCapability(keyType, KeyStoreOperation.Import, null, MaxAliasBytes));
        }

        foreach (var spec in KeyStoreAlgorithmTable.All)
        {
            // BBS is advertised exactly when the native implementation is loadable — the
            // generalization of IBbsCryptoProvider.IsAvailable this contract is built on.
            if (spec.Operation == KeyStoreOperation.BbsSign && !bbsAvailable)
                continue;

            var maxInputBytes = spec.Operation switch
            {
                KeyStoreOperation.Sign => MaxSignInputBytes,
                KeyStoreOperation.KeyAgreement => MaxAgreementInputBytes,
                KeyStoreOperation.BbsSign => MaxBbsInputBytes,
                _ => MaxAliasBytes,
            };

            capabilities.Add(new KeyStoreCapability(spec.KeyType, spec.Operation, spec.Algorithm, maxInputBytes));
        }

        // Recoverable digest signing selects no algorithm: secp256k1 fixes the curve, the digest
        // is signed as-is, and the encoding is RecoverableSignature's. The bound is the digest.
        capabilities.Add(new KeyStoreCapability(
            KeyType.Secp256k1, KeyStoreOperation.SignDigest, null, MaxDigestInputBytes));

        return new KeyStoreCapabilitySet(ComputeRevision(capabilities), capabilities);
    }

    // Derived from the contents rather than minted at random, so the revision is stable for the
    // instance lifetime by construction, and two stores advertising the same capabilities agree
    // — which is the only honest meaning of "the snapshot did not change".
    private static string ComputeRevision(IEnumerable<KeyStoreCapability> capabilities)
    {
        var canonical = string.Join('\n', capabilities
            .Select(c => $"{c.KeyType}|{c.Operation}|{c.Algorithm?.Value ?? "-"}|{c.MaxInputBytes}")
            .OrderBy(line => line, StringComparer.Ordinal));

        return Base64Url.Encode(Hash.Sha256(Encoding.UTF8.GetBytes(canonical)));
    }
}
