namespace NetCrypto;

/// <summary>
/// The shared state behind one or more <see cref="CapableInMemoryKeyStore"/> instances: the
/// keys, and the mutation ledger that makes their mutations idempotent. For tests and
/// development. NOT for production use.
/// </summary>
/// <remarks>
/// <para>
/// This exists because the two properties it backs are only meaningful across instances.
/// <b>Namespace isolation</b> is a claim about two stores over <em>one</em> backend refusing to
/// see each other's keys — over two separate dictionaries it would be vacuously true.
/// <b>Ledger durability</b> is a claim about a receipt outliving the store instance that wrote
/// it — a new <see cref="CapableInMemoryKeyStore"/> over the same backend is this library's
/// stand-in for a process restart.
/// </para>
/// <para>
/// The backend owns the key material it holds: disposing it zeroizes every stored key pair
/// across every namespace. A store that was handed a backend does not dispose it — the backend
/// outlives any one store, which is the whole point — so dispose it yourself. A store that
/// created its own backend disposes it along with itself.
/// </para>
/// <para>
/// Receipts are retained for the lifetime of the backend, which trivially satisfies the
/// contract's ≥ 24 hour retention floor for as long as the process lives, and just as trivially
/// fails to survive the process. A production store persists them.
/// </para>
/// </remarks>
public sealed class InMemoryKeyStoreBackend : IDisposable
{
    // One lock for the whole backend. A reference implementation optimizes for being obviously
    // correct: every mutation reads the ledger, decides, and commits key + receipt as one
    // indivisible step, which is exactly the atomicity the idempotency contract requires and
    // exactly what a finer-grained scheme would put at risk.
    internal readonly object Gate = new();

    internal readonly Dictionary<(string Namespace, string Alias), StoredEntry> Keys = new();
    internal readonly Dictionary<(string Namespace, KeyMutationKind Kind, string OperationId), LedgerEntry> Ledger = new();

    // Written under Gate, but also read without it. Most store members check it before taking the
    // lock (the request-based mutations check only the store's own flag there). That makes a
    // disposed backend fail fast and an already-cancelled call report disposal rather than
    // cancellation; for that call the unlocked read alone decides which it reports. Volatile keeps
    // that read from being cached or reordered, as for the store's own disposed flag. It does not
    // make a racing Dispose visible sooner: a caller that saw Dispose complete learned it through
    // synchronization that already publishes the write. Disposal while a call waits for the lock
    // is decided again under Gate.
    internal volatile bool Disposed;

    /// <summary>Creates an empty backend.</summary>
    public InMemoryKeyStoreBackend()
    {
    }

    /// <summary>
    /// Zeroizes every stored key pair in every namespace and marks the backend disposed.
    /// Idempotent; subsequent operations on any store over it throw
    /// <see cref="ObjectDisposedException"/>. The mutation ledger holds only public metadata,
    /// so it needs no wiping.
    /// </summary>
    /// <remarks>
    /// When another thread is running an operation on a store over this backend, this call waits
    /// for that operation to finish first. <see cref="Thread.Interrupt"/> does not end that wait
    /// or skip the wipe: if the thread is interrupted while it waits, this call still wipes every
    /// key and returns, and the interrupt stays pending on the thread, as if it had arrived just
    /// after the call returned. Called on the thread that is running such an operation, for
    /// example by an injected key generator or time provider, it does not wait: it disposes the
    /// backend inside that operation.
    /// </remarks>
    public void Dispose()
    {
        // Taken without letting an interrupt skip the wipe (#122). A store that owns this backend
        // has already marked itself disposed, so a skipped wipe here would never be retried.
        using (UninterruptibleLock.Enter(Gate))
        {
            if (Disposed)
                return;
            Disposed = true;

            foreach (var entry in Keys.Values)
                entry.KeyPair.Dispose();
            Keys.Clear();
            Ledger.Clear();
        }
    }

    /// <summary>One stored key: the material, its public metadata, and its immutable identity.</summary>
    internal sealed record StoredEntry(KeyPair KeyPair, StoredKeyInfo Info, KeyInstanceId InstanceId);

    /// <summary>
    /// One mutation receipt, paired with the canonical fingerprint of the request that produced
    /// it — the fingerprint is what distinguishes an honest retry from a different request
    /// reusing the same idempotency key.
    /// </summary>
    internal sealed record LedgerEntry(byte[] Fingerprint, KeyMutationOutcome Outcome, bool Deleted);
}
