using System.Security.Cryptography;

namespace NetCrypto;

/// <summary>
/// A dictionary-backed <see cref="IBbsHolderStateStore"/> for tests and development. NOT for production use:
/// every record is lost when the process exits.
/// </summary>
/// <remarks>
/// <para>
/// It shows the store contract end to end. It copies each record into a pinned buffer before
/// <see cref="CreateAsync"/> returns, refuses to overwrite an id, returns a fresh pinned copy from each
/// <see cref="ReadAsync"/>, and wipes a record when it is deleted and every record when the store is disposed.
/// A new <see cref="BbsHolderStateCustody"/> over the same store instance stands in for a process restart.
/// </para>
/// <para>
/// Operations are serialized by one lock and complete synchronously. A cancelled token is honored before the
/// call changes anything. After disposal, every operation throws <see cref="ObjectDisposedException"/>. An
/// interrupt while <see cref="CreateAsync"/>, <see cref="DeleteAsync"/> or <see cref="Dispose"/> waits for the lock
/// does not skip its copy or wipe; the interrupt stays pending on the thread.
/// </para>
/// </remarks>
public sealed class InMemoryBbsHolderStateStore : IBbsHolderStateStore, IDisposable
{
    private readonly object _gate = new();
    private readonly Dictionary<string, byte[]> _records = new(StringComparer.Ordinal);
    private bool _disposed;

    /// <summary>Creates an empty store.</summary>
    public InMemoryBbsHolderStateStore()
    {
    }

    /// <summary>The number of records the store holds.</summary>
    /// <exception cref="ObjectDisposedException">The store has been disposed.</exception>
    public int Count
    {
        get
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return _records.Count;
            }
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentNullException"><paramref name="id"/> is <c>null</c>.</exception>
    /// <exception cref="InvalidOperationException">The store already holds a record under <paramref name="id"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> is cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The store has been disposed.</exception>
    public Task CreateAsync(string id, ReadOnlyMemory<byte> record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        ct.ThrowIfCancellationRequested();
        var copy = GC.AllocateArray<byte>(record.Length, pinned: true);
        record.Span.CopyTo(copy);
        // Taken without letting an interrupt skip the wipe or the add, as for Delete and Dispose (#122).
        using (UninterruptibleLock.Enter(_gate))
        {
            if (!_disposed && _records.TryAdd(id, copy))
                return Task.CompletedTask;
            CryptographicOperations.ZeroMemory(copy);
            ObjectDisposedException.ThrowIf(_disposed, this);
            throw new InvalidOperationException("The store already holds a record under this id.");
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentNullException"><paramref name="id"/> is <c>null</c>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> is cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The store has been disposed.</exception>
    public Task<byte[]?> ReadAsync(string id, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        ct.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_records.TryGetValue(id, out var stored))
                return Task.FromResult<byte[]?>(null);
            var copy = GC.AllocateArray<byte>(stored.Length, pinned: true);
            stored.CopyTo(copy, 0);
            return Task.FromResult<byte[]?>(copy);
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentNullException"><paramref name="id"/> is <c>null</c>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> is cancelled.</exception>
    /// <exception cref="ObjectDisposedException">The store has been disposed.</exception>
    public Task<bool> DeleteAsync(string id, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        ct.ThrowIfCancellationRequested();
        using (UninterruptibleLock.Enter(_gate))
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_records.Remove(id, out var stored))
                return Task.FromResult(false);
            CryptographicOperations.ZeroMemory(stored);
            return Task.FromResult(true);
        }
    }

    /// <summary>Wipes and removes every record. Idempotent.</summary>
    /// <remarks>An interrupt while this call waits for the store's lock does not skip the wipe.</remarks>
    public void Dispose()
    {
        using (UninterruptibleLock.Enter(_gate))
        {
            if (_disposed)
                return;
            _disposed = true;
            foreach (var stored in _records.Values)
                CryptographicOperations.ZeroMemory(stored);
            _records.Clear();
        }
    }
}
