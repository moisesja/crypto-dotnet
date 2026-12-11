namespace NetCrypto;

/// <summary>
/// The kinds of state-changing operation a capable key store records under an idempotency key.
/// </summary>
/// <remarks>
/// Mutation identity is the triple
/// <c>(<see cref="KeyStoreNamespaceId"/>, <see cref="KeyMutationKind"/>, <see cref="KeyOperationId"/>)</c>,
/// so the same operation id may be used once per kind, and never collides across namespaces.
/// </remarks>
public enum KeyMutationKind
{
    /// <summary>Creation of a new key inside the store.</summary>
    Generate,

    /// <summary>Transfer of externally-generated key material into the store.</summary>
    Import,

    /// <summary>Destruction of a stored key.</summary>
    Delete,
}

/// <summary>The result of a generate or import: what now exists, and whether this call created it.</summary>
/// <remarks>
/// The created key instance's identity is <c>Info.InstanceId</c>
/// (<see cref="StoredKeyInfo.InstanceId"/>), the one place the result carries it. Before 2.0.0 the
/// result also had an <c>InstanceId</c> of its own, which nothing checked against the info's;
/// issue #118 removed it.
/// </remarks>
/// <param name="Info">
/// Public metadata for the key, including its <see cref="StoredKeyInfo.InstanceId"/>, which must
/// not be <c>default</c>. Never contains private key material, and never <c>null</c>.
/// </param>
/// <param name="Replayed">
/// <c>true</c> when this call matched an earlier mutation under the same
/// <see cref="KeyOperationId"/> and returned that original outcome instead of performing a new
/// one. The logical result is the same either way — which is the point — but a caller
/// reconciling an ambiguous retry learns which call actually did the work.
/// <para>
/// A replay reports what the original mutation <em>did</em>, not what exists now: if the key was
/// deleted in between, the replay still describes the key that was created, and
/// <see cref="ICapableKeyStore.GetInfoAsync(string, KeyInstanceId, CancellationToken)"/> is the
/// way to ask whether it is still there.
/// </para>
/// </param>
public sealed record KeyMutationResult(StoredKeyInfo Info, bool Replayed)
{
    private readonly StoredKeyInfo _info = MutationInfo.Require(Info, nameof(Info));

    /// <inheritdoc cref="KeyMutationResult" />
    /// <remarks>
    /// Checked on <c>init</c> as well as in the constructor, because a <c>with</c> expression skips
    /// a property initializer: the info must not be <c>null</c>, and its
    /// <see cref="StoredKeyInfo.InstanceId"/>, the result's only instance id, must not be
    /// <c>default</c>. (A <see cref="StoredKeyInfo"/> refuses a <c>default</c> id itself, but one
    /// built by a serializer that ignores <c>required</c> members can still carry one.)
    /// </remarks>
    /// <exception cref="ArgumentNullException">The value is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">The value's <see cref="StoredKeyInfo.InstanceId"/> is <c>default</c>.</exception>
    public StoredKeyInfo Info
    {
        get => _info;
        init => _info = MutationInfo.Require(value, nameof(Info));
    }
}

/// <summary>
/// The check every mutation result and receipt applies to the <see cref="StoredKeyInfo"/> that
/// carries its key's instance id.
/// </summary>
internal static class MutationInfo
{
    /// <summary>
    /// Returns <paramref name="info"/> when it is not <c>null</c> and its instance id is not
    /// <c>default</c>; otherwise throws, naming <paramref name="paramName"/>.
    /// </summary>
    internal static StoredKeyInfo Require(StoredKeyInfo? info, string paramName)
    {
        ArgumentNullException.ThrowIfNull(info, paramName);
        KeyStoreIdentifier.Require(
            info.InstanceId.Value, paramName, $"{nameof(StoredKeyInfo)}.{nameof(StoredKeyInfo.InstanceId)}");
        return info;
    }
}

/// <summary>The result of a delete.</summary>
/// <param name="Deleted">
/// <c>true</c> when a key was destroyed. <c>false</c> when nothing matched — no such alias, or
/// the alias holds a <em>different</em> key instance than the request named, which is not an
/// error but is emphatically not a deletion either.
/// </param>
/// <param name="Replayed">
/// <c>true</c> when this call matched an earlier delete under the same
/// <see cref="KeyOperationId"/> and returned that original outcome.
/// </param>
public sealed record KeyDeleteResult(bool Deleted, bool Replayed);

/// <summary>
/// A durable receipt for one mutation — the record that makes an ambiguous cloud call
/// recoverable.
/// </summary>
/// <remarks>
/// <para>
/// When a mutation returns <see cref="KeyStoreError.OutcomeUnknown"/>, the caller cannot tell
/// whether the backend applied it. The receipt answers that question after the fact, without
/// re-issuing the mutation — which matters most for import, where re-issuing means
/// re-transmitting private key material that may already have been accepted.
/// </para>
/// <para>
/// The taxonomy is closed: <see cref="KeyGeneratedOutcome"/>, <see cref="KeyImportedOutcome"/>,
/// and <see cref="KeyDeletionOutcome"/> are the only forms, one per
/// <see cref="KeyMutationKind"/>, so a receipt's <see cref="Kind"/> always matches its type. No
/// type in another assembly can be a receipt (since 2.0.0, issue #118; before, any assembly could
/// derive one through the record's protected copy constructor): a record there can derive from
/// this one only as an abstract record, and nothing can complete it. The three receipts are
/// sealed. The exception is a friend assembly named in this library's <c>InternalsVisibleTo</c>,
/// today only the test assembly <c>NetCrypto.Tests</c>; the grant is keyed on the assembly name
/// alone, because this library is not strong-named. This holds under the C# accessibility rules
/// and the runtime's access checks; code that switches those checks off (for example with
/// <c>IgnoresAccessChecksToAttribute</c>) is outside any .NET accessibility contract.
/// </para>
/// </remarks>
public abstract record KeyMutationOutcome
{
    // Closes the family. An unsealed record's copy constructor must be public or protected
    // (CS8878), and the compiler synthesizes a protected one, so a private protected constructor
    // alone leaves derivation open: another assembly can declare a record that chains to the copy
    // constructor. A type outside this assembly cannot override a private protected member, so it
    // can never implement this one: a derived record there can be abstract, but no concrete one
    // compiles (CS0534), and the runtime refuses one built by other means (TypeLoadException). The
    // ExternalStore test project, which has no InternalsVisibleTo grant, proves it by compiling the
    // derivations and asserting the errors.
    private protected abstract void ClosedToOtherAssemblies();

    private protected KeyMutationOutcome(KeyOperationId operationId, KeyMutationKind kind, DateTimeOffset recordedAt)
    {
        // A receipt is found by its operation id, so one without an id answers no lookup. A
        // KeyOperationId validates itself on construction and on init; only default slips past
        // that, and it is refused here. The property has no setter, so a with expression copies
        // the checked value and cannot replace it.
        KeyStoreIdentifier.Require(operationId.Value, nameof(operationId), "operation id");
        OperationId = operationId;
        Kind = kind;
        RecordedAt = recordedAt;
    }

    /// <summary>The idempotency key the mutation was recorded under.</summary>
    public KeyOperationId OperationId { get; }

    /// <summary>Which kind of mutation this receipt describes.</summary>
    public KeyMutationKind Kind { get; }

    /// <summary>
    /// The store's own clock reading for the mutation, taken during the call that applied it — not
    /// the time the receipt was read. <see cref="CapableInMemoryKeyStore"/> takes it under its
    /// backend lock, before the mutation changes anything.
    /// </summary>
    public DateTimeOffset RecordedAt { get; }
}

/// <summary>Receipt for a completed key generation.</summary>
/// <remarks>
/// The created key instance's identity is <c>Info.InstanceId</c>. Before 2.0.0 the receipt also had
/// an <c>InstanceId</c> of its own; issue #118 removed the duplicate.
/// </remarks>
public sealed record KeyGeneratedOutcome : KeyMutationOutcome
{
    /// <summary>Records a completed key generation.</summary>
    /// <param name="operationId">The idempotency key the generation was recorded under.</param>
    /// <param name="recordedAt">The store's own clock reading for the generation.</param>
    /// <param name="info">Public metadata for the created key, including its instance id.</param>
    /// <exception cref="ArgumentNullException"><paramref name="info"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="operationId"/> is <c>default</c>, or <paramref name="info"/>'s instance id is
    /// <c>default</c>.
    /// </exception>
    public KeyGeneratedOutcome(KeyOperationId operationId, DateTimeOffset recordedAt, StoredKeyInfo info)
        : base(operationId, KeyMutationKind.Generate, recordedAt)
    {
        Info = MutationInfo.Require(info, nameof(info));
    }

    /// <summary>
    /// Public metadata for the created key, including its <see cref="StoredKeyInfo.InstanceId"/>.
    /// Never contains private key material.
    /// </summary>
    public StoredKeyInfo Info { get; }

    private protected override void ClosedToOtherAssemblies()
    {
    }
}

/// <summary>Receipt for a completed key import.</summary>
/// <remarks>
/// The imported key instance's identity is <c>Info.InstanceId</c>. Before 2.0.0 the receipt also had
/// an <c>InstanceId</c> of its own; issue #118 removed the duplicate.
/// </remarks>
public sealed record KeyImportedOutcome : KeyMutationOutcome
{
    /// <summary>Records a completed key import.</summary>
    /// <param name="operationId">The idempotency key the import was recorded under.</param>
    /// <param name="recordedAt">The store's own clock reading for the import.</param>
    /// <param name="info">Public metadata for the imported key, including its instance id.</param>
    /// <exception cref="ArgumentNullException"><paramref name="info"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="operationId"/> is <c>default</c>, or <paramref name="info"/>'s instance id is
    /// <c>default</c>.
    /// </exception>
    public KeyImportedOutcome(KeyOperationId operationId, DateTimeOffset recordedAt, StoredKeyInfo info)
        : base(operationId, KeyMutationKind.Import, recordedAt)
    {
        Info = MutationInfo.Require(info, nameof(info));
    }

    /// <summary>
    /// Public metadata for the imported key, including its <see cref="StoredKeyInfo.InstanceId"/>.
    /// Never contains private key material.
    /// </summary>
    public StoredKeyInfo Info { get; }

    private protected override void ClosedToOtherAssemblies()
    {
    }
}

/// <summary>Receipt for a completed delete.</summary>
public sealed record KeyDeletionOutcome : KeyMutationOutcome
{
    /// <summary>Records a completed delete.</summary>
    /// <param name="operationId">The idempotency key the delete was recorded under.</param>
    /// <param name="recordedAt">The store's own clock reading for the delete.</param>
    /// <param name="instanceId">The key instance the delete addressed.</param>
    /// <param name="deleted">Whether a key was actually destroyed.</param>
    /// <exception cref="ArgumentException">
    /// <paramref name="operationId"/> or <paramref name="instanceId"/> is <c>default</c>.
    /// </exception>
    public KeyDeletionOutcome(
        KeyOperationId operationId, DateTimeOffset recordedAt, KeyInstanceId instanceId, bool deleted)
        : base(operationId, KeyMutationKind.Delete, recordedAt)
    {
        // The only id a delete receipt carries (it has no StoredKeyInfo). A KeyInstanceId validates
        // itself; only default slips past that. No setter, so a with expression cannot replace it.
        KeyStoreIdentifier.Require(instanceId.Value, nameof(instanceId), "key instance id");
        InstanceId = instanceId;
        Deleted = deleted;
    }

    /// <summary>The key instance the delete addressed.</summary>
    public KeyInstanceId InstanceId { get; }

    private protected override void ClosedToOtherAssemblies()
    {
    }

    /// <summary>
    /// Whether a key was actually destroyed, or nothing matched the alias and instance id.
    /// </summary>
    public bool Deleted { get; }
}
