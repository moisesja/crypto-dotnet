namespace NetCrypto;

/// <summary>A durable reference to a Blind BBS holder-binding secret kept in an <see cref="IBbsHolderStateStore"/>.</summary>
/// <remarks>
/// <para>
/// <see cref="IBbsHolderBindingCustody.CreateHolderBindingSecretAsync"/> mints the value. Store it as a string with
/// the wallet profile and pass it back to reopen state after a restart. It names the secret and reveals nothing
/// about it.
/// </para>
/// <para>
/// The constructor and the <c>init</c> accessor accept exactly the minted form: <c>hbs-</c> followed by 32
/// lowercase hexadecimal digits. A <c>default</c> value has a <c>null</c> <see cref="Value"/>, and every custody
/// member rejects it with an <see cref="ArgumentException"/> naming its parameter.
/// </para>
/// </remarks>
/// <param name="Value">The minted reference: <c>hbs-</c> followed by 32 lowercase hexadecimal digits.</param>
/// <exception cref="ArgumentNullException"><paramref name="Value"/> is <c>null</c>.</exception>
/// <exception cref="ArgumentException"><paramref name="Value"/> is not in the minted form.</exception>
public readonly record struct BbsHolderBindingSecretReference(string Value)
{
    private readonly string _value = BbsStateReference.Validate(Value, BbsStateReference.HolderBindingSecret, nameof(Value));

    /// <inheritdoc cref="BbsHolderBindingSecretReference" />
    /// <remarks>Validated on the <c>init</c> accessor, so a <c>with</c> expression cannot install a value the constructor rejects.</remarks>
    public string Value
    {
        get => _value;
        init => _value = BbsStateReference.Validate(value, BbsStateReference.HolderBindingSecret, nameof(Value));
    }

    /// <summary>The reference string, or the empty string for a <c>default</c> instance.</summary>
    public override string ToString() => Value ?? string.Empty;
}

/// <summary>A durable reference to the private state of one holder-binding issuance.</summary>
/// <remarks>
/// <see cref="IBbsHolderBindingCustody.CreateHolderBindingCommitmentAsync"/> mints the value. Store it with the
/// credential the issuance produced. The minted form is <c>hbi-</c> followed by 32 lowercase hexadecimal digits;
/// the constructor and the <c>init</c> accessor accept nothing else.
/// </remarks>
/// <param name="Value">The minted reference: <c>hbi-</c> followed by 32 lowercase hexadecimal digits.</param>
/// <exception cref="ArgumentNullException"><paramref name="Value"/> is <c>null</c>.</exception>
/// <exception cref="ArgumentException"><paramref name="Value"/> is not in the minted form.</exception>
public readonly record struct BbsHolderBindingIssuanceReference(string Value)
{
    private readonly string _value = BbsStateReference.Validate(Value, BbsStateReference.HolderBindingIssuance, nameof(Value));

    /// <inheritdoc cref="BbsHolderBindingIssuanceReference" />
    /// <remarks>Validated on the <c>init</c> accessor, so a <c>with</c> expression cannot install a value the constructor rejects.</remarks>
    public string Value
    {
        get => _value;
        init => _value = BbsStateReference.Validate(value, BbsStateReference.HolderBindingIssuance, nameof(Value));
    }

    /// <summary>The reference string, or the empty string for a <c>default</c> instance.</summary>
    public override string ToString() => Value ?? string.Empty;
}

/// <summary>A durable reference to a BBS pseudonym (prover nym) secret kept in an <see cref="IBbsHolderStateStore"/>.</summary>
/// <remarks>
/// <see cref="IBbsPseudonymCustody.CreatePseudonymSecretAsync"/> mints the value. The minted form is <c>pns-</c>
/// followed by 32 lowercase hexadecimal digits; the constructor and the <c>init</c> accessor accept nothing else.
/// </remarks>
/// <param name="Value">The minted reference: <c>pns-</c> followed by 32 lowercase hexadecimal digits.</param>
/// <exception cref="ArgumentNullException"><paramref name="Value"/> is <c>null</c>.</exception>
/// <exception cref="ArgumentException"><paramref name="Value"/> is not in the minted form.</exception>
public readonly record struct BbsPseudonymSecretReference(string Value)
{
    private readonly string _value = BbsStateReference.Validate(Value, BbsStateReference.PseudonymSecret, nameof(Value));

    /// <inheritdoc cref="BbsPseudonymSecretReference" />
    /// <remarks>Validated on the <c>init</c> accessor, so a <c>with</c> expression cannot install a value the constructor rejects.</remarks>
    public string Value
    {
        get => _value;
        init => _value = BbsStateReference.Validate(value, BbsStateReference.PseudonymSecret, nameof(Value));
    }

    /// <summary>The reference string, or the empty string for a <c>default</c> instance.</summary>
    public override string ToString() => Value ?? string.Empty;
}

/// <summary>A durable reference to the private state of one pseudonym issuance.</summary>
/// <remarks>
/// <see cref="IBbsPseudonymCustody.CreatePseudonymCommitmentAsync"/> mints the value. The minted form is
/// <c>pni-</c> followed by 32 lowercase hexadecimal digits; the constructor and the <c>init</c> accessor accept
/// nothing else.
/// </remarks>
/// <param name="Value">The minted reference: <c>pni-</c> followed by 32 lowercase hexadecimal digits.</param>
/// <exception cref="ArgumentNullException"><paramref name="Value"/> is <c>null</c>.</exception>
/// <exception cref="ArgumentException"><paramref name="Value"/> is not in the minted form.</exception>
public readonly record struct BbsPseudonymIssuanceReference(string Value)
{
    private readonly string _value = BbsStateReference.Validate(Value, BbsStateReference.PseudonymIssuance, nameof(Value));

    /// <inheritdoc cref="BbsPseudonymIssuanceReference" />
    /// <remarks>Validated on the <c>init</c> accessor, so a <c>with</c> expression cannot install a value the constructor rejects.</remarks>
    public string Value
    {
        get => _value;
        init => _value = BbsStateReference.Validate(value, BbsStateReference.PseudonymIssuance, nameof(Value));
    }

    /// <summary>The reference string, or the empty string for a <c>default</c> instance.</summary>
    public override string ToString() => Value ?? string.Empty;
}

/// <summary>The four kinds of durable holder state, their reference prefixes, and their record kind bytes.</summary>
internal sealed class BbsStateReference
{
    internal const int IdBytes = 16;
    private const int PrefixLength = 4;
    internal const int Length = PrefixLength + 2 * IdBytes;

    internal static readonly BbsStateReference HolderBindingSecret = new("hbs-", 1, "holder-binding secret reference");
    internal static readonly BbsStateReference HolderBindingIssuance = new("hbi-", 2, "holder-binding issuance reference");
    internal static readonly BbsStateReference PseudonymSecret = new("pns-", 3, "pseudonym secret reference");
    internal static readonly BbsStateReference PseudonymIssuance = new("pni-", 4, "pseudonym issuance reference");

    private BbsStateReference(string prefix, byte kind, string description)
    {
        Prefix = prefix;
        Kind = kind;
        Description = description;
    }

    internal string Prefix { get; }

    /// <summary>The record kind byte stored under a reference of this kind.</summary>
    internal byte Kind { get; }

    private string Description { get; }

    /// <summary>Validates a reference value at construction. The message never repeats the caller's text.</summary>
    internal static string Validate(string value, BbsStateReference kind, string paramName)
    {
        ArgumentNullException.ThrowIfNull(value, paramName);
        if (!kind.IsWellFormed(value))
            throw new ArgumentException(
                $"A {kind.Description} must be '{kind.Prefix}' followed by 32 lowercase hexadecimal digits.", paramName);
        return value;
    }

    /// <summary>Rejects the <c>default</c> value at a consuming member, naming that member's parameter.</summary>
    internal void Require(string? value, string paramName)
    {
        if (value is null || !IsWellFormed(value))
            throw new ArgumentException($"The {Description} must be a value minted by the custody service.", paramName);
    }

    /// <summary>Writes a fresh id into <paramref name="id"/> and returns the reference string for it.</summary>
    /// <remarks>
    /// An id needs uniqueness, not secrecy, so it is a new GUID's 16 bytes, as for <see cref="KeyInstanceId"/> in
    /// <see cref="CapableInMemoryKeyStore"/>. FR-23 keeps the platform generator behind <see cref="DefaultRandomSource"/>.
    /// </remarks>
    internal string Mint(Span<byte> id)
    {
        if (!Guid.NewGuid().TryWriteBytes(id))
            throw new InvalidOperationException("A holder-state id has 16 bytes.");
        return Prefix + Convert.ToHexStringLower(id);
    }

    /// <summary>Writes the 16 id bytes a well-formed reference names.</summary>
    internal static void DecodeId(string value, Span<byte> id) =>
        Convert.FromHexString(value.AsSpan(PrefixLength), id, out _, out _);

    private bool IsWellFormed(string value)
    {
        if (value.Length != Length || !value.StartsWith(Prefix, StringComparison.Ordinal))
            return false;
        foreach (var c in value.AsSpan(PrefixLength))
        {
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
                return false;
        }
        return true;
    }
}
