namespace NetCrypto;

/// <summary>
/// The v1 record format for durable holder state. Every field has a fixed width, so each kind and profile has one
/// exact length and one encoding. Records written by this version must open in every later version.
/// </summary>
/// <remarks>
/// Layout, in order: the ASCII magic <c>NCHB</c>, version <c>1</c>, the kind byte, the record's own 16-byte id,
/// then per kind:
/// <list type="bullet">
/// <item><description>Secrets (kinds 1 and 3): the 32-byte secret. 54 bytes.</description></item>
/// <item><description>Holder-binding issuance (kind 2): the holder secret id, the 144-byte commitment and the
/// 32-byte blinding factor. 214 bytes.</description></item>
/// <item><description>Pseudonym issuance (kind 4): the nym secret id, the profile byte, the holder secret id
/// (profile 1 only), the commitment (144 or 176 bytes) and the blinding factor. 215 or 263 bytes.</description></item>
/// </list>
/// A record read back is untrusted input (NFR-6). Each check below fails with its own
/// <see cref="KeyStoreError.Unavailable"/> message.
/// </remarks>
internal static class BbsHolderStateRecord
{
    internal const int ScalarBytes = 32;
    private const int IdBytes = BbsStateReference.IdBytes;
    private const byte Version = 1;
    private const int VersionOffset = 4;
    private const int KindOffset = 5;
    private const int IdOffset = 6;
    private const int BodyOffset = IdOffset + IdBytes;                 // 22

    internal const int SecretLength = BodyOffset + ScalarBytes;        // 54

    private const int HolderBindingCommitmentOffset = BodyOffset + IdBytes;                                          // 38
    private const int HolderBindingBlindOffset = HolderBindingCommitmentOffset + DefaultBbsCryptoProvider.HolderBindingCommitmentLength; // 182
    internal const int HolderBindingIssuanceLength = HolderBindingBlindOffset + ScalarBytes;                         // 214

    private const int PseudonymProfileOffset = BodyOffset + IdBytes;   // 38

    private static ReadOnlySpan<byte> Magic => "NCHB"u8;

    // The BLS12-381 scalar group order r, big-endian.
    private static ReadOnlySpan<byte> GroupOrder =>
    [
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
        0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
    ];

    /// <summary>Where a pseudonym issuance record keeps each field for its profile.</summary>
    internal readonly record struct PseudonymLayout(
        BbsPseudonymProfile Profile, int HolderIdOffset, int CommitmentOffset, int CommitmentLength, int BlindOffset, int Length)
    {
        internal static PseudonymLayout For(BbsPseudonymProfile profile)
        {
            var holder = profile == BbsPseudonymProfile.HolderBindingPseudonym;
            var commitmentOffset = PseudonymProfileOffset + 1 + (holder ? IdBytes : 0);
            var commitmentLength = DefaultBbsCryptoProvider.PseudonymCommitmentLength(profile);
            var blindOffset = commitmentOffset + commitmentLength;
            return new(profile, holder ? PseudonymProfileOffset + 1 : -1, commitmentOffset, commitmentLength,
                blindOffset, blindOffset + ScalarBytes);
        }
    }

    // ---- Writing ---------------------------------------------------------------------------------------------

    /// <summary>A pinned secret record with its header and a fresh id. The caller fills <see cref="Secret"/>.</summary>
    internal static byte[] NewSecret(BbsStateReference kind, out string reference) =>
        NewRecord(SecretLength, kind, out reference);

    /// <summary>A pinned holder-binding issuance record naming its holder secret. The caller fills the
    /// commitment and the blinding factor.</summary>
    internal static byte[] NewHolderBindingIssuance(string holderSecret, out string reference)
    {
        var record = NewRecord(HolderBindingIssuanceLength, BbsStateReference.HolderBindingIssuance, out reference);
        BbsStateReference.DecodeId(holderSecret, record.AsSpan(BodyOffset, IdBytes));
        return record;
    }

    /// <summary>A pinned pseudonym issuance record naming its secrets. The caller fills the commitment and the
    /// blinding factor.</summary>
    internal static byte[] NewPseudonymIssuance(string nymSecret, string? holderSecret, out string reference,
        out PseudonymLayout layout)
    {
        layout = PseudonymLayout.For(holderSecret is null
            ? BbsPseudonymProfile.Pseudonym
            : BbsPseudonymProfile.HolderBindingPseudonym);
        var record = NewRecord(layout.Length, BbsStateReference.PseudonymIssuance, out reference);
        BbsStateReference.DecodeId(nymSecret, record.AsSpan(BodyOffset, IdBytes));
        record[PseudonymProfileOffset] = (byte)layout.Profile;
        if (holderSecret is not null)
            BbsStateReference.DecodeId(holderSecret, record.AsSpan(layout.HolderIdOffset, IdBytes));
        return record;
    }

    private static byte[] NewRecord(int length, BbsStateReference kind, out string reference)
    {
        var record = GC.AllocateArray<byte>(length, pinned: true);
        Magic.CopyTo(record);
        record[VersionOffset] = Version;
        record[KindOffset] = kind.Kind;
        reference = kind.Mint(record.AsSpan(IdOffset, IdBytes));
        return record;
    }

    /// <summary>The longest record of any kind: a holder-binding pseudonym issuance, 263 bytes.</summary>
    internal const int MaxLength = PseudonymProfileOffset + 1 + IdBytes
        + DefaultBbsCryptoProvider.HolderBindingCommitmentLength + ScalarBytes + ScalarBytes;

    /// <summary>
    /// Copies an array the store returned into a pinned buffer custody owns. The caller wipes the store's array.
    /// A record longer than any record kind is refused before anything is allocated; the parser rejects the rest.
    /// </summary>
    internal static byte[] Own(byte[] returned)
    {
        if (returned.Length > MaxLength)
            throw Invalid("its length is wrong for its kind");
        var owned = GC.AllocateArray<byte>(returned.Length, pinned: true);
        returned.CopyTo(owned, 0);
        return owned;
    }

    // ---- Fields ----------------------------------------------------------------------------------------------

    internal static Span<byte> Secret(byte[] record) => record.AsSpan(BodyOffset, ScalarBytes);

    internal static Span<byte> HolderBindingCommitment(byte[] record) =>
        record.AsSpan(HolderBindingCommitmentOffset, DefaultBbsCryptoProvider.HolderBindingCommitmentLength);

    internal static Span<byte> HolderBindingBlind(byte[] record) => record.AsSpan(HolderBindingBlindOffset, ScalarBytes);

    internal static Span<byte> PseudonymCommitment(byte[] record, PseudonymLayout layout) =>
        record.AsSpan(layout.CommitmentOffset, layout.CommitmentLength);

    internal static Span<byte> PseudonymBlind(byte[] record, PseudonymLayout layout) =>
        record.AsSpan(layout.BlindOffset, ScalarBytes);

    /// <summary>Whether a validated holder-binding issuance names this holder secret.</summary>
    internal static bool HolderBindingIssuanceBelongsTo(byte[] record, string holderSecret) =>
        IdEquals(record, BodyOffset, holderSecret);

    /// <summary>Whether a validated pseudonym issuance names this nym secret.</summary>
    internal static bool PseudonymIssuanceBelongsTo(byte[] record, string nymSecret) =>
        IdEquals(record, BodyOffset, nymSecret);

    /// <summary>Whether a validated holder-binding pseudonym issuance names this holder secret.</summary>
    internal static bool PseudonymIssuanceBindsHolder(byte[] record, PseudonymLayout layout, string holderSecret) =>
        layout.HolderIdOffset >= 0 && IdEquals(record, layout.HolderIdOffset, holderSecret);

    // ---- Reading ---------------------------------------------------------------------------------------------

    /// <summary>Checks a secret record of the given kind stored under <paramref name="reference"/>.</summary>
    internal static void ReadSecret(byte[] record, BbsStateReference kind, string reference)
    {
        RequireHeader(record, kind, SecretLength, reference);
        // The holder-binding secret is hashed as a message, so any 32 bytes are valid. The nym secret is used as a
        // scalar, and the native decoder rejects zero and every value of r or more.
        if (kind == BbsStateReference.PseudonymSecret && !IsCanonicalNonzeroScalar(Secret(record)))
            throw Invalid("its pseudonym secret is not a canonical nonzero scalar");
    }

    /// <summary>Checks a holder-binding issuance record stored under <paramref name="reference"/>.</summary>
    internal static void ReadHolderBindingIssuance(byte[] record, string reference)
    {
        RequireHeader(record, BbsStateReference.HolderBindingIssuance, HolderBindingIssuanceLength, reference);
        if (!IsCanonicalNonzeroScalar(HolderBindingBlind(record)))
            throw Invalid("its blinding factor is not a canonical nonzero scalar");
    }

    /// <summary>Checks a pseudonym issuance record stored under <paramref name="reference"/> and returns its layout.</summary>
    internal static PseudonymLayout ReadPseudonymIssuance(byte[] record, string reference)
    {
        RequireKind(record, BbsStateReference.PseudonymIssuance);
        // The profile byte decides the exact length, so read it only from a record long enough to hold it.
        if (record.Length <= PseudonymProfileOffset)
            throw Invalid("its length is wrong for its kind");
        var profile = record[PseudonymProfileOffset] switch
        {
            0 => BbsPseudonymProfile.Pseudonym,
            1 => BbsPseudonymProfile.HolderBindingPseudonym,
            _ => throw Invalid("its pseudonym profile is not defined"),
        };
        var layout = PseudonymLayout.For(profile);
        RequireLengthAndId(record, layout.Length, reference);
        if (!IsCanonicalNonzeroScalar(PseudonymBlind(record, layout)))
            throw Invalid("its blinding factor is not a canonical nonzero scalar");
        return layout;
    }

    private static void RequireHeader(byte[] record, BbsStateReference kind, int length, string reference)
    {
        RequireKind(record, kind);
        RequireLengthAndId(record, length, reference);
    }

    private static void RequireKind(byte[] record, BbsStateReference kind)
    {
        if (record.Length < BodyOffset)
            throw Invalid("its length is wrong for its kind");
        if (!record.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw Invalid("it does not begin with the NetCrypto holder-state magic");
        if (record[VersionOffset] != Version)
            throw Invalid("its version is not supported");
        if (record[KindOffset] != kind.Kind)
            throw Invalid("its kind does not match the reference");
    }

    private static void RequireLengthAndId(byte[] record, int length, string reference)
    {
        if (record.Length != length)
            throw Invalid("its length is wrong for its kind");
        if (!IdEquals(record, IdOffset, reference))
            throw Invalid("its id does not match the reference");
    }

    private static bool IdEquals(byte[] record, int offset, string reference)
    {
        Span<byte> id = stackalloc byte[IdBytes];
        BbsStateReference.DecodeId(reference, id);
        return record.AsSpan(offset, IdBytes).SequenceEqual(id);
    }

    /// <summary>Whether 32 big-endian bytes are a scalar in [1, r), checked in constant time.</summary>
    internal static bool IsCanonicalNonzeroScalar(ReadOnlySpan<byte> scalar)
    {
        var borrow = 0;
        var any = 0;
        for (var i = ScalarBytes - 1; i >= 0; i--)
        {
            // scalar - r: a final borrow means scalar < r.
            var difference = scalar[i] - GroupOrder[i] - borrow;
            borrow = (difference >> 8) & 1;
            any |= scalar[i];
        }
        return (borrow & ((any | -any) >>> 31)) == 1;
    }

    private static KeyStoreException Invalid(string reason) =>
        new(KeyStoreError.Unavailable, $"The holder-state store returned a record that is not valid: {reason}.");
}
