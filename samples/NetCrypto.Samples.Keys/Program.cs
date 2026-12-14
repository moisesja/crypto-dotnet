using System.Security.Cryptography;
using NetCid;
using NetCrypto;

// ============================================================
// NetCrypto Samples — Keys
// Key generation, restoration, public-key references,
// multibase encoding, and Ed25519 -> X25519 derivation.
// ============================================================

// IKeyGenerator is the only door to key material. Code against the
// interface so a hardware-backed generator can be swapped in later.
IKeyGenerator keyGenerator = new DefaultKeyGenerator();

// -------------------------------------------------------
// 1. KeyType — every supported algorithm, one enum
// -------------------------------------------------------
// Each KeyType maps to a registered multicodec code; that code is what
// makes the multibase-encoded public key self-describing (a consumer can
// recover the key type from the encoded string alone, e.g. in did:key).
Console.WriteLine("=== 1. KeyType — generate one key per supported type ===");

foreach (var keyType in Enum.GetValues<KeyType>())
{
    var pair = keyGenerator.Generate(keyType);
    var codec = keyType.GetMulticodec();

    Console.WriteLine($"  {keyType,-10} pub {pair.PublicKey.Length,3} B  priv {pair.PrivateKey.Length,2} B  " +
                      $"multicodec 0x{codec:X4}  {pair.MultibasePublicKey[..14]}...");

    // The codec mapping must round-trip, otherwise encoded keys could not be decoded back.
    Check(KeyTypeExtensions.FromMulticodec(codec) == keyType, $"{keyType}: multicodec round-trips");
    // Generated public keys always come out in the canonical stored length
    // (raw for Edwards/Montgomery keys, compressed SEC1 for NIST/secp256k1).
    Check(keyType.IsValidKeyLength(pair.PublicKey.Length), $"{keyType}: canonical public key length");
}
Console.WriteLine();

// -------------------------------------------------------
// 2. KeyPair — properties and FromPrivateKey restoration
// -------------------------------------------------------
Console.WriteLine("=== 2. KeyPair — Generate / FromPrivateKey round-trip ===");

var ed25519 = keyGenerator.Generate(KeyType.Ed25519);

// A KeyPair is a plain value object: type + raw bytes. Never log the
// private key itself — its length is all a diagnostic ever needs.
Console.WriteLine($"  KeyType:           {ed25519.KeyType}");
Console.WriteLine($"  PublicKey (hex):   {Convert.ToHexString(ed25519.PublicKey)}");
Console.WriteLine($"  PrivateKey:        (kept secret, {ed25519.PrivateKey.Length} bytes)");
// MultibasePublicKey = base58btc("z") of multicodec-prefix + raw public key.
// This is the wire format DID documents and did:key identifiers use.
Console.WriteLine($"  MultibasePublicKey: {ed25519.MultibasePublicKey}");
Check(ed25519.MultibasePublicKey.StartsWith("z6Mk"), "Ed25519 multibase starts with z6Mk");

// Reading it back: NetCid's Multikey.TryDecode is the strict inverse. It returns the multicodec
// and the raw key, and accepts this one spelling only. The same bytes in base32 (or base36,
// base64url), which Multibase.Decode would read as the same key, are refused, so one key has one
// string. TryDecode does not check the point: pass the result to FromPublicKey (section 3).
Check(Multikey.TryDecode(ed25519.MultibasePublicKey, out var decodedCodec, out var decodedKey)
      && decodedCodec == KeyType.Ed25519.GetMulticodec()
      && decodedKey.AsSpan().SequenceEqual(ed25519.PublicKey),
    "Multikey.TryDecode returns the Ed25519 multicodec and the raw public key");
var base32Spelling = Multibase.Encode(Multicodec.Prefix(decodedCodec, decodedKey), MultibaseEncoding.Base32Lower);
Console.WriteLine($"  Same key in base32: {base32Spelling}");
Check(!Multikey.TryDecode(base32Spelling, out _, out _), "Multikey.TryDecode refuses the base32 spelling of the same key");

// Restoring from a stored private key (a vault, a seed backup) must
// reproduce exactly the same public identity — verify that it does.
var restored = keyGenerator.FromPrivateKey(KeyType.Ed25519, ed25519.PrivateKey);
Check(restored.PublicKey.AsSpan().SequenceEqual(ed25519.PublicKey), "restored pair has the same public key");
Console.WriteLine();

// -------------------------------------------------------
// 3. PublicKeyReference — the verifier's view of a key
// -------------------------------------------------------
Console.WriteLine("=== 3. PublicKeyReference — FromPublicKey (no private material) ===");

// A verifier only ever receives public bytes. FromPublicKey wraps them in
// a PublicKeyReference, a type that *cannot* carry a private key, so the
// compiler enforces the holder/verifier separation. The bytes must be the
// canonical encoding (compressed SEC1 point for EC types) and are validated —
// wrong lengths or off-curve points throw ArgumentException instead of
// propagating garbage into multibase/JWK output. Uncompressed EC points can
// be converted first with KeyTypeExtensions.NormalizeToCompressed.
//
// This is the second half of reading a multikey: the codec and key that
// Multikey.TryDecode returned in section 2 go to FromPublicKey, with the key
// type taken from the codec. For an Ed25519 key that checks the length only
// (any 32 bytes are accepted); for an EC key it checks the point, as the P-256
// example below shows.
var reference = keyGenerator.FromPublicKey(KeyTypeExtensions.FromMulticodec(decodedCodec), decodedKey);

Console.WriteLine($"  KeyType:            {reference.KeyType}");
Console.WriteLine($"  MultibasePublicKey: {reference.MultibasePublicKey}");
// Both sides must agree on the encoded form, or identifiers would diverge.
Check(reference.KeyType == KeyType.Ed25519 && reference.MultibasePublicKey == ed25519.MultibasePublicKey,
    "the decoded multikey gives a PublicKeyReference with the same type and multibase string");

// Multikey.TryDecode checks the base, the codec, the length and the SEC1 prefix,
// never whether the point is on the curve. 0x02 || x with x = 1 has the length and prefix of a
// compressed P-256 key, but no P-256 point has x = 1 (1 - 3 + b is not a square
// mod p), so TryDecode accepts it and FromPublicKey refuses it.
byte[] notAPoint = [0x02, .. new byte[31], 0x01];
var notAPointMultikey = Multikey.Encode(KeyType.P256.GetMulticodec(), notAPoint);
Check(Multikey.TryDecode(notAPointMultikey, out var p256Codec, out var p256Key)
      && KeyTypeExtensions.FromMulticodec(p256Codec) == KeyType.P256,
    "Multikey.TryDecode accepts a P-256 multikey whose key is not a point");
try
{
    keyGenerator.FromPublicKey(KeyTypeExtensions.FromMulticodec(p256Codec), p256Key);
    Check(false, "FromPublicKey refuses the P-256 key that is not a point");
}
catch (ArgumentException ex) when (ex.ParamName == "publicKey")
{
    Console.WriteLine($"  P-256 key with x = 1:  refused by FromPublicKey ({ex.GetType().Name}, {ex.ParamName})");
    Check(true, "FromPublicKey refuses the P-256 key that is not a point");
}
Console.WriteLine();

// -------------------------------------------------------
// 4. Ed25519 -> X25519 derivation — both forms agree
// -------------------------------------------------------
Console.WriteLine("=== 4. Ed25519 -> X25519 derivation (both forms) ===");

// One Ed25519 identity key can also encrypt: the same curve point maps to
// an X25519 key-agreement key (this is how did:key adds a keyAgreement
// entry without a second key ceremony).
//
// Form A — the key holder has the full pair, so it can derive the X25519
// *private* key too (needed to actually decrypt).
var xPair = keyGenerator.DeriveX25519FromEd25519(ed25519);
Console.WriteLine($"  Holder-side  (full pair):  {xPair.KeyType}, {xPair.MultibasePublicKey}");

// Form B — a resolver only sees the Ed25519 public key, so it derives just
// the X25519 public key via the Edwards->Montgomery birational map.
var xReference = keyGenerator.DeriveX25519PublicKeyFromEd25519(ed25519.PublicKey);
Console.WriteLine($"  Resolver-side (public-only): {xReference.KeyType}, {xReference.MultibasePublicKey}");

// If the two forms disagreed, the resolver would publish an encryption key
// the holder cannot use — they must land on the identical public key.
Check(xPair.PublicKey.AsSpan().SequenceEqual(xReference.PublicKey), "both derivations yield the same X25519 public key");
Check(xPair.MultibasePublicKey.StartsWith("z6LS"), "X25519 multibase starts with z6LS");
Console.WriteLine();

// -------------------------------------------------------
// 5. KeyTypeExtensions — validation and normalization helpers
// -------------------------------------------------------
Console.WriteLine("=== 5. KeyTypeExtensions — NormalizeToCompressed / ToUncompressed / IsValidEcPoint ===");

// Other stacks (BCL ECDsa, HSMs, JOSE) often hand you *uncompressed* SEC1
// points (0x04 || X || Y, 65 bytes for P-256). NetCrypto stores compressed
// points, so normalize foreign keys before comparing or encoding them.
using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var ec = ecdsa.ExportParameters(includePrivateParameters: true);
var uncompressed = new byte[65];
uncompressed[0] = 0x04;
ec.Q.X!.CopyTo(uncompressed, 1);
ec.Q.Y!.CopyTo(uncompressed, 33);

// Normalization validates both coordinates of the uncompressed point before encoding it.
var compressed = KeyType.P256.NormalizeToCompressed(uncompressed);
Console.WriteLine($"  Uncompressed {uncompressed.Length} B -> compressed {compressed.Length} B (prefix 0x{compressed[0]:X2})");
// 65 bytes is valid SEC1 but not the canonical stored length — only 33 is.
Check(!KeyType.P256.IsValidKeyLength(uncompressed.Length) && KeyType.P256.IsValidKeyLength(compressed.Length),
    "only the compressed form has the canonical P-256 length");

// Restoring from the same private key must reproduce the normalized point —
// proof that NormalizeToCompressed and the generator agree on the format.
var p256Restored = keyGenerator.FromPrivateKey(KeyType.P256, ec.D!);
Check(p256Restored.PublicKey.AsSpan().SequenceEqual(compressed), "FromPrivateKey matches the normalized point");

// The inverse direction — ToUncompressed — recovers the full 0x04 || X || Y
// point from a stored compressed key. Some ecosystems need the explicit
// coordinates: an Ethereum address, for example, is keccak256(X || Y)[12..],
// derived here from a bare compressed secp256k1 key (no signature involved).
var ethKey = keyGenerator.Generate(KeyType.Secp256k1);
var ethUncompressed = KeyType.Secp256k1.ToUncompressed(ethKey.PublicKey);
var ethAddress = Keccak256.Hash(ethUncompressed.AsSpan(1))[12..];
Console.WriteLine($"  Compressed {ethKey.PublicKey.Length} B -> uncompressed {ethUncompressed.Length} B " +
                  $"(prefix 0x{ethUncompressed[0]:X2}) -> address 0x{Convert.ToHexString(ethAddress).ToLowerInvariant()}");
// Decompression is validated and exactly inverts NormalizeToCompressed.
Check(KeyType.Secp256k1.NormalizeToCompressed(ethUncompressed).AsSpan().SequenceEqual(ethKey.PublicKey),
    "ToUncompressed round-trips back to the stored compressed point");
Check(ethAddress.Length == 20, "Ethereum address is the last 20 bytes of keccak256(X || Y)");

// IsValidEcPoint defends against the invalid-curve attack: always check
// foreign EC keys before using them, or a malicious off-curve point can
// leak your private key during ECDH. (x, y) = (1, 1) is not on P-256.
var offCurve = new byte[65];
offCurve[0] = 0x04;
offCurve[32] = 0x01; // x = 1
offCurve[64] = 0x01; // y = 1
Console.WriteLine($"  Genuine point on curve:  {KeyType.P256.IsValidEcPoint(compressed)}");
Console.WriteLine($"  Off-curve (1,1) point:   {KeyType.P256.IsValidEcPoint(offCurve)}");
Check(KeyType.P256.IsValidEcPoint(compressed), "genuine P-256 point accepted");
Check(!KeyType.P256.IsValidEcPoint(offCurve), "off-curve point rejected");
// A SEC1 hybrid encoding (0x06/0x07 || X || Y) of a genuine point is refused:
// only the compressed and uncompressed encodings are accepted.
var hybrid = (byte[])ethUncompressed.Clone();
hybrid[0] = (byte)((ethUncompressed[^1] & 1) == 0 ? 0x06 : 0x07); // the prefix states Y's parity
Console.WriteLine($"  Hybrid (0x{hybrid[0]:X2}) secp256k1: {KeyType.Secp256k1.IsValidEcPoint(hybrid)}");
Check(!KeyType.Secp256k1.IsValidEcPoint(hybrid), "hybrid secp256k1 encoding rejected");
// BLS12-381 public keys are checked the way draft-10 §4.2.4.6 requires: a
// canonical compressed point, in the prime-order subgroup, and not the identity
// (0xC0 then zeros — the public key of the zero secret key, under which anyone
// can sign). FromPublicKey refuses the same keys with ArgumentException.
using var bls = keyGenerator.Generate(KeyType.Bls12381G2);
var blsIdentity = new byte[96];
blsIdentity[0] = 0xC0;
Console.WriteLine($"  BLS12-381 G2 key valid:  {KeyType.Bls12381G2.IsValidEcPoint(bls.PublicKey)}");
Console.WriteLine($"  BLS12-381 G2 identity:   {KeyType.Bls12381G2.IsValidEcPoint(blsIdentity)}");
Check(KeyType.Bls12381G2.IsValidEcPoint(bls.PublicKey), "generated BLS12-381 key accepted");
Check(!KeyType.Bls12381G2.IsValidEcPoint(blsIdentity), "BLS12-381 identity key rejected");
try
{
    keyGenerator.FromPublicKey(KeyType.Bls12381G2, blsIdentity);
    Check(false, "FromPublicKey rejects the BLS12-381 identity key");
}
catch (ArgumentException ex) when (ex.ParamName == "publicKey")
{
    Check(true, "FromPublicKey rejects the BLS12-381 identity key");
}
// Ed25519 and X25519 are not point-checked here (validation is length-only),
// so for them the check returns true.
Check(KeyType.Ed25519.IsValidEcPoint(ed25519.PublicKey), "Ed25519 skips point validation");
// A value outside the enum (from an unchecked cast or a stored integer) is a fault in the
// call, not an answer about the key: it throws ArgumentException naming keyType rather than
// reporting the bytes valid or invalid.
var undefinedKeyType = (KeyType)99;
try
{
    undefinedKeyType.IsValidEcPoint(compressed);
    Check(false, "an undefined KeyType is refused");
}
catch (ArgumentException ex) when (ex.ParamName == "keyType")
{
    Console.WriteLine($"  (KeyType)99:             refused ({ex.GetType().Name}, {ex.ParamName})");
    Check(true, "an undefined KeyType is refused");
}
Console.WriteLine();

// -------------------------------------------------------
// 6. Zeroization — a KeyPair owns its secret's lifecycle
// -------------------------------------------------------
Console.WriteLine("=== 6. Zeroization — WithPrivateKey borrow and Dispose ===");

// Reading KeyPair.PrivateKey clones the secret onto the heap on every access,
// and each clone lingers until the GC collects it. When you only need to *use*
// the key (sign, derive, export), borrow it instead: WithPrivateKey lends the
// canonical copy as a ReadOnlySpan for the duration of a callback — no copy is
// created, so there is nothing new to wipe afterwards.
var ephemeral = keyGenerator.Generate(KeyType.Ed25519);
var borrowedLength = ephemeral.WithPrivateKey(privateKey => privateKey.Length);
Console.WriteLine($"  Borrowed private key ({borrowedLength} bytes) without cloning it");

// When the key is no longer needed, Dispose zeroizes the key material
// deterministically instead of leaving it for the GC. (This is best-effort
// defense-in-depth: copies you already took via PrivateKey are your own to
// clear with CryptographicOperations.ZeroMemory.)
ephemeral.Dispose();
var destroyed = false;
try { _ = ephemeral.PrivateKey; }
catch (ObjectDisposedException) { destroyed = true; }
Console.WriteLine("  Disposed: key material wiped, further access throws");
Check(destroyed, "disposed KeyPair refuses to hand out key material");
Check(borrowedLength == 32, "borrow saw the real 32-byte Ed25519 seed");
Console.WriteLine();

Console.WriteLine("Done! All key examples completed successfully.");
return 0;

// Prints each expectation; any failure ends the program with exit code 1
// so CI (and you) cannot miss a broken assumption.
static void Check(bool condition, string what)
{
    Console.WriteLine($"  [{(condition ? "ok" : "FAIL")}] {what}");
    if (!condition) Environment.Exit(1);
}
