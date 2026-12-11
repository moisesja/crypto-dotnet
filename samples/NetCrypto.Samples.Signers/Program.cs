using NetCrypto;

// ============================================================
// NetCrypto Samples — Signers
// ISigner, KeyPairSigner, ICapableKeyStore, CapableInMemoryKeyStore,
// KeyInstanceSigner, StoredKeyInfo
// ============================================================
//
// ISigner is the single signing abstraction the rest of the stack (DIDs,
// credentials, data proofs) is written against. Callers never touch private
// key bytes — they only ask "sign these bytes for me" — so the same code
// works whether the key sits in memory, a vault, or an HSM.
//
// Migrating from 1.x: 2.0.0 removed the alias-only IKeyStore, InMemoryKeyStore
// and KeyStoreSigner. ICapableKeyStore, CapableInMemoryKeyStore and
// KeyInstanceSigner replace them, and every call that uses a key names the key
// instance as well as the alias. The CapableKeyStore sample is the full tour.

var keyGen = new DefaultKeyGenerator();
var crypto = new DefaultCryptoProvider();
var message = "hello from NetCrypto signers"u8.ToArray();

// -------------------------------------------------------
// 1. KeyPairSigner — the simple in-memory path
// -------------------------------------------------------
Console.WriteLine("=== 1. KeyPairSigner (raw key in memory) ===");

// When you already hold raw key material (ephemeral keys, dev setups),
// KeyPairSigner puts a KeyPair + ICryptoProvider behind the ISigner door.
// The signer OWNS the pair by default: disposing the signer zeroizes the
// wrapped key. Pass ownsKeyPair: false if the pair's lifecycle is managed
// elsewhere and the signer should not destroy it on Dispose.
var keyPair = keyGen.Generate(KeyType.Ed25519);
ISigner pairSigner = new KeyPairSigner(keyPair, crypto);

Console.WriteLine($"  KeyType:   {pairSigner.KeyType}");
// MultibasePublicKey is the multicodec-prefixed, base58btc encoding used
// by did:key and verification methods ("z6Mk..." marks Ed25519).
Console.WriteLine($"  Multibase: {pairSigner.MultibasePublicKey}");

var sig1 = await pairSigner.SignAsync(message);
// Verifying needs only the PUBLIC key, so it happens on the low-level
// ICryptoProvider — no ISigner (and no private key) required.
var ok1 = crypto.Verify(pairSigner.KeyType, pairSigner.PublicKey.Span, message, sig1);
Console.WriteLine($"  Signature: {sig1.Length} bytes, verifies: {ok1}");
Check(ok1, "KeyPairSigner signature verifies");
Console.WriteLine();

// -------------------------------------------------------
// 2. A key store — private keys live BEHIND a wall
// -------------------------------------------------------
Console.WriteLine("=== 2. ICapableKeyStore (keys born inside the store) ===");

// CapableInMemoryKeyStore is the reference ICapableKeyStore NetCrypto ships.
// It keeps keys in a dictionary — fine for tests and development, NOT for
// production, where the store sits on an HSM, a cloud KMS or a vault.
// Notice what the interface deliberately does NOT have: a "GetPrivateKey".
using var inMemoryStore = new CapableInMemoryKeyStore(keyGen, crypto);
ICapableKeyStore store = inMemoryStore;

// GenerateAsync creates the key inside the store; the caller only ever
// receives StoredKeyInfo — alias, key type, public key, and the InstanceId
// the store minted for this key. Nothing secret.
var generated = await store.GenerateAsync(new KeyGenerateRequest(NewOperationId(), "issuer-key", KeyType.Ed25519));
StoredKeyInfo info = generated.Info;
Console.WriteLine($"  Alias:     {info.Alias}");
Console.WriteLine($"  KeyType:   {info.KeyType}");
Console.WriteLine($"  Instance:  {info.InstanceId}");
Console.WriteLine($"  Multibase: {info.MultibasePublicKey}");

// A caller that knows only the alias (from configuration, say) learns which
// instance it holds through GetInfoAsync(alias) — null when it holds no key.
var fetched = await store.GetInfoAsync("issuer-key");
Check(fetched is not null && fetched.InstanceId == info.InstanceId, "GetInfoAsync(alias) reports the instance id");

// SignAsync: bytes in, signature out — the private key never crosses the
// call boundary. The request names the key instance — so a key re-created
// under the same alias is never used by mistake — and the algorithm, which
// also fixes the signature's encoding.
var sig2 = await store.SignAsync(new KeySignRequest("issuer-key", info.InstanceId, KeyStoreAlgorithms.Ed25519, message));
var ok2 = crypto.Verify(info.KeyType, info.PublicKey, message, sig2);
Console.WriteLine($"  Store-signed: {sig2.Length} bytes, verifies: {ok2}");
Check(ok2, "key store signature verifies");
Console.WriteLine();

// -------------------------------------------------------
// 3. KeyInstanceSigner — ISigner over one key instance
// -------------------------------------------------------
Console.WriteLine("=== 3. KeyInstanceSigner via CreateSignerAsync ===");

// CreateSignerAsync wraps the instance as an ISigner, so code written against
// ISigner — a DID method, a proof generator — cannot tell, and must not care,
// whether a raw key or a vault is behind it. Each SignAsync on it becomes a
// KeySignRequest for this instance; the signer then checks the store's answer
// against its own copy of the public key before handing it back.
var storeSigner = await store.CreateSignerAsync("issuer-key", info.InstanceId, KeyStoreAlgorithms.Ed25519);
Console.WriteLine($"  Signer type: {storeSigner.GetType().Name}");
Console.WriteLine($"  Signer public key matches StoredKeyInfo: {storeSigner.MultibasePublicKey == info.MultibasePublicKey}");

var sig3 = await storeSigner.SignAsync(message);
var ok3 = crypto.Verify(storeSigner.KeyType, storeSigner.PublicKey.Span, message, sig3);
Console.WriteLine($"  Signed via ISigner: verifies: {ok3}");
Check(storeSigner is KeyInstanceSigner, "the store hands back a KeyInstanceSigner");
Check(storeSigner.MultibasePublicKey == info.MultibasePublicKey, "signer exposes the stored public key");
Check(ok3, "KeyInstanceSigner signature verifies");
Console.WriteLine();

// -------------------------------------------------------
// 4. new KeyInstanceSigner(...) — what a store author returns
// -------------------------------------------------------
Console.WriteLine("=== 4. Constructing a KeyInstanceSigner directly ===");

// A store you write yourself (over a KMS, an HSM) returns this same signer
// from its own CreateSignerAsync. The constructor takes the store, the key's
// StoredKeyInfo, and the Sign capability the store advertises for that key
// type and algorithm — the signer enforces its MaxInputBytes itself.
var capabilities = await store.GetCapabilitiesAsync();
var ed25519Signing = capabilities.Find(KeyType.Ed25519, KeyStoreOperation.Sign, KeyStoreAlgorithms.Ed25519);
Check(ed25519Signing is not null, "the store advertises Ed25519 signing");

ISigner authored = new KeyInstanceSigner(store, info, ed25519Signing!);
var sig4 = await authored.SignAsync(message);
var ok4 = crypto.Verify(authored.KeyType, authored.PublicKey.Span, message, sig4);
Console.WriteLine($"  Signs up to {ed25519Signing!.MaxInputBytes} bytes per call; verifies: {ok4}");
Check(ok4, "directly constructed KeyInstanceSigner signature verifies");
Console.WriteLine();

// -------------------------------------------------------
// 5. Import, list, delete — the housekeeping members
// -------------------------------------------------------
Console.WriteLine("=== 5. ImportAsync / ListKeysAsync / DeleteAsync ===");

// ImportAsync is the migration path: a key generated elsewhere is handed
// over ONCE, through TransferableKeyMaterial; from then on it is only used
// through the store. Dispose your own copy as soon as the transfer exists.
var outsideKey = keyGen.Generate(KeyType.P256);
using var material = TransferableKeyMaterial.FromKeyPair(outsideKey); // wiped here if the store never accepts it
outsideKey.Dispose();
var imported = await store.ImportAsync(new KeyImportRequest(NewOperationId(), "migrated-p256", material));
Console.WriteLine($"  Imported '{imported.Info.Alias}' ({imported.Info.KeyType}), instance {imported.Info.InstanceId}");

var keys = await store.ListKeysAsync();
Console.WriteLine($"  Keys:      [{string.Join(", ", keys.Select(k => k.Alias))}]");
Check(keys.Count == 2, "store lists both keys");

// DeleteAsync is how key rotation ends: the old key instance ceases to exist.
var deleted = await store.DeleteAsync(new KeyDeleteRequest(NewOperationId(), "migrated-p256", imported.Info.InstanceId));
Console.WriteLine($"  Deleted 'migrated-p256': {deleted.Deleted}");
Check(deleted.Deleted && await store.GetInfoAsync("migrated-p256") is null, "deleted key is gone");
Console.WriteLine();

Console.WriteLine("Done! All signer examples completed successfully.");
return 0;

// Mutations carry a caller-minted operation id: retrying with the SAME id
// replays the first result instead of creating a second key.
static KeyOperationId NewOperationId() => new(Guid.NewGuid().ToString("N"));

// Exits non-zero the moment an expectation fails, so exit code 0 means
// every step above really worked (this is what CI checks).
static void Check(bool condition, string what)
{
    if (condition) return;
    Console.WriteLine($"  FAILED: {what}");
    Environment.Exit(1);
}
