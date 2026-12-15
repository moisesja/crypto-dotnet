using System.Text.Json;
using NetCrypto;

// ============================================================
// NetCrypto Samples — BBS Signatures (selective disclosure)
// ============================================================
//
// BBS signs MANY messages with ONE signature. The holder can later
// derive a zero-knowledge proof that reveals only SOME of those
// messages; the verifier learns nothing about the hidden ones and
// never sees the original signature. This is the building block of
// selective-disclosure verifiable credentials.

// Optional switch, used only by the development cross-check in
// tools/bbs-cross-check: `--interop-output <file>` additionally writes
// the PUBLIC artifacts of section 9 (public key, headers, messages,
// signatures, proofs — never a private key) to <file> as JSON, so a
// second BBS implementation can verify them. Without the switch the
// sample behaves exactly as before and writes nothing.
string? interopOutput = null;
var expectBlindOnly = args is ["--expect-blind-only"];
var expectBaselineOnly = args is ["--expect-baseline-only"];
if (args.Length == 2 && args[0] == "--interop-output")
{
    interopOutput = args[1];
}
else if (args.Length != 0 && !expectBaselineOnly && !expectBlindOnly)
{
    Console.Error.WriteLine("usage: NetCrypto.Samples.Bbs [--interop-output <file> | --expect-baseline-only | --expect-blind-only]");
    return 2;
}

// IBbsCryptoProvider is the stable interface; DefaultBbsCryptoProvider
// implements the BLS12-381-SHA-256 ciphersuite via a native library
// (zkryptium-ffi). Construct it and print which suite it runs.
var bbs = new DefaultBbsCryptoProvider();
Console.WriteLine($"Provider ciphersuite: {bbs.Ciphersuite}");

// Ciphersuite is plain metadata (it never touches the native binary), so it
// is safe to read even when BBS is unavailable. v1 supports exactly one
// BbsCiphersuite value: the draft-10 BLS12-381-SHA-256 suite.
Check(bbs.Ciphersuite == BbsCiphersuite.Bls12381Sha256,
    "the provider reports the BbsCiphersuite.Bls12381Sha256 suite");
Console.WriteLine();

// -------------------------------------------------------
// 1. Capability probe — ALWAYS check IsAvailable first
// -------------------------------------------------------
// BBS is the only NetCrypto primitive backed by a native binary, so
// it can be absent on some platforms. That is a SUPPORTED mode, not
// an error: IsAvailable never throws, and only the BBS operations
// throw BbsUnavailableException when the binary is missing.
Console.WriteLine("=== 1. Capability probe (IsAvailable) ===");
Console.WriteLine($"  IsAvailable: {bbs.IsAvailable}");

if (expectBlindOnly)
{
    Check(bbs.IsAvailable && bbs.IsHolderBindingAvailable, "baseline and holder binding are available");
    Check(!bbs.IsPseudonymAvailable, "the blind-only library has no pseudonym exports");
}

if (expectBaselineOnly)
{
    Check(bbs.IsAvailable, "the baseline BBS ABI is available");
    Check(!bbs.IsHolderBindingAvailable, "holder binding reports unavailable with a baseline-only library");
    try
    {
        using var holder = bbs.CreateHolderBindingSecret();
        Check(false, "holder operations throw when the holder-binding ABI is missing");
    }
    catch (BbsUnavailableException ex)
    {
        Check(ex.InnerException is EntryPointNotFoundException, "the missing export is reported as the cause");
    }
}

if (!bbs.IsAvailable)
{
    // Graceful-degradation path: the rest of NetCrypto (Ed25519, ECDSA,
    // AES, HKDF, ...) keeps working; an application should branch on
    // IsAvailable and simply not offer BBS features. If a BBS call is
    // made anyway, catch BbsUnavailableException — its InnerException
    // carries the original native-load error for diagnostics.
    Console.WriteLine("  Native library not found — supported BBS-absent mode.");
    Console.WriteLine("  Demonstrating the exception an unguarded Sign call produces:");
    try
    {
        bbs.Sign(new byte[32], new List<byte[]> { "hello"u8.ToArray() });
        Check(false, "Sign must throw BbsUnavailableException when unavailable");
    }
    catch (BbsUnavailableException ex)
    {
        Console.WriteLine($"  Caught BbsUnavailableException: {ex.Message}");
        Console.WriteLine($"  InnerException present (original load error): {ex.InnerException is not null}");
        Check(ex.InnerException is not null, "InnerException carries the native load failure");
    }
    if (interopOutput is not null)
        Console.WriteLine("  --interop-output: nothing written, BBS is unavailable on this host.");
    Console.WriteLine();
    Console.WriteLine("Done! BBS-absent mode handled gracefully (exit 0 — this is supported).");
    return 0; // Not a failure: applications are expected to run like this.
}

// -------------------------------------------------------
// 2. Generate a BLS12-381 G2 key pair
// -------------------------------------------------------
// BBS signatures use BLS12-381 G2 keys (32-byte secret scalar,
// 96-byte G2 public key) — generated by the same DefaultKeyGenerator
// used for every other key type in NetCrypto.
Console.WriteLine("=== 2. BLS12-381 G2 key pair ===");

var keyGen = new DefaultKeyGenerator();
var keyPair = keyGen.Generate(KeyType.Bls12381G2);
Console.WriteLine($"  Private key: {keyPair.PrivateKey.Length} bytes");
Console.WriteLine($"  Public key:  {keyPair.PublicKey.Length} bytes");
Console.WriteLine();

// -------------------------------------------------------
// 3. Sign three messages with ONE signature
// -------------------------------------------------------
// Each message is an independent claim. Index ORDER matters — the
// same indices are used later to choose what to reveal.
Console.WriteLine("=== 3. Multi-message sign ===");

var messages = new List<byte[]>
{
    "name=Alice Example"u8.ToArray(),       // index 0
    "dateOfBirth=1990-01-01"u8.ToArray(),   // index 1 — will stay hidden
    "citizenship=US"u8.ToArray(),           // index 2
};

var signature = bbs.Sign(keyPair.PrivateKey, messages);
Console.WriteLine($"  Signed {messages.Count} messages -> signature of {signature.Length} bytes");
Check(signature.Length == 80, "BLS12-381-SHA-256 signature is 80 bytes");
Console.WriteLine();

// -------------------------------------------------------
// 4. Verify the signature against ALL messages
// -------------------------------------------------------
// On receipt, the holder verifies the full ordered message list and signature
// header with the independently trusted issuer key, then rejects a failed
// check before storing or using the signature. Here keyPair is the issuer.
// Reverify before presentation if credential storage is untrusted.
Console.WriteLine("=== 4. Verify ===");

var valid = bbs.Verify(keyPair.PublicKey, signature, messages);
Console.WriteLine($"  Signature valid over all 3 messages: {valid}");
Check(valid, "Verify returns true for the untampered message set");
Console.WriteLine();

// -------------------------------------------------------
// 5. DeriveProof — reveal only indices 0 and 2
// -------------------------------------------------------
// The holder derives a fresh zero-knowledge proof revealing name and
// citizenship while keeping dateOfBirth hidden. The nonce binds the
// proof to one verifier interaction (the verifier's challenge), so a
// captured proof cannot be replayed elsewhere.
Console.WriteLine("=== 5. DeriveProof (selective disclosure) ===");

// Choose indices in strictly ascending order so the verifier can use this same list.
var revealedIndices = new List<int> { 0, 2 };
var nonce = "verifier-challenge-42"u8.ToArray();

var proof = bbs.DeriveProof(keyPair.PublicKey, signature, messages, revealedIndices, nonce);
Console.WriteLine($"  Proof: {proof.Length} bytes, reveals indices [0, 2], hides index 1");
Console.WriteLine();

// -------------------------------------------------------
// 6. VerifyProof — the verifier's side
// -------------------------------------------------------
// The verifier gets ONLY the revealed messages, their original
// indices, the proof, the issuer public key, and the nonce it
// issued. It never sees dateOfBirth or the original signature.
Console.WriteLine("=== 6. VerifyProof ===");

// VerifyProof requires one revealed message per index, in the corresponding position.
// It returns false if the indices repeat, are out of order, or the messages do not match.
var revealedMessages = new List<byte[]> { messages[0], messages[2] };
var proofValid = bbs.VerifyProof(keyPair.PublicKey, proof, revealedMessages, revealedIndices, nonce);
Console.WriteLine($"  Proof valid for revealed messages: {proofValid}");
Check(proofValid, "VerifyProof returns true for honestly revealed messages");
Console.WriteLine();

// -------------------------------------------------------
// 7. Tamper detection — a forged revealed message fails
// -------------------------------------------------------
// If the holder (or anyone in transit) alters a revealed claim, the
// proof no longer matches: VerifyProof returns false rather than
// throwing, so treat the bool as the authoritative result.
Console.WriteLine("=== 7. Tampered revealed message ===");

var tampered = new List<byte[]> { messages[0], "citizenship=CA"u8.ToArray() };
var tamperedValid = bbs.VerifyProof(keyPair.PublicKey, proof, tampered, revealedIndices, nonce);
Console.WriteLine($"  Proof valid after tampering with citizenship: {tamperedValid}");
Check(!tamperedValid, "VerifyProof returns false for a tampered revealed message");
Console.WriteLine();

// -------------------------------------------------------
// 8. Header — bind issuer data the holder CANNOT drop
// -------------------------------------------------------
// The presentation header (the `nonce` above) is chosen by the HOLDER
// at derive time. The signature `header` is different: it is fixed by
// the ISSUER at sign time and committed by the signature AND every
// derived proof. Anything bound into the header — e.g. the W3C
// bbs-2023 cryptosuite binds its mandatory-disclosure group here —
// cannot be altered or dropped without verification failing.
//
// header (issuer, sign time)        != presentationHeader (holder, derive time)
Console.WriteLine("=== 8. Signature header (issuer-bound) ===");

var header = "bbs-2023:mandatory=[issuer,expiry]"u8.ToArray();

// Issuer signs WITH the header bound in.
var boundSig = bbs.Sign(keyPair.PrivateKey, messages, header);

// Verifying with the same header succeeds; a different header fails;
// and omitting the header (the default) fails — proving the header is
// genuinely committed, not ignored.
Check(bbs.Verify(keyPair.PublicKey, boundSig, messages, header),
    "Verify succeeds with the header the issuer bound");
Check(!bbs.Verify(keyPair.PublicKey, boundSig, messages, "different-header"u8.ToArray()),
    "Verify fails when the header differs from the one signed");
Check(!bbs.Verify(keyPair.PublicKey, boundSig, messages),
    "Verify fails when the header is omitted (default empty) for a header-bound signature");

// The header flows through selective disclosure too: derive a proof
// under the header, then a verifier checks it with the SAME header.
var boundProof = bbs.DeriveProof(
    keyPair.PublicKey, boundSig, messages, revealedIndices, nonce, header);
Check(bbs.VerifyProof(keyPair.PublicKey, boundProof, revealedMessages, revealedIndices, nonce, header),
    "VerifyProof succeeds with the matching presentation header and header");
Check(!bbs.VerifyProof(keyPair.PublicKey, boundProof, revealedMessages, revealedIndices, nonce, "wrong-header"u8.ToArray()),
    "VerifyProof fails when the header differs from the one bound at derive time");
Console.WriteLine("  Header is committed by both Verify and the derived proof.");
Console.WriteLine();

// -------------------------------------------------------
// 9. The empty shapes — sign NO message, reveal NO message
// -------------------------------------------------------
// Both lists are optional in the BBS scheme, and the W3C bbs-2023
// cryptosuite needs both. It signs only the NON-mandatory statements
// as messages and binds the mandatory ones through the header, so:
//
//   - a credential whose every statement is mandatory signs an EMPTY
//     message list: the signature covers the header alone;
//   - a holder who shows only the mandatory statements reveals NO
//     message: the revealed-index list is empty.
Console.WriteLine("=== 9. Header-only signature, and a proof that reveals nothing ===");

var noMessages = new List<byte[]>();
var nothingRevealed = new List<int>();
var mandatoryOnlyHeader = "bbs-2023:proofHash||mandatoryHash"u8.ToArray();

// (a) Sign zero messages. Still one 80-byte signature; it verifies
// only with an empty list and the same header. "No messages" is not
// "one empty message".
var headerOnlySig = bbs.Sign(keyPair.PrivateKey, noMessages, mandatoryOnlyHeader);
Console.WriteLine($"  Signed 0 messages -> signature of {headerOnlySig.Length} bytes");
Check(headerOnlySig.Length == 80, "a signature over no messages is still 80 bytes");
Check(bbs.Verify(keyPair.PublicKey, headerOnlySig, noMessages, mandatoryOnlyHeader),
    "Verify succeeds for no messages and the header that was signed");
Check(!bbs.Verify(keyPair.PublicKey, headerOnlySig, new List<byte[]> { Array.Empty<byte>() }, mandatoryOnlyHeader),
    "Verify fails for one empty message: that is a different signed list");
Check(!bbs.Verify(keyPair.PublicKey, headerOnlySig, noMessages, "another-header"u8.ToArray()),
    "Verify fails for another header: the header is all this signature covers");

// (b) Derive a proof that reveals nothing, over the three messages of
// section 8. DeriveProof checks the signature encoding and leaves signature
// verification to the holder (done in section 8). With nothing revealed,
// no disclosed message exposes a mismatch. The verifier calls VerifyProof.
var hiddenProof = bbs.DeriveProof(
    keyPair.PublicKey, boundSig, messages, nothingRevealed, nonce, header);
Console.WriteLine($"  Proof revealing none of {messages.Count} messages: {hiddenProof.Length} bytes");
// 272 bytes plus 32 for every message that stays hidden. The length
// therefore tells a verifier HOW MANY messages were signed.
Check(hiddenProof.Length == 272 + 32 * messages.Count,
    "a proof is 272 bytes plus 32 per hidden message, so it is largest when nothing is revealed");
Check(bbs.VerifyProof(keyPair.PublicKey, hiddenProof, noMessages, nothingRevealed, nonce, header),
    "VerifyProof succeeds with no revealed messages and no indices");
Check(!bbs.VerifyProof(keyPair.PublicKey, hiddenProof, noMessages, nothingRevealed, "another-challenge"u8.ToArray(), header),
    "VerifyProof fails for another presentation header");
Check(!bbs.VerifyProof(keyPair.PublicKey, hiddenProof, new List<byte[]> { messages[0] }, new List<int> { 0 }, nonce, header),
    "VerifyProof fails when a message is claimed that the proof does not disclose");

// (c) Both at once: a proof over a signature that covers no message.
var mandatoryOnlyProof = bbs.DeriveProof(
    keyPair.PublicKey, headerOnlySig, noMessages, nothingRevealed, nonce, mandatoryOnlyHeader);
Check(mandatoryOnlyProof.Length == 272, "with no messages at all the proof is the 272-byte minimum");
Check(bbs.VerifyProof(keyPair.PublicKey, mandatoryOnlyProof, noMessages, nothingRevealed, nonce, mandatoryOnlyHeader),
    "VerifyProof succeeds for a proof over a header-only signature");

// What a verifier has learned from (b) or (c): the prover knew a valid
// signature by this key over THIS HEADER and some list of that many
// messages, made for THIS presentation header. Nothing about what the
// messages say, and nothing about who is presenting. With an empty
// header as well, that is only "this key signed something" — so put
// what must be checked into the header, as bbs-2023 does.
Console.WriteLine("  A proof that reveals nothing vouches for the header, not for any message.");
Console.WriteLine();

// -------------------------------------------------------
// 10. Proofs from the network — bound the work they can cost
// -------------------------------------------------------
// VerifyProof costs work for every message a proof covers (about 0.4 ms
// each on a desktop core): the revealed ones, plus the hidden ones the
// proof's LENGTH implies. Whoever sends the proof chooses both, so an
// oversized proof could cost the verifier seconds before it fails.
// MaxProofMessageCount caps that: a proof over more messages returns
// false at once, without the native work. The default is 4096; a
// verifier that accepts proofs from the network sets it to the largest
// message count its credentials have. int.MaxValue removes the cap.
Console.WriteLine("=== 10. Bounding the work of VerifyProof (MaxProofMessageCount) ===");
Console.WriteLine($"  Default MaxProofMessageCount: {bbs.MaxProofMessageCount}");

// The proof of section 6 covers three messages: two revealed, one hidden.
var verifierForThree = new DefaultBbsCryptoProvider { MaxProofMessageCount = 3 };
var verifierForTwo = new DefaultBbsCryptoProvider { MaxProofMessageCount = 2 };
Check(verifierForThree.VerifyProof(keyPair.PublicKey, proof, revealedMessages, revealedIndices, nonce),
    "a verifier that takes up to 3 messages accepts the 3-message proof");
Check(!verifierForTwo.VerifyProof(keyPair.PublicKey, proof, revealedMessages, revealedIndices, nonce),
    "a verifier that takes up to 2 messages returns false for it, as for any proof it will not accept");
Console.WriteLine();

if (interopOutput is not null)
{
    // The same three shapes once more, with no header and no presentation
    // header added, for the cross-check. Public values only.
    var bareSig = bbs.Sign(keyPair.PrivateKey, noMessages);
    var bareProof = bbs.DeriveProof(keyPair.PublicKey, bareSig, noMessages, nothingRevealed, ReadOnlySpan<byte>.Empty);

    static object Shape(string name, List<byte[]> msgs, byte[] hdr, byte[] ph, byte[] sig, byte[] prf) => new
    {
        name,
        messages = msgs.Select(Convert.ToHexStringLower).ToArray(),
        header = Convert.ToHexStringLower(hdr),
        presentationHeader = Convert.ToHexStringLower(ph),
        signature = Convert.ToHexStringLower(sig),
        proofRevealingNothing = Convert.ToHexStringLower(prf),
    };

    var artifacts = new
    {
        publicKey = Convert.ToHexStringLower(keyPair.PublicKey),
        cases = new[]
        {
            Shape("zero messages, header, presentation header", noMessages, mandatoryOnlyHeader, nonce, headerOnlySig, mandatoryOnlyProof),
            Shape("zero messages, no header, no presentation header", noMessages, [], [], bareSig, bareProof),
            Shape("three messages, nothing revealed", messages, header, nonce, boundSig, hiddenProof),
        },
    };
    File.WriteAllText(interopOutput, JsonSerializer.Serialize(artifacts, new JsonSerializerOptions { WriteIndented = true }));
    Console.WriteLine($"  --interop-output: wrote {artifacts.cases.Length} public artifact sets to {interopOutput}");
    Console.WriteLine();
}

// Issuance secrets stay behind the holder's handles and the issuer's key-store reference.
Console.WriteLine("=== 11. Blind BBS draft-05 holder binding ===");
IBbsHolderBindingProvider binding = bbs;
if (binding.IsHolderBindingAvailable)
{
    using var issuerStore = new CapableInMemoryKeyStore(keyGen, new DefaultCryptoProvider(), bbs);
    var issuer = (await issuerStore.GenerateAsync(new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString("N")),
        "blind-issuer", KeyType.Bls12381G2))).Info;
    using IBbsHolderBindingSecret holder = binding.CreateHolderBindingSecret();
    using IBbsHolderBindingCommitment commitment = binding.CreateHolderBindingCommitment(holder);
    var blindRequest = new KeyBbsBlindSignRequest(issuer.Alias, issuer.InstanceId, KeyStoreAlgorithms.BbsBlindBls12381Sha256,
        messages.Select(message => (ReadOnlyMemory<byte>)message).ToArray(), header, commitment.CommitmentWithProof);
    var blindSignature = await issuerStore.SignBbsBlindAsync(blindRequest);
    Check(binding.VerifyHolderBindingSignature(issuer.PublicKey, blindSignature, commitment, messages, header),
        "the holder verifies the blind signature on receipt");
    var holderProof = binding.DeriveHolderBindingProof(issuer.PublicKey, blindSignature, commitment, messages,
        revealedIndices, nonce, header);
    Check(binding.VerifyHolderBindingProof(issuer.PublicKey, holderProof, revealedMessages, revealedIndices, nonce, header),
        "the verifier checks issuer disclosures and holder binding");
    // SignHolderBinding is the issuer primitive for callers that already own raw signing key bytes.
}
else
{
    Console.WriteLine("  This native library does not provide the holder-binding profile.");
}
Console.WriteLine();

Console.WriteLine("=== 12. BBS draft-05 per-verifier pseudonyms ===");
IBbsPseudonymProvider nym = bbs;
if (nym.IsPseudonymAvailable)
{
    using var issuerStore = new CapableInMemoryKeyStore(keyGen, new DefaultCryptoProvider(), bbs);
    var issuer = (await issuerStore.GenerateAsync(new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString("N")),
        "nym-issuer", KeyType.Bls12381G2))).Info;
    var capability = (await issuerStore.GetCapabilitiesAsync()).Find(KeyType.Bls12381G2,
        KeyStoreOperation.BbsPseudonymSign, KeyStoreAlgorithms.BbsPseudonymBls12381Sha256);
    Check(capability is not null, "the store advertises pseudonym issuance");
    using IBbsPseudonymSecret contribution = nym.CreatePseudonymSecret();
    using var holderBinding = nym.CreateHolderBindingSecret();
    foreach (var profile in new[] { BbsPseudonymProfile.Pseudonym, BbsPseudonymProfile.HolderBindingPseudonym })
    {
        using IBbsPseudonymCommitment commitment = nym.CreatePseudonymCommitment(contribution,
            profile == BbsPseudonymProfile.HolderBindingPseudonym ? holderBinding : null);
        var entropy = nym.CreatePseudonymIssuerEntropy();
        var pseudonymRequest = new KeyBbsPseudonymSignRequest(issuer.Alias, issuer.InstanceId,
            KeyStoreAlgorithms.BbsPseudonymBls12381Sha256, messages.Select(message => (ReadOnlyMemory<byte>)message).ToArray(),
            header, profile, commitment.CommitmentWithProof, entropy);
        var nymSignature = await issuerStore.SignBbsPseudonymAsync(pseudonymRequest);
        using IBbsPseudonymCredential credential = nym.VerifyAndFinalizePseudonym(
            issuer.PublicKey, nymSignature, commitment, entropy, messages, header)
            ?? throw new InvalidOperationException("The holder could not verify the received signature.");
        BbsPseudonymPresentation presentation = nym.DerivePseudonymProof(
            credential, "example verifier"u8, revealedIndices, nonce);
        var verifiedPseudonym = nym.VerifyPseudonymProof(issuer.PublicKey, profile, presentation.Proof,
            presentation.Pseudonym, "example verifier"u8, revealedMessages, revealedIndices, nonce, header);
        Check(verifiedPseudonym is { Length: 48 }, $"the verifier validates the {profile} context-bound pseudonym");
    }
    // An issuer that already owns a key pair can sign directly. Use a fresh issuance.
    using var directCommitment = nym.CreatePseudonymCommitment(contribution);
    var directEntropy = nym.CreatePseudonymIssuerEntropy();
    var directSignature = keyPair.WithPrivateKey(key => nym.SignPseudonym(key, directCommitment.Profile,
        directCommitment.CommitmentWithProof, directEntropy, messages, header));
    using var directCredential = nym.VerifyAndFinalizePseudonym(keyPair.PublicKey, directSignature,
        directCommitment, directEntropy, messages, header);
    Check(directCredential is not null, "the holder verifies direct issuer signing");
}
else
{
    Console.WriteLine("  This native library does not provide the pseudonym profiles.");
}
Console.WriteLine();

// -------------------------------------------------------
// 13. Durable holder state — custody by reference across restarts
// -------------------------------------------------------
// The handles in sections 11 and 12 live only in this process. BbsHolderStateCustody keeps the
// holder's secrets in a persistence backend the APPLICATION supplies (an IBbsHolderStateStore) and
// hands back opaque reference strings. The wallet stores those strings next to its credentials and
// never sees a secret byte. NetCrypto gives the store plaintext records, so protecting them at rest
// is the store's job: SealedHolderStateStore (in this project) encrypts each one with AES-256-GCM.
Console.WriteLine("=== 13. Durable holder state (custody by reference) ===");
using (var records = new InMemoryBbsHolderStateStore())
{
    var vault = new SealedHolderStateStore(records, System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
    IBbsPseudonymCustody custody = new BbsHolderStateCustody(vault);
    IBbsHolderBindingCustody holderCustody = custody;
    if (expectBaselineOnly)
    {
        Check(!holderCustody.IsHolderBindingAvailable, "durable holder state also needs the holder-binding ABI");
        try
        {
            await holderCustody.CreateHolderBindingSecretAsync();
            Check(false, "custody throws when the holder-binding ABI is missing");
        }
        catch (BbsUnavailableException ex)
        {
            Check(ex.InnerException is EntryPointNotFoundException, "the missing export is reported as the cause");
        }
    }
    else if (holderCustody.IsHolderBindingAvailable)
    {
        using var issuerStore = new CapableInMemoryKeyStore(keyGen, new DefaultCryptoProvider(), bbs);
        var issuer = (await issuerStore.GenerateAsync(new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString("N")),
            "durable-issuer", KeyType.Bls12381G2))).Info;
        var issuerMessages = messages.Select(message => (ReadOnlyMemory<byte>)message).ToArray();

        // Once per wallet: a holder-binding secret. Per issuance: a commitment with its own blinding factor.
        BbsHolderBindingSecretReference holderSecret = await holderCustody.CreateHolderBindingSecretAsync();
        string savedSecret;
        string savedIssuance;
        byte[] credentialSignature;
        using (IBbsStoredHolderBindingCommitment issuance = await holderCustody.CreateHolderBindingCommitmentAsync(holderSecret))
        {
            credentialSignature = await issuerStore.SignBbsBlindAsync(new KeyBbsBlindSignRequest(issuer.Alias, issuer.InstanceId,
                KeyStoreAlgorithms.BbsBlindBls12381Sha256, issuerMessages, header, issuance.CommitmentWithProof));
            Check(binding.VerifyHolderBindingSignature(issuer.PublicKey, credentialSignature, issuance, messages, header),
                "the holder verifies the blind signature on receipt");
            savedSecret = issuance.Secret.Value;
            savedIssuance = issuance.Reference.ToString();
        }
        Console.WriteLine($"  The wallet keeps two strings: {savedSecret[..8]}… and {savedIssuance[..8]}…");
        Check(records.Count == 2, "the store holds the secret and the issuance, sealed");

        // After a restart. Stand-in: every handle is disposed and a new service runs over the same store.
        IBbsHolderBindingCustody restarted = new BbsHolderStateCustody(vault);
        using IBbsStoredHolderBindingCommitment reopened = await restarted.OpenHolderBindingCommitmentAsync(
            new BbsHolderBindingSecretReference(savedSecret), new BbsHolderBindingIssuanceReference(savedIssuance));
        Check(binding.VerifyHolderBindingSignature(issuer.PublicKey, credentialSignature, reopened, messages, header),
            "the reopened issuance still verifies the stored credential");
        var durableProof = binding.DeriveHolderBindingProof(issuer.PublicKey, credentialSignature, reopened, messages,
            revealedIndices, nonce, header);
        Check(binding.VerifyHolderBindingProof(issuer.PublicKey, durableProof, revealedMessages, revealedIndices, nonce, header),
            "the verifier accepts a presentation derived after the restart");

        // An issuance belongs to the holder secret it was created under.
        var stranger = await restarted.CreateHolderBindingSecretAsync();
        try
        {
            using var stolen = await restarted.OpenHolderBindingCommitmentAsync(stranger, reopened.Reference);
            Check(false, "another holder secret must not open the issuance");
        }
        catch (KeyNotFoundException)
        {
            Check(true, "another holder secret cannot open the issuance");
        }

        if (custody.IsPseudonymAvailable)
        {
            // Pseudonym state is durable the same way. NetCrypto stores the nym secret and the issuance's
            // commitment; after a restart, finalize again from the public issuance data and the issuer entropy.
            BbsPseudonymSecretReference nymSecret = await custody.CreatePseudonymSecretAsync();
            var entropy = nym.CreatePseudonymIssuerEntropy();
            BbsPseudonymIssuanceReference nymIssuance;
            byte[] nymSignature;
            byte[] pseudonymBefore;
            using (IBbsStoredPseudonymCommitment pending = await custody.CreatePseudonymCommitmentAsync(nymSecret, holderSecret))
            {
                Check(pending.Secret == nymSecret && pending.HolderBinding == holderSecret,
                    "the pseudonym issuance names both secrets it belongs to");
                nymIssuance = pending.Reference;
                nymSignature = await issuerStore.SignBbsPseudonymAsync(new KeyBbsPseudonymSignRequest(issuer.Alias,
                    issuer.InstanceId, KeyStoreAlgorithms.BbsPseudonymBls12381Sha256, issuerMessages, header,
                    pending.Profile, pending.CommitmentWithProof, entropy));
                using var credential = nym.VerifyAndFinalizePseudonym(issuer.PublicKey, nymSignature, pending, entropy,
                    messages, header) ?? throw new InvalidOperationException("The holder could not verify the signature.");
                pseudonymBefore = nym.DerivePseudonymProof(credential, "example verifier"u8, revealedIndices).Pseudonym;
            }
            var restartedNyms = new BbsHolderStateCustody(vault);
            using (var reopenedNym = await restartedNyms.OpenPseudonymCommitmentAsync(
                new BbsPseudonymSecretReference(nymSecret.Value), new BbsPseudonymIssuanceReference(nymIssuance.Value), holderSecret))
            using (var credential = nym.VerifyAndFinalizePseudonym(issuer.PublicKey, nymSignature, reopenedNym, entropy,
                messages, header) ?? throw new InvalidOperationException("The reopened issuance did not finalize."))
            {
                var pseudonymAfter = nym.DerivePseudonymProof(credential, "example verifier"u8, revealedIndices).Pseudonym;
                Check(pseudonymAfter.AsSpan().SequenceEqual(pseudonymBefore),
                    "the verifier sees the same pseudonym after the restart");
            }
            Check(await restartedNyms.DeletePseudonymCommitmentAsync(nymIssuance), "the pseudonym issuance is deleted");
            Check(await restartedNyms.DeletePseudonymSecretAsync(nymSecret), "the nym secret is deleted");
        }
        else
        {
            Console.WriteLine("  This native library does not provide the pseudonym profiles.");
        }

        // Deleting removes the persisted record but revokes nothing: `reopened` can still present until it is
        // disposed. Delete each issuance by its own reference, then the secret.
        Check(await restarted.DeleteHolderBindingCommitmentAsync(reopened.Reference), "the issuance is deleted");
        Check(await restarted.DeleteHolderBindingSecretAsync(holderSecret), "the holder secret is deleted");
        Check(await restarted.DeleteHolderBindingSecretAsync(stranger), "the other secret is deleted");
        Check(records.Count == 0, "no holder state remains in the store");
    }
    else
    {
        Console.WriteLine("  This native library does not provide the holder-binding profile.");
    }
}
Console.WriteLine();

Console.WriteLine("Done! All BBS examples completed successfully.");
return 0;

// Tiny expectation helper: print the outcome and abort with a non-zero
// exit code on the first failed expectation, so CI can trust exit 0.
static void Check(bool condition, string what)
{
    Console.WriteLine($"  [{(condition ? "ok" : "FAIL")}] {what}");
    if (!condition) Environment.Exit(1);
}
