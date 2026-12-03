using NetCrypto;

// Per-RID smoke test (PRD FR-22): installed from the freshly packed NetCrypto
// package, checks signing, selective disclosure and strict proof decoding.
var bbs = new DefaultBbsCryptoProvider();
Console.WriteLine($"IsAvailable = {bbs.IsAvailable}");
if (!bbs.IsAvailable)
{
    Console.Error.WriteLine("FAIL: BBS native library not available on this RID.");
    return 1;
}

var keyGen = new DefaultKeyGenerator();
using var keyPair = keyGen.Generate(KeyType.Bls12381G2);
var messages = new List<byte[]> { "smoke-message-1"u8.ToArray(), "smoke-message-2"u8.ToArray() };
var signature = keyPair.WithPrivateKey(key => bbs.Sign(key, messages));
var ok = bbs.Verify(keyPair.PublicKey, signature, messages);
Console.WriteLine($"BBS sign/verify round-trip = {ok}");
var publicKey = keyPair.PublicKey;
int[] indices = [0];
byte[][] disclosed = [messages[0]];
var proof = bbs.DeriveProof(publicKey, signature, messages, indices, "nonce"u8);
var verified = bbs.VerifyProof(publicKey, proof, disclosed, indices, "nonce"u8);
byte[] extended = [.. proof, 1];
var acceptedTrailingByte = bbs.VerifyProof(publicKey, extended, disclosed, indices, "nonce"u8);
Console.WriteLine($"Valid proof = {verified}, proof with trailing byte = {acceptedTrailingByte}");
return ok && verified && !acceptedTrailingByte ? 0 : 1;
