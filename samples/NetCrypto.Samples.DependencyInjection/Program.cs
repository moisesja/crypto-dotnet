using Microsoft.Extensions.DependencyInjection;
using NetCrypto;

// ============================================================
// NetCrypto Samples — Dependency Injection
// ============================================================
//
// AddNetCrypto() wires the default providers into any standard
// Microsoft.Extensions.DependencyInjection container. Application
// code then depends only on the NetCrypto *interfaces* — never on
// a concrete backend — which is what makes the implementation
// swappable later without touching that code.

// Track overall success so the program can exit non-zero if any
// expectation fails (useful when running samples in CI).
var ok = true;
void Check(bool condition, string what)
{
    Console.WriteLine($"  [{(condition ? "ok" : "FAIL")}] {what}");
    if (!condition) ok = false;
}

// -------------------------------------------------------
// 1. AddNetCrypto() — one call registers the defaults
// -------------------------------------------------------
Console.WriteLine("=== 1. AddNetCrypto on a ServiceCollection ===");

// One call registers all four defaults as singletons: they are
// stateless and cheap, so a single shared instance is ideal.
// (AddNetCrypto is an extension method declared on the static class
// ServiceCollectionExtensions — this line is sugar for
// ServiceCollectionExtensions.AddNetCrypto(services).)
var services = new ServiceCollection();
services.AddNetCrypto();
using var provider = services.BuildServiceProvider();

var crypto = provider.GetRequiredService<ICryptoProvider>();
var bbs = provider.GetRequiredService<IBbsCryptoProvider>();
var keyGen = provider.GetRequiredService<IKeyGenerator>();
var random = provider.GetRequiredService<IRandomSource>();

Console.WriteLine($"  ICryptoProvider    -> {crypto.GetType().Name}");
Console.WriteLine($"  IBbsCryptoProvider -> {bbs.GetType().Name}");
Console.WriteLine($"  IKeyGenerator      -> {keyGen.GetType().Name}");
Console.WriteLine($"  IRandomSource      -> {random.GetType().Name}");

Check(crypto is DefaultCryptoProvider, "ICryptoProvider resolves to DefaultCryptoProvider");
Check(bbs is DefaultBbsCryptoProvider, "IBbsCryptoProvider resolves to DefaultBbsCryptoProvider");
Check(keyGen is DefaultKeyGenerator, "IKeyGenerator resolves to DefaultKeyGenerator");
Check(random is DefaultRandomSource, "IRandomSource resolves to DefaultRandomSource");

// Singleton lifetime: asking again returns the very same instance,
// so resolving providers anywhere in the app is free after first use.
Check(ReferenceEquals(crypto, provider.GetRequiredService<ICryptoProvider>()),
    "singleton: second resolve returns the same instance");
Console.WriteLine();

// -------------------------------------------------------
// 2. Use the resolved services — interfaces only
// -------------------------------------------------------
Console.WriteLine("=== 2. Sign/verify through the resolved interfaces ===");

// This is exactly what consuming code (a DID library, a credential
// issuer, ...) does: take the interfaces via constructor injection
// and never name a concrete provider.
var key = keyGen.Generate(KeyType.Ed25519);
var message = "resolved from the container"u8.ToArray();
var signature = crypto.Sign(KeyType.Ed25519, key.PrivateKey, message);

Console.WriteLine($"  Generated {key.KeyType} key, signature: {signature.Length} bytes");
Check(crypto.Verify(KeyType.Ed25519, key.PublicKey, message, signature),
    "signature verifies via the injected ICryptoProvider");

// IRandomSource is how a library built on NetCrypto draws the random
// values it needs itself — a salt, a nonce, a challenge — without
// binding to the platform generator directly. Fill writes into a
// buffer you already have; GetBytes returns a new array.
var salt = random.GetBytes(16);
Span<byte> challenge = stackalloc byte[32];
random.Fill(challenge);

// GetBytes is not part of the interface: it is an extension method
// declared on the static class RandomSourceExtensions, so NetCrypto
// provides it for every IRandomSource and an implementation only
// writes Fill. The call above is sugar for this one.
var sessionId = RandomSourceExtensions.GetBytes(random, 16);

Console.WriteLine($"  Salt:       {Convert.ToHexString(salt)}");
Console.WriteLine($"  Challenge:  {Convert.ToHexString(challenge)}");
Console.WriteLine($"  Session id: {Convert.ToHexString(sessionId)}");
Check(salt.Length == 16 && sessionId.Length == 16, "GetBytes returns exactly the requested number of bytes");
Console.WriteLine();

// -------------------------------------------------------
// 3. Posture-1 swap seam — your registration wins
// -------------------------------------------------------
Console.WriteLine("=== 3. Posture-1 swap seam — overriding the default ===");

// AddNetCrypto uses TryAddSingleton for the default providers.
// Registering ICryptoProvider before AddNetCrypto preserves that provider.
//
// Why would you? Typical reasons:
//   - a FIPS-validated provider for regulated deployments,
//   - an HSM/KMS-backed provider where raw keys never enter memory,
//   - a decorator adding audit logging or metrics (shown here).
var custom = new ServiceCollection();
custom.AddSingleton<ICryptoProvider>(new AuditingCryptoProvider(new DefaultCryptoProvider()));
custom.AddNetCrypto(); // TryAdd preserves the consumer's ICryptoProvider.

// The holder-binding service follows the final BBS provider registration.
var boundedBbs = new DefaultBbsCryptoProvider { MaxProofMessageCount = 64 };
custom.AddSingleton<IBbsCryptoProvider>(boundedBbs);
using var customProvider = custom.BuildServiceProvider();
Check(ReferenceEquals(customProvider.GetRequiredService<IBbsHolderBindingProvider>(), boundedBbs),
    "holder binding uses the configured BBS provider and its proof limit");

var swapped = customProvider.GetRequiredService<ICryptoProvider>();
Console.WriteLine($"  ICryptoProvider    -> {swapped.GetType().Name} (your registration won)");
Check(swapped is AuditingCryptoProvider, "consumer registration replaced the default");

// TryAdd is per-interface: the others still get NetCrypto defaults.
Console.WriteLine($"  IKeyGenerator      -> {customProvider.GetRequiredService<IKeyGenerator>().GetType().Name} (still the default)");
Check(customProvider.GetRequiredService<IKeyGenerator>() is DefaultKeyGenerator,
    "interfaces you did not override keep their defaults");

// Prove the decorator is really in the call path: sign + verify
// through the container, then read the decorator's call counter.
var auditedSig = swapped.Sign(KeyType.Ed25519, key.PrivateKey, message);
Check(swapped.Verify(KeyType.Ed25519, key.PublicKey, message, auditedSig),
    "swapped provider signs and verifies correctly");
Check(((AuditingCryptoProvider)swapped).Calls == 2,
    $"decorator observed both calls (count = {((AuditingCryptoProvider)swapped).Calls})");
Console.WriteLine();

// -------------------------------------------------------
// 4. Swapping the random source — and what that does not change
// -------------------------------------------------------
Console.WriteLine("=== 4. Swapping IRandomSource ===");

// The same seam works for IRandomSource: register yours first and
// every library that resolves IRandomSource from this container
// draws from it. A decorator that meters draws is shown here; a
// generator backed by hardware plugs in the same way.
//
// Two things to know before you do this:
//   - NetCrypto cannot check what a replacement returns. A source
//     that hands out fixed or reproducible bytes belongs in test
//     code only (it is how a test reproduces a published vector);
//     registered in production it repeats every salt and nonce.
//   - The registration never reaches NetCrypto's own randomness.
//     Key generation always draws from the platform generator, so
//     a replaced source cannot weaken a key. Step 4b shows it.
var metered = new MeteredRandomSource(new DefaultRandomSource());
var withMeter = new ServiceCollection();
withMeter.AddSingleton<IRandomSource>(metered);
withMeter.AddNetCrypto();
using var meterProvider = withMeter.BuildServiceProvider();

var resolvedRandom = meterProvider.GetRequiredService<IRandomSource>();
Check(ReferenceEquals(resolvedRandom, metered), "consumer IRandomSource registration replaced the default");

// 4a. A consumer's draws go through the replacement.
var nonce = resolvedRandom.GetBytes(12);
Console.WriteLine($"  Drew a {nonce.Length}-byte nonce; meter now reads {metered.BytesDrawn} bytes");
Check(metered.BytesDrawn == 12, "the consumer's draw went through the registered source");

// 4b. NetCrypto's key generation does not: the meter does not move.
var generator = meterProvider.GetRequiredService<IKeyGenerator>();
using (var k1 = generator.Generate(KeyType.Secp256k1))
using (var k2 = generator.Generate(KeyType.Ed25519))
{
    Console.WriteLine($"  Generated {k1.KeyType} and {k2.KeyType} keys; meter still reads {metered.BytesDrawn} bytes");
}
Check(metered.BytesDrawn == 12, "key generation did not draw from the registered source");
Console.WriteLine();

// -------------------------------------------------------
// 5. ICapableKeyStore is intentionally NOT registered
// -------------------------------------------------------
Console.WriteLine("=== 5. ICapableKeyStore — bring your own ===");

// AddNetCrypto registers no key store: where private keys live
// (HSM, cloud KMS, database, memory) is an application decision.
// The in-memory CapableInMemoryKeyStore is for tests and development;
// silently registered, it would lose every key at process exit, and
// an app that forgot its own registration would run on it unnoticed.
// GetService<ICapableKeyStore>() therefore returns null — register
// your own implementation next to AddNetCrypto when you need one.
var keyStore = provider.GetService<ICapableKeyStore>();
Console.WriteLine($"  GetService<ICapableKeyStore>() -> {(keyStore is null ? "null" : keyStore.GetType().Name)}");
Check(keyStore is null, "ICapableKeyStore is not registered by AddNetCrypto");
Console.WriteLine();

Console.WriteLine(ok
    ? "Done! All dependency injection examples completed successfully."
    : "FAILED: one or more expectations did not hold (see [FAIL] lines above).");
return ok ? 0 : 1;

/// <summary>
/// Example consumer-supplied provider: a decorator that wraps the default
/// and counts calls. This is the Posture-1 seam in action — a FIPS-validated
/// or HSM-backed implementation plugs in exactly the same way, and code
/// resolving <see cref="ICryptoProvider"/> never notices the swap.
/// </summary>
sealed class AuditingCryptoProvider(ICryptoProvider inner) : ICryptoProvider
{
    /// <summary>How many operations passed through the decorator.</summary>
    public int Calls { get; private set; }

    public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
        { Calls++; return inner.Sign(keyType, privateKey, data); }

    public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        { Calls++; return inner.Verify(keyType, publicKey, data, signature); }

    public byte[] Sign(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data, EcdsaSignatureFormat format)
        { Calls++; return inner.Sign(keyType, privateKey, data, format); }

    public bool Verify(KeyType keyType, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, EcdsaSignatureFormat format)
        { Calls++; return inner.Verify(keyType, publicKey, data, signature, format); }

    public byte[] KeyAgreement(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
        { Calls++; return inner.KeyAgreement(privateKey, publicKey); }

    public byte[] DeriveSharedSecret(KeyType keyType, ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
        { Calls++; return inner.DeriveSharedSecret(keyType, privateKey, publicKey); }
}

/// <summary>
/// Example consumer-supplied random source: a decorator that forwards every
/// draw to a real generator and counts the bytes handed out. Fill is the
/// whole interface — GetBytes comes from NetCrypto for free. An
/// implementation must write every byte of the destination, must be safe to
/// call from several threads at once (it is shared as a singleton), and
/// should be a class: a struct is copied each time it is used through the
/// interface, so any state it kept would not advance between draws.
/// </summary>
sealed class MeteredRandomSource(IRandomSource inner) : IRandomSource
{
    private long _bytesDrawn;

    /// <summary>Total bytes drawn through this source.</summary>
    public long BytesDrawn => Interlocked.Read(ref _bytesDrawn);

    public void Fill(Span<byte> destination)
    {
        inner.Fill(destination);
        Interlocked.Add(ref _bytesDrawn, destination.Length);
    }
}
