using System.Security.Cryptography;
using System.Text.Json;
using FluentAssertions;
using NetCid;
using NetCrypto.Tests.KeyStore;
using Xunit.Sdk;

namespace NetCrypto.Tests.NonFunctional;

/// <summary>
/// Issue #78: every dispatcher on <see cref="KeyType"/> answers each member of the enum from an
/// explicit arm, and refuses a value outside the enum instead of answering for it from a default
/// arm. The theory runs every dispatcher, and every public path that reads the key type from an
/// object (<see cref="KeyPair"/>, <see cref="PublicKeyReference"/>, <see cref="StoredKeyInfo"/>,
/// the JWK conversions, <see cref="TransferableKeyMaterial.FromKeyPair"/> and the store's import),
/// over every member and over three values outside the enum, and reports every one that disagrees
/// in one run. A member appended to the enum without an expectation row here fails it, listing
/// what each of them did with the new member.
/// None of it needs the zkryptium native library: nothing here signs or verifies BBS.
/// </summary>
public class KeyTypeDispatchTests
{
    private static readonly DefaultKeyGenerator Generator = CapableStoreTestSupport.KeyGenerator;
    private static readonly DefaultCryptoProvider Crypto = CapableStoreTestSupport.CryptoProvider;
    private static readonly byte[] Data = "payload"u8.ToArray();

    // A valid compressed P-256 point with prefix 0x02 (the negation of a generated point, if the
    // generator chose 0x03, is on the curve too), and its uncompressed form and coordinates. Input
    // that a defined EC arm accepts, so for a value outside the enum only the key type is at fault.
    private static readonly byte[] CompressedP256 = MakeCompressedP256();
    private static readonly byte[] UncompressedP256 = KeyType.P256.ToUncompressed(CompressedP256);
    private static readonly byte[] P256X = UncompressedP256[1..33];
    private static readonly byte[] P256Y = UncompressedP256[33..65];

    // Non-zero, so no row depends on a zero buffer taking some other path (L52).
    private static byte[] Key32() => Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    // A pair the generator would not make: whatever key type, with 32-byte non-zero halves.
    private static KeyPair PairOf(KeyType keyType) => new() { KeyType = keyType, PrivateKey = Key32(), PublicKey = Key32() };

    private static void WithPairOf(KeyType keyType, Action<KeyPair> use)
    {
        using var pair = PairOf(keyType);
        use(pair);
    }

    private static StoredKeyInfo StoredKeyInfoOf(KeyType keyType) => new()
    {
        Alias = "info", KeyType = keyType, PublicKey = Key32(), InstanceId = new KeyInstanceId("instance"),
    };

    private static byte[] MakeCompressedP256()
    {
        using var pair = Generator.Generate(KeyType.P256);
        var point = pair.PublicKey;
        point[0] = 0x02;
        return point;
    }

    // ------------------------------------------------------------------ expectation rows

    /// <summary>What every dispatcher must answer for one member of the enum.</summary>
    /// <param name="PublicKeyLength">The canonical (compressed, for SEC1) public-key length.</param>
    /// <param name="PrivateKeyLength">The raw private-key length.</param>
    /// <param name="Sec1CoordinateLength">The SEC1 coordinate length, or <c>null</c> for a type with no SEC1 point.</param>
    /// <param name="Multicodec">The public-key multicodec.</param>
    /// <param name="CanSign">Whether <see cref="DefaultCryptoProvider"/> signs with it.</param>
    /// <param name="SharedSecretLength">The length of Z from <see cref="DefaultCryptoProvider.DeriveSharedSecret"/>, or <c>null</c> when it cannot agree.</param>
    private sealed record Expectation(
        int PublicKeyLength,
        int PrivateKeyLength,
        int? Sec1CoordinateLength,
        ulong Multicodec,
        bool CanSign,
        int? SharedSecretLength);

    // One explicit arm per member, and a default that has no answer: a member appended to the enum
    // reaches it, and the theory fails until a row is added here and an arm in every dispatcher.
    private static Expectation? ExpectationFor(KeyType keyType) => keyType switch
    {
        KeyType.Ed25519 => new(32, 32, null, Multicodec.Ed25519Pub, CanSign: true, SharedSecretLength: null),
        KeyType.X25519 => new(32, 32, null, Multicodec.X25519Pub, CanSign: false, SharedSecretLength: 32),
        KeyType.P256 => new(33, 32, 32, Multicodec.P256Pub, CanSign: true, SharedSecretLength: 32),
        KeyType.P384 => new(49, 48, 48, Multicodec.P384Pub, CanSign: true, SharedSecretLength: 48),
        KeyType.P521 => new(67, 66, 66, Multicodec.P521Pub, CanSign: true, SharedSecretLength: 66),
        KeyType.Secp256k1 => new(33, 32, 32, Multicodec.Secp256k1Pub, CanSign: true, SharedSecretLength: null),
        KeyType.Bls12381G1 => new(48, 32, null, Multicodec.Bls12381G1Pub, CanSign: true, SharedSecretLength: null),
        KeyType.Bls12381G2 => new(96, 32, null, Multicodec.Bls12381G2Pub, CanSign: true, SharedSecretLength: null),
        _ => null,
    };

    /// <summary>
    /// Every member of the enum, then three values outside it computed from the enum as it is:
    /// −1, one past the largest member, and <see cref="int.MaxValue"/>.
    /// </summary>
    public static TheoryData<KeyType> EveryMemberAndThreeValuesOutsideTheEnum()
    {
        var data = new TheoryData<KeyType>();
        foreach (var keyType in Enum.GetValues<KeyType>())
            data.Add(keyType);
        foreach (var keyType in OutsideTheEnumValues())
            data.Add(keyType);
        return data;
    }

    public static TheoryData<KeyType> OutsideTheEnum() => new(OutsideTheEnumValues());

    public static TheoryData<KeyType> EveryMember() => new(Enum.GetValues<KeyType>());

    private static KeyType[] OutsideTheEnumValues()
    {
        var largest = Enum.GetValues<KeyType>().Max(keyType => (int)keyType);
        KeyType[] values = [(KeyType)(-1), (KeyType)(largest + 1), (KeyType)int.MaxValue];
        values.Should().OnlyContain(value => !Enum.IsDefined(value));
        return values;
    }

    // ------------------------------------------------------------------ the enumeration theory

    [Theory]
    [MemberData(nameof(EveryMemberAndThreeValuesOutsideTheEnum))]
    public async Task EveryDispatcher_AnswersEachMember_AndRefusesEveryValueOutsideTheEnum(KeyType keyType)
    {
        var findings = new Findings(keyType);

        if (!Enum.IsDefined(keyType))
        {
            await RefusedByEveryDispatcherAsync(keyType, findings);
        }
        else if (ExpectationFor(keyType) is { } row)
        {
            await AnsweredByEveryDispatcherAsync(keyType, row, findings);
        }
        else
        {
            var observed = await ObserveEveryDispatcherAsync(keyType);
            throw new XunitException(
                $"KeyType {keyType} ({(int)keyType}) has no expectation row in {nameof(KeyTypeDispatchTests)}." +
                $"{nameof(ExpectationFor)}. Add a row there and an arm in every dispatcher (issue #78's inventory), " +
                "and list it in CapableInMemoryKeyStore.BuildCapabilities. Observed:" + Environment.NewLine +
                string.Join(Environment.NewLine, observed.Select(line => "  " + line)));
        }

        findings.ThrowIfAny();
    }

    private static async Task AnsweredByEveryDispatcherAsync(KeyType keyType, Expectation row, Findings findings)
    {
        using var pair = Generator.Generate(keyType);
        var publicKey = pair.PublicKey;
        var privateKey = pair.PrivateKey;
        try
        {
            // ── KeyTypeExtensions ──
            findings.Check("PrivateKeyLength", () =>
            {
                keyType.PrivateKeyLength().Should().Be(row.PrivateKeyLength);
                privateKey.Should().HaveCount(row.PrivateKeyLength, "DefaultKeyGenerator.Generate's private key");
            });
            findings.Check("IsValidKeyLength", () =>
            {
                keyType.IsValidKeyLength(row.PublicKeyLength).Should().BeTrue();
                keyType.IsValidKeyLength(row.PublicKeyLength + 1).Should().BeFalse();
            });
            findings.Check("DefaultKeyGenerator.Generate", () => publicKey.Should().HaveCount(row.PublicKeyLength));
            findings.Check("IsValidEcPoint", () => keyType.IsValidEcPoint(publicKey).Should().BeTrue());
            findings.Check("NormalizeToCompressed", () => keyType.NormalizeToCompressed(publicKey).Should().BeSameAs(publicKey));
            findings.Check("ToUncompressed", () =>
            {
                if (row.Sec1CoordinateLength is { } length)
                {
                    var uncompressed = keyType.ToUncompressed(publicKey);
                    uncompressed.Should().HaveCount(1 + 2 * length);
                    uncompressed[0].Should().Be(0x04);
                    keyType.NormalizeToCompressed(uncompressed).Should().Equal(publicKey);
                }
                else
                {
                    FluentActions.Invoking(() => keyType.ToUncompressed(publicKey))
                        .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
                }
            });
            findings.Check("EcPointValidator.EnsureOnCurve", () =>
            {
                if (row.Sec1CoordinateLength is { } length)
                {
                    var uncompressed = keyType.ToUncompressed(publicKey);
                    var x = uncompressed[1..(1 + length)];
                    var y = uncompressed[(1 + length)..];
                    FluentActions.Invoking(() => EcPointValidator.EnsureOnCurve(keyType, x, y)).Should().NotThrow();

                    // The same X with Y + 1 in its last byte (wrapping within the byte, so the value
                    // stays below the field prime) is off the curve: the arm checks, it is no no-op.
                    var otherY = (byte[])y.Clone();
                    otherY[^1]++;
                    FluentActions.Invoking(() => EcPointValidator.EnsureOnCurve(keyType, x, otherY))
                        .Should().ThrowExactly<CryptographicException>();
                }
                else
                {
                    FluentActions.Invoking(() => EcPointValidator.EnsureOnCurve(keyType, [1, 2, 3], [4, 5, 6]))
                        .Should().NotThrow("a type with no SEC1 point is a no-op");
                }
            });
            findings.Check("GetMulticodec / FromMulticodec", () =>
            {
                keyType.GetMulticodec().Should().Be(row.Multicodec);
                KeyTypeExtensions.FromMulticodec(row.Multicodec).Should().Be(keyType);
            });

            // ── DefaultKeyGenerator ──
            findings.Check("DefaultKeyGenerator.FromPrivateKey", () =>
            {
                using var restored = Generator.FromPrivateKey(keyType, privateKey);
                restored.KeyType.Should().Be(keyType);
                restored.PublicKey.Should().Equal(publicKey);
            });
            findings.Check("DefaultKeyGenerator.FromPublicKey", () =>
            {
                var reference = Generator.FromPublicKey(keyType, publicKey);
                reference.KeyType.Should().Be(keyType);
                reference.PublicKey.Should().Equal(publicKey);
            });

            // ── DefaultCryptoProvider ──
            findings.Check("DefaultCryptoProvider.Sign / Verify", () =>
            {
                if (row.CanSign)
                {
                    Crypto.Verify(keyType, publicKey, Data, Crypto.Sign(keyType, privateKey, Data)).Should().BeTrue();
                    Crypto.Verify(keyType, publicKey, Data,
                            Crypto.Sign(keyType, privateKey, Data, EcdsaSignatureFormat.IeeeP1363), EcdsaSignatureFormat.IeeeP1363)
                        .Should().BeTrue();
                }
                else
                {
                    FluentActions.Invoking(() => Crypto.Sign(keyType, privateKey, Data))
                        .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
                    FluentActions.Invoking(() => Crypto.Verify(keyType, publicKey, Data, new byte[64]))
                        .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
                }
            });
            findings.Check("DefaultCryptoProvider.DeriveSharedSecret", () =>
            {
                if (row.SharedSecretLength is { } length)
                {
                    using var peer = Generator.Generate(keyType);
                    Crypto.DeriveSharedSecret(keyType, privateKey, peer.PublicKey).Should().HaveCount(length);
                }
                else
                {
                    FluentActions.Invoking(() => Crypto.DeriveSharedSecret(keyType, privateKey, publicKey))
                        .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
                }
            });

            // ── JwkConverter, TransferableKeyMaterial ──
            findings.Check("JwkConverter.ToPublicJwk / ExtractPublicKey", () =>
            {
                var (extractedType, extractedKey) = JwkConverter.ExtractPublicKey(JwkConverter.ToPublicJwk(keyType, publicKey));
                extractedType.Should().Be(keyType);
                extractedKey.Should().Equal(publicKey);
            });
            findings.Check("TransferableKeyMaterial.FromRawKey", () =>
            {
                using var material = TransferableKeyMaterial.FromRawKey(keyType, publicKey, privateKey);
                material.KeyType.Should().Be(keyType);
            });

            // ── Paths that read the key type from the KeyPair ──
            findings.Check("TransferableKeyMaterial.FromKeyPair", () =>
            {
                using var material = TransferableKeyMaterial.FromKeyPair(pair);
                material.KeyType.Should().Be(keyType);
            });
            findings.Check("JwkConverter.ToPublicJwk(KeyPair) / KeyPair.ToPublicJwk", () =>
            {
                foreach (var jwk in new[] { JwkConverter.ToPublicJwk(pair), pair.ToPublicJwk() })
                {
                    var (extractedType, extractedKey) = JwkConverter.ExtractPublicKey(jwk);
                    extractedType.Should().Be(keyType);
                    extractedKey.Should().Equal(publicKey);
                }
            });
            findings.Check("JwkConverter.ToPrivateJwk(KeyPair) / KeyPair.ToPrivateJwk", () =>
            {
                foreach (var jwk in new[] { JwkConverter.ToPrivateJwk(pair), pair.ToPrivateJwk() })
                {
                    var d = Base64Url.Decode(jwk.D);
                    try
                    {
                        d.Should().HaveCount(row.PrivateKeyLength).And.Equal(privateKey);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(d);
                    }
                    JwkConverter.ExtractPublicKey(jwk).PublicKey.Should().Equal(publicKey);
                }
            });

            // ── Request and capability records ──
            findings.Check("KeyGenerateRequest", () =>
            {
                var request = new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "a", keyType);
                request.KeyType.Should().Be(keyType);
                (request with { KeyType = keyType }).KeyType.Should().Be(keyType);
            });
            findings.Check("KeyStoreCapability", () =>
                new KeyStoreCapability(keyType, KeyStoreOperation.Generate, null, 1).KeyType.Should().Be(keyType));

            // ── CapableInMemoryKeyStore ──
            using var store = CapableStoreTestSupport.NewStore();
            var capabilities = await store.GetCapabilitiesAsync();
            findings.Check("CapableInMemoryKeyStore advertises Generate and Import", () =>
            {
                capabilities.Find(keyType, KeyStoreOperation.Generate).Should().NotBeNull();
                capabilities.Find(keyType, KeyStoreOperation.Import).Should().NotBeNull();
            });
            StoredKeyInfo? info = null;
            await findings.CheckAsync("CapableInMemoryKeyStore.GenerateAsync", async () =>
            {
                var result = await store.GenerateAsync(
                    new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "dispatch", keyType));
                result.Info.KeyType.Should().Be(keyType);
                info = result.Info;
            });
            StoredKeyInfo? imported = null;
            await findings.CheckAsync("CapableInMemoryKeyStore.ImportAsync (TransferableKeyMaterial.FromKeyPair)", async () =>
            {
                using var material = TransferableKeyMaterial.FromKeyPair(pair);
                var result = await store.ImportAsync(
                    new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "imported", material));
                result.Info.KeyType.Should().Be(keyType);
                result.Info.PublicKey.Should().Equal(publicKey);
                imported = result.Info;
            });

            // ── MultibasePublicKey: KeyPair, KeyPairSigner, PublicKeyReference, StoredKeyInfo ──
            findings.Check("MultibasePublicKey", () =>
            {
                var multibase = pair.MultibasePublicKey;
                Multikey.TryDecode(multibase, out var codec, out var decoded).Should().BeTrue();
                codec.Should().Be(row.Multicodec);
                decoded.Should().Equal(publicKey);

                using (var signer = new KeyPairSigner(pair, Crypto, ownsKeyPair: false))
                    signer.MultibasePublicKey.Should().Be(multibase, "KeyPairSigner's");
                Generator.FromPublicKey(keyType, publicKey).MultibasePublicKey.Should().Be(multibase, "PublicKeyReference's");
                imported.Should().NotBeNull("ImportAsync must have succeeded");
                imported!.MultibasePublicKey.Should().Be(multibase, "the imported StoredKeyInfo's");

                // The generated key is another key: its info encodes its own public key.
                info.Should().NotBeNull("GenerateAsync must have succeeded");
                Multikey.TryDecode(info!.MultibasePublicKey, out var generatedCodec, out var generatedKey).Should().BeTrue();
                generatedCodec.Should().Be(row.Multicodec);
                generatedKey.Should().Equal(info.PublicKey);
            });

            // ── KeyPairSigner ──
            await findings.CheckAsync("KeyPairSigner.SignAsync", async () =>
            {
                using var signer = new KeyPairSigner(pair, Crypto, ownsKeyPair: false);
                if (row.CanSign)
                {
                    var signature = await signer.SignAsync(Data);
                    Crypto.Verify(keyType, publicKey, Data, signature).Should().BeTrue();
                }
                else
                {
                    await FluentActions.Awaiting(() => signer.SignAsync(Data))
                        .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("keyType");
                }
            });

            // ── KeyStoreAlgorithmTable, and KeyInstanceSigner over each Sign entry ──
            var entries = KeyStoreAlgorithmTable.All.Where(spec => spec.KeyType == keyType).ToArray();
            findings.Check("KeyStoreAlgorithmTable", () =>
            {
                entries.Any(spec => spec.Operation == KeyStoreOperation.Sign).Should().Be(row.CanSign, "a Sign entry exactly when the type signs");
                entries.Any(spec => spec.Operation == KeyStoreOperation.KeyAgreement)
                    .Should().Be(row.SharedSecretLength is not null, "a KeyAgreement entry exactly when the type agrees");
            });
            foreach (var spec in entries)
            {
                var entry = $"KeyStoreAlgorithmTable entry '{spec.Algorithm.Value}'";
                findings.Check($"{entry}: CapabilityBoundOf", () =>
                    FluentActions.Invoking(() => CapableInMemoryKeyStore.CapabilityBoundOf(spec.Operation)).Should().NotThrow());

                if (spec.Operation == KeyStoreOperation.Sign)
                {
                    findings.Check($"{entry}: SignatureLengthOf", () =>
                        FluentActions.Invoking(() => KeyStoreAlgorithmTable.SignatureLengthOf(spec)).Should().NotThrow());
                    findings.Check($"{entry}: new KeyInstanceSigner", () =>
                    {
                        info.Should().NotBeNull("GenerateAsync must have succeeded");
                        var capability = capabilities.Find(keyType, KeyStoreOperation.Sign, spec.Algorithm);
                        capability.Should().NotBeNull();
                        var signer = new KeyInstanceSigner(store, info!, capability!);
                        signer.KeyType.Should().Be(keyType);
                        signer.MultibasePublicKey.Should().Be(info!.MultibasePublicKey);
                    });
                }
                else if (spec.Operation == KeyStoreOperation.KeyAgreement)
                {
                    findings.Check($"{entry}: SharedSecretLengthOf", () =>
                        KeyStoreAlgorithmTable.SharedSecretLengthOf(spec).Should().Be(row.SharedSecretLength));
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }
    }

    private static async Task RefusedByEveryDispatcherAsync(KeyType keyType, Findings findings)
    {
        // ── KeyTypeExtensions ──
        findings.Refuses<ArgumentException>("PrivateKeyLength", () => keyType.PrivateKeyLength(), "keyType");
        findings.Refuses<ArgumentException>("IsValidKeyLength", () => keyType.IsValidKeyLength(33), "keyType");
        findings.Refuses<ArgumentException>("IsValidEcPoint (a valid 33-byte point)", () => keyType.IsValidEcPoint(CompressedP256), "keyType");
        findings.Refuses<ArgumentException>("IsValidEcPoint (null)", () => keyType.IsValidEcPoint(null!), "keyType");
        findings.Refuses<ArgumentException>("NormalizeToCompressed", () => keyType.NormalizeToCompressed(UncompressedP256), "keyType");
        findings.Refuses<ArgumentException>("ToUncompressed", () => keyType.ToUncompressed(CompressedP256), "keyType");
        findings.Refuses<ArgumentException>("EcPointValidator.EnsureOnCurve", () => EcPointValidator.EnsureOnCurve(keyType, P256X, P256Y), "keyType");
        findings.Refuses<ArgumentException>("GetMulticodec", () => keyType.GetMulticodec(), "keyType");

        // ── DefaultKeyGenerator ──
        findings.Refuses<ArgumentException>("DefaultKeyGenerator.Generate", () => Generator.Generate(keyType).Dispose(), "keyType");
        findings.Refuses<ArgumentException>("DefaultKeyGenerator.FromPrivateKey", () => Generator.FromPrivateKey(keyType, Key32()).Dispose(), "keyType");
        findings.Refuses<ArgumentException>("DefaultKeyGenerator.FromPublicKey", () => Generator.FromPublicKey(keyType, CompressedP256), "publicKey");

        // ── DefaultCryptoProvider ──
        findings.Refuses<ArgumentException>("DefaultCryptoProvider.Sign", () => Crypto.Sign(keyType, Key32(), Data), "keyType");
        findings.Refuses<ArgumentException>("DefaultCryptoProvider.Sign (format)", () => Crypto.Sign(keyType, Key32(), Data, EcdsaSignatureFormat.Der), "keyType");
        findings.Refuses<ArgumentException>("DefaultCryptoProvider.Verify", () => Crypto.Verify(keyType, Key32(), Data, new byte[64]), "keyType");
        findings.Refuses<ArgumentException>("DefaultCryptoProvider.Verify (format)", () => Crypto.Verify(keyType, Key32(), Data, new byte[64], EcdsaSignatureFormat.Der), "keyType");
        findings.Refuses<ArgumentException>("DefaultCryptoProvider.DeriveSharedSecret", () => Crypto.DeriveSharedSecret(keyType, Key32(), Key32()), "keyType");

        // ── JwkConverter, TransferableKeyMaterial ──
        findings.Refuses<ArgumentException>("JwkConverter.ToPublicJwk", () => JwkConverter.ToPublicJwk(keyType, Key32()), "keyType");
        findings.Refuses<ArgumentException>("TransferableKeyMaterial.FromRawKey", () => TransferableKeyMaterial.FromRawKey(keyType, Key32(), Key32()).Dispose(), "keyType");

        // ── Paths that read the key type from an object: 32-byte non-zero halves (L52), so only the
        // key type is at fault for every one of them ──
        findings.Refuses<ArgumentException>("KeyPair.MultibasePublicKey", () => WithPairOf(keyType, pair => _ = pair.MultibasePublicKey), "keyType");
        findings.Refuses<ArgumentException>("KeyPairSigner.MultibasePublicKey", () => WithPairOf(keyType, pair =>
        {
            using var signer = new KeyPairSigner(pair, Crypto, ownsKeyPair: false);
            _ = signer.MultibasePublicKey;
        }), "keyType");
        findings.Refuses<ArgumentException>("JwkConverter.ToPublicJwk(KeyPair)", () => WithPairOf(keyType, pair => JwkConverter.ToPublicJwk(pair)), "keyType");
        findings.Refuses<ArgumentException>("JwkConverter.ToPrivateJwk(KeyPair)", () => WithPairOf(keyType, pair => JwkConverter.ToPrivateJwk(pair)), "keyType");
        findings.Refuses<ArgumentException>("KeyPair.ToPublicJwk", () => WithPairOf(keyType, pair => pair.ToPublicJwk()), "keyType");
        findings.Refuses<ArgumentException>("KeyPair.ToPrivateJwk", () => WithPairOf(keyType, pair => pair.ToPrivateJwk()), "keyType");
        findings.Refuses<ArgumentException>("TransferableKeyMaterial.FromKeyPair", () => WithPairOf(keyType, pair => TransferableKeyMaterial.FromKeyPair(pair).Dispose()), "keyType");
        findings.Refuses<ArgumentException>("PublicKeyReference.MultibasePublicKey", () =>
            _ = new PublicKeyReference { KeyType = keyType, PublicKey = Key32() }.MultibasePublicKey, "keyType");
        findings.Refuses<ArgumentException>("StoredKeyInfo.MultibasePublicKey", () =>
            _ = StoredKeyInfoOf(keyType).MultibasePublicKey, "keyType");

        // ── Request and capability records ──
        var valid = new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "a", KeyType.Ed25519);
        findings.Refuses<ArgumentException>("new KeyGenerateRequest", () => _ = new KeyGenerateRequest(valid.OperationId, "a", keyType), "KeyType");
        findings.Refuses<ArgumentException>("KeyGenerateRequest with", () => _ = valid with { KeyType = keyType }, "KeyType");
        findings.Refuses<ArgumentException>("new KeyStoreCapability", () => _ = new KeyStoreCapability(keyType, KeyStoreOperation.Generate, null, 1), "KeyType");

        // ── CapableInMemoryKeyStore ──
        using var store = CapableStoreTestSupport.NewStore();
        var capabilities = await store.GetCapabilitiesAsync();
        findings.Check("CapableInMemoryKeyStore advertises neither Generate nor Import", () =>
        {
            capabilities.Find(keyType, KeyStoreOperation.Generate).Should().BeNull();
            capabilities.Find(keyType, KeyStoreOperation.Import).Should().BeNull();
        });
        await findings.CheckAsync("CapableInMemoryKeyStore.GenerateAsync (a request built past its accessor)", async () =>
        {
            var request = CapableStoreTestSupport.GenerateRequestBypassingValidation("dispatch", keyType);
            await FluentActions.Awaiting(() => store.GenerateAsync(request))
                .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("request");
            (await store.ListKeysAsync()).Should().BeEmpty("nothing is stored");
        });

        // ── KeyPairSigner: refused before the provider, which records every call ──
        await findings.CheckAsync("KeyPairSigner.SignAsync", async () =>
        {
            var provider = new HostileCryptoProvider();
            using var pair = new KeyPair { KeyType = keyType, PrivateKey = Key32(), PublicKey = Key32() };
            using var signer = new KeyPairSigner(pair, provider, ownsKeyPair: false);
            await FluentActions.Awaiting(() => signer.SignAsync(Data))
                .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("keyType");
            provider.SignCalls.Should().Be(0, "the key type is refused before the provider is invoked");
        });

        // ── KeyInstanceSigner: a valid info and capability, but for the key type ──
        await findings.CheckAsync("new KeyInstanceSigner", async () =>
        {
            var info = (await store.GenerateAsync(
                new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "ed25519", KeyType.Ed25519))).Info;
            var capability = capabilities.Find(KeyType.Ed25519, KeyStoreOperation.Sign, KeyStoreAlgorithms.Ed25519)!;
            FluentActions.Invoking(() => new KeyInstanceSigner(store, info, capability)).Should().NotThrow("the control");
            FluentActions.Invoking(() => new KeyInstanceSigner(store, info with { KeyType = keyType }, capability))
                .Should().ThrowExactly<ArgumentException>().WithParameterName("info");
        });
    }

    // What every dispatcher does with a member that has no expectation row, for the failure message.
    private static async Task<IReadOnlyList<string>> ObserveEveryDispatcherAsync(KeyType keyType)
    {
        var observed = new List<string>
        {
            Describe("PrivateKeyLength", () => keyType.PrivateKeyLength()),
            Describe("IsValidKeyLength(32)", () => keyType.IsValidKeyLength(32)),
            Describe("IsValidEcPoint(33-byte P-256 point)", () => keyType.IsValidEcPoint(CompressedP256)),
            Describe("NormalizeToCompressed(65-byte P-256 point)", () => keyType.NormalizeToCompressed(UncompressedP256)),
            Describe("ToUncompressed(33-byte P-256 point)", () => keyType.ToUncompressed(CompressedP256)),
            Describe("EcPointValidator.EnsureOnCurve(P-256 coordinates)", () =>
            {
                EcPointValidator.EnsureOnCurve(keyType, P256X, P256Y);
                return "(no exception)";
            }),
            Describe("GetMulticodec", () => keyType.GetMulticodec()),
            Describe("DefaultKeyGenerator.Generate", () =>
            {
                using var pair = Generator.Generate(keyType);
                return $"a pair with a {pair.PublicKey.Length}-byte public key";
            }),
            Describe("DefaultKeyGenerator.FromPrivateKey(32 bytes)", () =>
            {
                using var pair = Generator.FromPrivateKey(keyType, Key32());
                return $"a pair with a {pair.PublicKey.Length}-byte public key";
            }),
            Describe("DefaultKeyGenerator.FromPublicKey(33-byte P-256 point)", () => Generator.FromPublicKey(keyType, CompressedP256).PublicKey),
            Describe("DefaultCryptoProvider.Sign(32-byte key)", () => Crypto.Sign(keyType, Key32(), Data)),
            Describe("DefaultCryptoProvider.Verify(32-byte key)", () => Crypto.Verify(keyType, Key32(), Data, new byte[64])),
            Describe("DefaultCryptoProvider.DeriveSharedSecret(32-byte keys)", () => Crypto.DeriveSharedSecret(keyType, Key32(), Key32())),
            Describe("JwkConverter.ToPublicJwk(32 bytes)", () => JwkConverter.ToPublicJwk(keyType, Key32()).Kty),
            Describe("TransferableKeyMaterial.FromRawKey(32, 32)", () =>
            {
                using var material = TransferableKeyMaterial.FromRawKey(keyType, Key32(), Key32());
                return material.KeyType;
            }),
            DescribeWithPair(keyType, "KeyPair.MultibasePublicKey", pair => pair.MultibasePublicKey),
            DescribeWithPair(keyType, "KeyPairSigner.MultibasePublicKey", pair =>
            {
                using var signer = new KeyPairSigner(pair, Crypto, ownsKeyPair: false);
                return signer.MultibasePublicKey;
            }),
            DescribeWithPair(keyType, "JwkConverter.ToPublicJwk(KeyPair)", pair => JwkConverter.ToPublicJwk(pair).Kty),
            DescribeWithPair(keyType, "JwkConverter.ToPrivateJwk(KeyPair)", pair => JwkConverter.ToPrivateJwk(pair).Kty),
            DescribeWithPair(keyType, "KeyPair.ToPublicJwk", pair => pair.ToPublicJwk().Kty),
            DescribeWithPair(keyType, "KeyPair.ToPrivateJwk", pair => pair.ToPrivateJwk().Kty),
            DescribeWithPair(keyType, "TransferableKeyMaterial.FromKeyPair", pair =>
            {
                using var material = TransferableKeyMaterial.FromKeyPair(pair);
                return material.KeyType;
            }),
            Describe("PublicKeyReference.MultibasePublicKey(32 bytes)", () =>
                new PublicKeyReference { KeyType = keyType, PublicKey = Key32() }.MultibasePublicKey),
            Describe("StoredKeyInfo.MultibasePublicKey(32 bytes)", () => StoredKeyInfoOf(keyType).MultibasePublicKey),
            Describe("new KeyGenerateRequest", () => new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "a", keyType).KeyType),
            Describe("new KeyStoreCapability(Generate)", () => new KeyStoreCapability(keyType, KeyStoreOperation.Generate, null, 1).KeyType),
            Describe("KeyStoreAlgorithmTable entries", () =>
            {
                var entries = KeyStoreAlgorithmTable.All.Where(spec => spec.KeyType == keyType)
                    .Select(spec => $"{spec.Algorithm.Value} ({spec.Operation})").ToArray();
                return entries.Length == 0 ? "(none)" : string.Join(", ", entries);
            }),
        };

        using var store = CapableStoreTestSupport.NewStore();
        var capabilities = await store.GetCapabilitiesAsync();
        observed.Add(Describe("CapableInMemoryKeyStore Find(Generate)", () => capabilities.Find(keyType, KeyStoreOperation.Generate)));
        observed.Add(Describe("CapableInMemoryKeyStore Find(Import)", () => capabilities.Find(keyType, KeyStoreOperation.Import)));
        observed.Add(await DescribeAsync("CapableInMemoryKeyStore.GenerateAsync", async () =>
            (await store.GenerateAsync(new KeyGenerateRequest(CapableStoreTestSupport.NewOperationId(), "probe", keyType))).Info.PublicKey));
        observed.Add(await DescribeAsync("CapableInMemoryKeyStore.ImportAsync(FromKeyPair, 32-byte halves)", async () =>
        {
            using var pair = PairOf(keyType);
            using var material = TransferableKeyMaterial.FromKeyPair(pair);
            return (await store.ImportAsync(
                new KeyImportRequest(CapableStoreTestSupport.NewOperationId(), "probe-import", material))).Info.KeyType;
        }));
        observed.Add(await DescribeAsync("KeyPairSigner.SignAsync(32-byte key)", async () =>
        {
            using var pair = new KeyPair { KeyType = keyType, PrivateKey = Key32(), PublicKey = Key32() };
            using var signer = new KeyPairSigner(pair, Crypto, ownsKeyPair: false);
            return await signer.SignAsync(Data);
        }));
        return observed;
    }

    private static string Describe(string dispatcher, Func<object?> call)
    {
        try
        {
            return $"{dispatcher}: returned {Format(call())}";
        }
        catch (Exception ex)
        {
            return $"{dispatcher}: {Format(ex)}";
        }
    }

    // Over a pair of the key type with 32-byte non-zero halves.
    private static string DescribeWithPair(KeyType keyType, string dispatcher, Func<KeyPair, object?> call) =>
        Describe(dispatcher + "(32-byte halves)", () =>
        {
            using var pair = PairOf(keyType);
            return call(pair);
        });

    private static async Task<string> DescribeAsync(string dispatcher, Func<Task<object?>> call)
    {
        try
        {
            return $"{dispatcher}: returned {Format(await call())}";
        }
        catch (Exception ex)
        {
            return $"{dispatcher}: {Format(ex)}";
        }
    }

    private static string Format(object? value) => value switch
    {
        null => "null",
        byte[] bytes => $"{bytes.Length} bytes",
        _ => value.ToString() ?? "",
    };

    private static string Format(Exception ex) =>
        $"threw {ex.GetType().Name}({(ex as ArgumentException)?.ParamName}): {ex.Message}";

    /// <summary>
    /// Collects every dispatcher's disagreement instead of stopping at the first, so one run
    /// reports them all, each under the dispatcher's name.
    /// </summary>
    private sealed class Findings(KeyType keyType)
    {
        private readonly List<string> _failures = [];

        internal void Check(string dispatcher, Action assertion)
        {
            try
            {
                assertion();
            }
            catch (Exception ex)
            {
                _failures.Add($"{dispatcher}: {ex.Message}");
            }
        }

        internal async Task CheckAsync(string dispatcher, Func<Task> assertion)
        {
            try
            {
                await assertion();
            }
            catch (Exception ex)
            {
                _failures.Add($"{dispatcher}: {ex.Message}");
            }
        }

        internal void Refuses<TException>(string dispatcher, Action call, string paramName)
            where TException : ArgumentException
            => Check(dispatcher, () => FluentActions.Invoking(call).Should().ThrowExactly<TException>().WithParameterName(paramName));

        internal void ThrowIfAny()
        {
            if (_failures.Count == 0)
                return;

            throw new XunitException(
                $"{_failures.Count} dispatcher(s) disagree for KeyType {keyType} ({(int)keyType}):" + Environment.NewLine +
                string.Join(Environment.NewLine, _failures.Select(failure => "  " + failure)));
        }
    }

    // ------------------------------------------------------------------ targeted regressions

    [Theory]
    [MemberData(nameof(OutsideTheEnum))]
    public void IsValidEcPoint_KeyTypeOutsideTheEnum_NullKey_NamesKeyType(KeyType keyType)
    {
        // Controls: a null key is false for an EC type and an ArgumentNullException for Ed25519.
        KeyType.P256.IsValidEcPoint(null!).Should().BeFalse();
        FluentActions.Invoking(() => KeyType.Ed25519.IsValidEcPoint(null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("rawKey");

        // The key type is checked before the key is read, and nothing turns the throw into false.
        FluentActions.Invoking(() => keyType.IsValidEcPoint(null!))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType")
            .WithMessage($"Unsupported key type: {(int)keyType} (Parameter 'keyType')");
    }

    [Theory]
    [MemberData(nameof(OutsideTheEnum))]
    public void NormalizeToCompressed_KeyTypeOutsideTheEnum_NullKey_NamesPublicKey(KeyType keyType)
    {
        // The null check stays first, as for every member.
        FluentActions.Invoking(() => keyType.NormalizeToCompressed(null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("publicKey");
    }

    // Inputs a member of the enum takes without throwing, each with that member and the length it
    // returns. Besides the uncompressed lengths of the three NIST curves (the 65-byte one is in the
    // enumeration theory), lengths no member compresses, so a length gate in front of the key-type
    // check would return them as given. Two 32-byte fills, all zero and varied non-zero (L30).
    private static readonly (string Name, Func<byte[]> Make, KeyType Member, int MemberReturns)[] NormalizeInputs =
    [
        ("33-byte compressed P-256 point", () => CompressedP256, KeyType.P256, 33),
        ("empty", () => [], KeyType.P256, 0),
        ("[0x00]", () => [0x00], KeyType.P256, 1),
        ("32 zero bytes", () => new byte[32], KeyType.P256, 32),
        ("32 varied non-zero bytes", Key32, KeyType.P256, 32),
        ("97-byte uncompressed P-384 point", () => UncompressedPointOf(KeyType.P384), KeyType.P384, 49),
        ("133-byte uncompressed P-521 point", () => UncompressedPointOf(KeyType.P521), KeyType.P521, 67),
    ];

    private static byte[] UncompressedPointOf(KeyType keyType)
    {
        using var pair = Generator.Generate(keyType);
        return keyType.ToUncompressed(pair.PublicKey);
    }

    public static TheoryData<KeyType, string> OutsideTheEnumWithNormalizeInputs()
    {
        var data = new TheoryData<KeyType, string>();
        foreach (var keyType in OutsideTheEnumValues())
            foreach (var input in NormalizeInputs)
                data.Add(keyType, input.Name);
        return data;
    }

    [Theory]
    [MemberData(nameof(OutsideTheEnumWithNormalizeInputs))]
    public void NormalizeToCompressed_KeyTypeOutsideTheEnum_NamesKeyType_WhateverTheKeyLength(KeyType keyType, string inputName)
    {
        var (_, make, member, memberReturns) = NormalizeInputs.Single(input => input.Name == inputName);
        var input = make();

        // Control: a member answers for the input, so only the key type is at fault.
        member.NormalizeToCompressed(input).Should().HaveCount(memberReturns);

        // The key type is checked whatever the length: nothing returns the input as given before it.
        FluentActions.Invoking(() => keyType.NormalizeToCompressed(input))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
    }

    [Theory]
    [MemberData(nameof(OutsideTheEnum))]
    public void ToUncompressed_KeyTypeOutsideTheEnum_NullKey_NamesPublicKey(KeyType keyType)
    {
        // The null check stays first, as for every member and as the XML doc says.
        FluentActions.Invoking(() => keyType.ToUncompressed(null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("publicKey");
    }

    [Theory]
    [MemberData(nameof(OutsideTheEnum))]
    public void ToUncompressed_KeyTypeOutsideTheEnum_NamesKeyType_WithTheUnsupportedKeyTypeMessage(KeyType keyType)
    {
        // A valid compressed P-256 point, so only the key type is at fault.
        KeyType.P256.ToUncompressed(CompressedP256).Should().HaveCount(65);

        FluentActions.Invoking(() => keyType.ToUncompressed(CompressedP256))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType")
            .Which.Message.Should().Be($"Unsupported key type: {(int)keyType} (Parameter 'keyType')");

        // Control: a member with no SEC1 point keeps the message it always had.
        FluentActions.Invoking(() => KeyType.Ed25519.ToUncompressed(Key32()))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType")
            .Which.Message.Should().Be("Key type Ed25519 has no SEC1 point encoding to decompress. (Parameter 'keyType')");
    }

    [Theory]
    [MemberData(nameof(OutsideTheEnum))]
    public void FromPublicKey_KeyTypeOutsideTheEnum_NamesPublicKey_WithTheMessageItAlwaysHad(KeyType keyType)
    {
        // A valid compressed P-256 point, so only the key type is at fault. FR-6 names publicKey
        // for an undefined key type; the message is the length message the method has always given.
        CompressedP256[0].Should().Be(0x02);
        KeyType.P256.IsValidEcPoint(CompressedP256).Should().BeTrue();

        FluentActions.Invoking(() => Generator.FromPublicKey(keyType, CompressedP256))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKey")
            .Which.Message.Should().Be(
                $"Invalid {(int)keyType} public key length: 33 bytes. The key model stores the canonical encoding " +
                "(compressed SEC1 point for EC types); convert an uncompressed EC point with " +
                "KeyTypeExtensions.NormalizeToCompressed first. (Parameter 'publicKey')");
    }

    public static TheoryData<KeyType, int> OutsideTheEnumWithPrivateKeyLengths()
    {
        var data = new TheoryData<KeyType, int>();
        foreach (var keyType in OutsideTheEnumValues())
        {
            data.Add(keyType, 32);
            data.Add(keyType, 1);
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(OutsideTheEnumWithPrivateKeyLengths))]
    public async Task KeyPairSigner_KeyTypeOutsideTheEnum_IsRefusedBeforeTheProvider_WhateverTheKeyLength(
        KeyType keyType, int privateKeyLength)
    {
        // Before #78 a 32-byte key reached the provider, because PrivateKeyLength answered 32 for a
        // value outside the enum; a 1-byte key was refused by the length check. Both now get the
        // same exception, and the provider, which records its calls, is never invoked.
        var provider = new HostileCryptoProvider();
        var privateKey = Enumerable.Range(1, privateKeyLength).Select(i => (byte)i).ToArray();
        using var pair = new KeyPair { KeyType = keyType, PrivateKey = privateKey, PublicKey = Key32() };
        using var signer = new KeyPairSigner(pair, provider, ownsKeyPair: false);

        var thrown = (await FluentActions.Awaiting(() => signer.SignAsync(Data))
            .Should().ThrowExactlyAsync<ArgumentException>()).Which;

        thrown.ParamName.Should().Be("keyType");
        thrown.Message.Should().Be($"Unsupported key type for signing: {(int)keyType} (Parameter 'keyType')");
        provider.SignCalls.Should().Be(0);
    }

    [Fact]
    public async Task KeyPairSigner_X25519_A32ByteKeyStillReachesTheProvider()
    {
        // The class remarks' other half: a member that cannot sign, with a key of the right length,
        // is refused by the provider, not before it.
        var provider = new HostileCryptoProvider();
        using var pair = Generator.Generate(KeyType.X25519);
        using var signer = new KeyPairSigner(pair, provider, ownsKeyPair: false);

        await FluentActions.Awaiting(() => signer.SignAsync(Data))
            .Should().ThrowExactlyAsync<ArgumentException>().WithParameterName("keyType");
        provider.SignCalls.Should().Be(1);
    }

    [Fact]
    public void SharedSecretLengthOf_ASpecThatIsNotAKeyAgreementEntry_IsOutOfRange()
    {
        var unknown = new KeyStoreAlgorithmSpec(
            new KeyStoreAlgorithmId("ecdh-unknown"), KeyType.X25519, KeyStoreOperation.KeyAgreement, EcdsaSignatureFormat.Der);
        var signEntry = KeyStoreAlgorithmTable.All.Single(spec => spec.Algorithm == KeyStoreAlgorithms.Ed25519);

        FluentActions.Invoking(() => KeyStoreAlgorithmTable.SharedSecretLengthOf(unknown))
            .Should().ThrowExactly<ArgumentOutOfRangeException>().WithParameterName("spec");
        FluentActions.Invoking(() => KeyStoreAlgorithmTable.SharedSecretLengthOf(signEntry))
            .Should().ThrowExactly<ArgumentOutOfRangeException>().WithParameterName("spec");

        // Control: every KeyAgreement entry has its curve's length.
        KeyStoreAlgorithmTable.All
            .Where(spec => spec.Operation == KeyStoreOperation.KeyAgreement)
            .ToDictionary(spec => spec.Algorithm.Value, KeyStoreAlgorithmTable.SharedSecretLengthOf)
            .Should().Equal(new Dictionary<string, int>
            {
                ["ecdh-x25519"] = 32, ["ecdh-p256"] = 32, ["ecdh-p384"] = 48, ["ecdh-p521"] = 66,
            });
    }

    [Theory]
    [InlineData(KeyStoreOperation.Generate)]
    [InlineData(KeyStoreOperation.Import)]
    [InlineData(KeyStoreOperation.SignDigest)]
    [InlineData((KeyStoreOperation)99)]
    public void CapabilityBoundOf_AnOperationThatSelectsNoAlgorithm_IsOutOfRange(KeyStoreOperation operation)
    {
        FluentActions.Invoking(() => CapableInMemoryKeyStore.CapabilityBoundOf(operation))
            .Should().ThrowExactly<ArgumentOutOfRangeException>().WithParameterName("operation");
    }

    [Fact]
    public async Task CapabilityBoundOf_TheAlgorithmSelectingOperations_AreTheBoundsTheStoreAdvertises()
    {
        CapableInMemoryKeyStore.CapabilityBoundOf(KeyStoreOperation.Sign).Should().Be(CapableInMemoryKeyStore.MaxSignInputBytes);
        CapableInMemoryKeyStore.CapabilityBoundOf(KeyStoreOperation.KeyAgreement).Should().Be(CapableInMemoryKeyStore.MaxAgreementInputBytes);
        CapableInMemoryKeyStore.CapabilityBoundOf(KeyStoreOperation.BbsSign).Should().Be(CapableInMemoryKeyStore.MaxBbsInputBytes);
        CapableInMemoryKeyStore.CapabilityBoundOf(KeyStoreOperation.BbsBlindSign).Should().Be(CapableInMemoryKeyStore.MaxBbsInputBytes);
        CapableInMemoryKeyStore.CapabilityBoundOf(KeyStoreOperation.BbsPseudonymSign).Should().Be(CapableInMemoryKeyStore.MaxBbsInputBytes);

        using var store = CapableStoreTestSupport.NewStore();
        var capabilities = (await store.GetCapabilitiesAsync()).Capabilities;
        foreach (var capability in capabilities.Where(c => c.Algorithm is not null))
            capability.MaxInputBytes.Should().Be(CapableInMemoryKeyStore.CapabilityBoundOf(capability.Operation), capability.ToString());
    }

    // ------------------------------------------------------------------ request records validate their enums

    [Theory]
    [MemberData(nameof(OutsideTheEnum))]
    public void KeyGenerateRequest_RefusesAKeyTypeOutsideTheEnum_OnEveryPath(KeyType keyType)
    {
        var operationId = CapableStoreTestSupport.NewOperationId();
        var source = new KeyGenerateRequest(operationId, "a", KeyType.P256);

        Refused(() => new KeyGenerateRequest(operationId, "a", keyType));
        Refused(() => new KeyGenerateRequest(operationId, "a", KeyType.P256) { KeyType = keyType });
        Refused(() => source with { KeyType = keyType });
        Refused(() => source with { Alias = "b", KeyType = keyType });
        Refused(() => (source with { Alias = "b" }) with { KeyType = keyType });

        // A refused with leaves the source as it was.
        source.KeyType.Should().Be(KeyType.P256);
        source.Should().Be(new KeyGenerateRequest(operationId, "a", KeyType.P256));

        void Refused(Func<KeyGenerateRequest> build) =>
            FluentActions.Invoking(build).Should().ThrowExactly<ArgumentException>().WithParameterName("KeyType")
                .Which.Message.Should().Be($"Key type {(int)keyType} is not a defined KeyType. (Parameter 'KeyType')");
    }

    [Theory]
    [MemberData(nameof(EveryMember))]
    public void KeyGenerateRequest_AMember_RoundTripsThroughDeconstructionAndEquality(KeyType keyType)
    {
        var operationId = CapableStoreTestSupport.NewOperationId();
        var request = new KeyGenerateRequest(operationId, "a", keyType);

        var (deconstructedId, alias, deconstructedType) = request;
        deconstructedId.Should().Be(operationId);
        alias.Should().Be("a");
        deconstructedType.Should().Be(keyType);

        var rebuilt = new KeyGenerateRequest(deconstructedId, alias, deconstructedType);
        rebuilt.Should().Be(request);
        rebuilt.GetHashCode().Should().Be(request.GetHashCode());
        (request with { KeyType = keyType }).Should().Be(request);
        new KeyGenerateRequest(operationId, "a", KeyType.Ed25519) { KeyType = keyType }.Should().Be(request);

        var other = keyType == KeyType.Ed25519 ? KeyType.X25519 : KeyType.Ed25519;
        var changed = request with { KeyType = other };
        changed.KeyType.Should().Be(other);
        changed.Should().NotBe(request, "the key type takes part in equality");
        request.ToString().Should().StartWith("KeyGenerateRequest { OperationId = ")
            .And.EndWith($", Alias = a, KeyType = {keyType} }}");
    }

    public static TheoryData<BbsPseudonymProfile> ProfilesOutsideTheEnum()
    {
        var largest = Enum.GetValues<BbsPseudonymProfile>().Max(profile => (byte)profile);
        BbsPseudonymProfile[] values = [(BbsPseudonymProfile)(largest + 1), (BbsPseudonymProfile)99, (BbsPseudonymProfile)byte.MaxValue];
        values.Should().OnlyContain(value => !Enum.IsDefined(value));
        return new(values);
    }

    // Shared arrays: a ReadOnlyMemory<byte> field compares by array identity, so two requests are
    // equal only when they hold the same arrays.
    private static readonly byte[] PseudonymHeader = "header"u8.ToArray();
    private static readonly byte[] PseudonymCommitment = new byte[144];
    private static readonly byte[] PseudonymEntropy = new byte[32];
    private static readonly IReadOnlyList<ReadOnlyMemory<byte>> PseudonymMessages = [];

    private static KeyBbsPseudonymSignRequest PseudonymRequest(BbsPseudonymProfile profile) =>
        new("issuer", new KeyInstanceId("instance"), KeyStoreAlgorithms.BbsPseudonymBls12381Sha256, PseudonymMessages,
            PseudonymHeader, profile, PseudonymCommitment, PseudonymEntropy);

    [Theory]
    [MemberData(nameof(ProfilesOutsideTheEnum))]
    public void KeyBbsPseudonymSignRequest_RefusesAProfileOutsideTheEnum_OnEveryPath(BbsPseudonymProfile profile)
    {
        var source = PseudonymRequest(BbsPseudonymProfile.Pseudonym);

        Refused(() => PseudonymRequest(profile));
        Refused(() => PseudonymRequest(BbsPseudonymProfile.Pseudonym) with { Profile = profile });
        Refused(() => new KeyBbsPseudonymSignRequest("issuer", new KeyInstanceId("instance"),
            KeyStoreAlgorithms.BbsPseudonymBls12381Sha256, PseudonymMessages, PseudonymHeader,
            BbsPseudonymProfile.Pseudonym, PseudonymCommitment, PseudonymEntropy) { Profile = profile });
        Refused(() => source with { Profile = profile });
        Refused(() => source with { Alias = "other", Profile = profile });
        Refused(() => (source with { Alias = "other" }) with { Profile = profile });

        // A refused with leaves the source as it was.
        source.Profile.Should().Be(BbsPseudonymProfile.Pseudonym);
        source.Should().Be(PseudonymRequest(BbsPseudonymProfile.Pseudonym));

        void Refused(Func<KeyBbsPseudonymSignRequest> build) =>
            FluentActions.Invoking(build).Should().ThrowExactly<ArgumentException>().WithParameterName("Profile")
                .Which.Message.Should().Be($"Profile {(int)profile} is not a defined BbsPseudonymProfile. (Parameter 'Profile')");
    }

    [Theory]
    [InlineData(BbsPseudonymProfile.Pseudonym)]
    [InlineData(BbsPseudonymProfile.HolderBindingPseudonym)]
    public void KeyBbsPseudonymSignRequest_AMember_RoundTripsThroughDeconstructionAndEquality(BbsPseudonymProfile profile)
    {
        var request = PseudonymRequest(profile);

        var (alias, instanceId, algorithm, deconstructedMessages, header, deconstructedProfile, commitment, entropy) = request;
        deconstructedProfile.Should().Be(profile);

        var rebuilt = new KeyBbsPseudonymSignRequest(
            alias, instanceId, algorithm, deconstructedMessages, header, deconstructedProfile, commitment, entropy);
        rebuilt.Should().Be(request);
        rebuilt.GetHashCode().Should().Be(request.GetHashCode());
        (request with { Profile = profile }).Should().Be(request);

        var other = profile == BbsPseudonymProfile.Pseudonym ? BbsPseudonymProfile.HolderBindingPseudonym : BbsPseudonymProfile.Pseudonym;
        var changed = request with { Profile = other };
        changed.Profile.Should().Be(other);
        changed.Should().NotBe(request, "the profile takes part in equality");

        // In its positional place, between Header and CommitmentWithProof. The whole text is pinned
        // by KeyBbsPseudonymSignRequest_ToStringAndJson_KeepThePositionalMemberOrder.
        request.ToString().Should().Contain(
            $", Header = System.ReadOnlyMemory<Byte>[6], Profile = {profile}, CommitmentWithProof = System.ReadOnlyMemory<Byte>[144], ");
    }

    // ------------------------------------------------------------------ request records keep their member order

    // Declaring a positional member in a record's body (Profile, KeyType, so that its init accessor
    // validates) places it after the compiler's synthesized members unless every member after it is
    // declared there too. ToString, equality, reflection and serializers all follow that order. The
    // expected strings are what 12a6535, before #78 declared either member in a body, produces for
    // these inputs.

    // Fixed inputs, so the text is deterministic, and shared arrays, so a request rebuilt over them
    // equals the original.
    private static readonly ReadOnlyMemory<byte>[] PinnedMessages = ["m1"u8.ToArray(), "m2"u8.ToArray()];
    private static readonly byte[] PinnedHeader = "hdr"u8.ToArray();
    private static readonly byte[] PinnedCommitment = [0x01, 0x02, 0x03];
    private static readonly byte[] PinnedEntropy = [0xFE, 0xFF];

    private static KeyBbsPseudonymSignRequest PinnedPseudonymRequest(BbsPseudonymProfile profile) =>
        new("issuer", new KeyInstanceId("instance"), KeyStoreAlgorithms.BbsPseudonymBls12381Sha256, PinnedMessages,
            PinnedHeader, profile, PinnedCommitment, PinnedEntropy);

    private static IEnumerable<string> PositionalParameterNames<T>() =>
        typeof(T).GetConstructors().Single().GetParameters().Select(parameter => parameter.Name!);

    [Theory]
    [InlineData(BbsPseudonymProfile.Pseudonym,
        "KeyBbsPseudonymSignRequest { Alias = issuer, InstanceId = instance, Algorithm = bbs-nym-bls12381-sha256-draft05, Messages = System.ReadOnlyMemory`1[System.Byte][], Header = System.ReadOnlyMemory<Byte>[3], Profile = Pseudonym, CommitmentWithProof = System.ReadOnlyMemory<Byte>[3], IssuerEntropy = System.ReadOnlyMemory<Byte>[2] }",
        """{"Alias":"issuer","InstanceId":{"Value":"instance"},"Algorithm":{"Value":"bbs-nym-bls12381-sha256-draft05"},"Messages":["bTE=","bTI="],"Header":"aGRy","Profile":0,"CommitmentWithProof":"AQID","IssuerEntropy":"/v8="}""")]
    [InlineData(BbsPseudonymProfile.HolderBindingPseudonym,
        "KeyBbsPseudonymSignRequest { Alias = issuer, InstanceId = instance, Algorithm = bbs-nym-bls12381-sha256-draft05, Messages = System.ReadOnlyMemory`1[System.Byte][], Header = System.ReadOnlyMemory<Byte>[3], Profile = HolderBindingPseudonym, CommitmentWithProof = System.ReadOnlyMemory<Byte>[3], IssuerEntropy = System.ReadOnlyMemory<Byte>[2] }",
        """{"Alias":"issuer","InstanceId":{"Value":"instance"},"Algorithm":{"Value":"bbs-nym-bls12381-sha256-draft05"},"Messages":["bTE=","bTI="],"Header":"aGRy","Profile":1,"CommitmentWithProof":"AQID","IssuerEntropy":"/v8="}""")]
    public void KeyBbsPseudonymSignRequest_ToStringAndJson_KeepThePositionalMemberOrder(
        BbsPseudonymProfile profile, string expectedText, string expectedJson)
    {
        var request = PinnedPseudonymRequest(profile);

        request.ToString().Should().Be(expectedText);
        JsonSerializer.Serialize(request).Should().Be(expectedJson);
        typeof(KeyBbsPseudonymSignRequest).GetProperties().Select(property => property.Name)
            .Should().Equal(PositionalParameterNames<KeyBbsPseudonymSignRequest>());

        // Deserialized through the constructor, so the profile passes its accessor.
        var restored = JsonSerializer.Deserialize<KeyBbsPseudonymSignRequest>(expectedJson)!;
        restored.Alias.Should().Be("issuer");
        restored.InstanceId.Should().Be(new KeyInstanceId("instance"));
        restored.Algorithm.Should().Be(KeyStoreAlgorithms.BbsPseudonymBls12381Sha256);
        restored.Messages.Select(message => message.ToArray()).Should().BeEquivalentTo(
            PinnedMessages.Select(message => message.ToArray()), options => options.WithStrictOrdering());
        restored.Header.ToArray().Should().Equal(PinnedHeader);
        restored.Profile.Should().Be(profile);
        restored.CommitmentWithProof.ToArray().Should().Equal(PinnedCommitment);
        restored.IssuerEntropy.ToArray().Should().Equal(PinnedEntropy);
        JsonSerializer.Serialize(restored).Should().Be(expectedJson);

        // Rebuilt over the original arrays, it equals the original: equality sees every field.
        (restored with
        {
            Messages = PinnedMessages, Header = PinnedHeader, CommitmentWithProof = PinnedCommitment, IssuerEntropy = PinnedEntropy,
        }).Should().Be(request);
    }

    [Fact]
    public void KeyGenerateRequest_ToStringAndJson_KeepThePositionalMemberOrder()
    {
        var request = new KeyGenerateRequest(new KeyOperationId("op-78"), "alias", KeyType.P256);

        request.ToString().Should().Be("KeyGenerateRequest { OperationId = op-78, Alias = alias, KeyType = P256 }");
        JsonSerializer.Serialize(request).Should().Be("""{"OperationId":{"Value":"op-78"},"Alias":"alias","KeyType":2}""");
        typeof(KeyGenerateRequest).GetProperties().Select(property => property.Name)
            .Should().Equal(PositionalParameterNames<KeyGenerateRequest>());

        var restored = JsonSerializer.Deserialize<KeyGenerateRequest>(JsonSerializer.Serialize(request));
        restored.Should().Be(request);
    }

    // ------------------------------------------------------------------ deserializing a value outside the enum

    // System.Text.Json builds both records through their constructor, so a value outside the enum in
    // the JSON throws the record's ArgumentException from Deserialize, not a JsonException. Each JSON
    // is a valid request's, serialized with the default options, with only the enum value replaced,
    // so every other member is valid (L52).

    [Theory]
    [MemberData(nameof(OutsideTheEnum))]
    public void KeyGenerateRequest_DeserializingAKeyTypeOutsideTheEnum_ThrowsTheRecordsArgumentException(KeyType keyType)
    {
        var request = new KeyGenerateRequest(new KeyOperationId("op-78"), "alias", KeyType.P256);
        var json = JsonSerializer.Serialize(request);

        // Controls: the JSON as serialized, and with the key type replaced by another member.
        JsonSerializer.Deserialize<KeyGenerateRequest>(json).Should().Be(request);
        JsonSerializer.Deserialize<KeyGenerateRequest>(WithKeyType((int)KeyType.Ed25519))
            .Should().Be(request with { KeyType = KeyType.Ed25519 });

        var thrown = FluentActions.Invoking(() => JsonSerializer.Deserialize<KeyGenerateRequest>(WithKeyType((int)keyType)))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("KeyType").Which;
        thrown.Message.Should().Be($"Key type {(int)keyType} is not a defined KeyType. (Parameter 'KeyType')");
        thrown.InnerException.Should().BeNull("the record's exception reaches the caller unwrapped");

        // Each number is written as its JSON token, not in the current culture: under sv-SE −1 formats
        // with U+2212 MINUS SIGN, which is not JSON, and Deserialize would throw before the record runs.
        string WithKeyType(int value) => Replaced(
            json, $"\"KeyType\":{JsonSerializer.Serialize((int)KeyType.P256)}}}", $"\"KeyType\":{JsonSerializer.Serialize(value)}}}");
    }

    [Theory]
    [MemberData(nameof(ProfilesOutsideTheEnum))]
    public void KeyBbsPseudonymSignRequest_DeserializingAProfileOutsideTheEnum_ThrowsTheRecordsArgumentException(BbsPseudonymProfile profile)
    {
        var json = JsonSerializer.Serialize(PinnedPseudonymRequest(BbsPseudonymProfile.Pseudonym));

        // Controls: the JSON as serialized, and with the profile replaced by the other member. Rebuilt
        // over the original arrays, each equals the request it was serialized from or replaced into.
        foreach (var (member, controlJson) in new[]
                 {
                     (BbsPseudonymProfile.Pseudonym, json),
                     (BbsPseudonymProfile.HolderBindingPseudonym, WithProfile((int)BbsPseudonymProfile.HolderBindingPseudonym)),
                 })
        {
            var restored = JsonSerializer.Deserialize<KeyBbsPseudonymSignRequest>(controlJson)!;
            (restored with
            {
                Messages = PinnedMessages, Header = PinnedHeader, CommitmentWithProof = PinnedCommitment, IssuerEntropy = PinnedEntropy,
            }).Should().Be(PinnedPseudonymRequest(member));
        }

        var thrown = FluentActions.Invoking(() => JsonSerializer.Deserialize<KeyBbsPseudonymSignRequest>(WithProfile((int)profile)))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("Profile").Which;
        thrown.Message.Should().Be($"Profile {(int)profile} is not a defined BbsPseudonymProfile. (Parameter 'Profile')");
        thrown.InnerException.Should().BeNull("the record's exception reaches the caller unwrapped");

        // Each number is written as its JSON token, not in the current culture (see WithKeyType).
        string WithProfile(int value) => Replaced(
            json, $"\"Profile\":{JsonSerializer.Serialize((int)BbsPseudonymProfile.Pseudonym)},", $"\"Profile\":{JsonSerializer.Serialize(value)},");
    }

    // The JSON with its one occurrence of a member replaced.
    private static string Replaced(string json, string member, string replacement)
    {
        json.Split(member).Should().HaveCount(2, $"precondition: {member} occurs once in {json}");
        return json.Replace(member, replacement);
    }
}
