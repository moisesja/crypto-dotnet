using System.Numerics;
using FluentAssertions;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Pins the test-only <see cref="BbsProofForger"/> (issue #51) to draft-irtf-cfrg-bbs-signatures-10
/// published bytes (BLS12-381-SHA-256, §8.4), and checks that the proofs and signatures it forges
/// satisfy the draft's verification equations once the identity checks are left out.
/// </summary>
/// <remarks>
/// These run without the native library (no <c>NativeFFI</c> trait), on every CI leg. They are what
/// keeps <see cref="BbsIdentityForgeryTests"/> from passing vacuously: a forger that is wrong
/// produces proofs any verifier rejects, and those tests would then stay green against a verifier
/// that accepts the identity. The values below are transcribed from the draft-10 text and match the
/// CFRG fixture files the draft is generated from.
/// </remarks>
public class BbsForgerDraft10PinTests
{
    // draft-10 §8.4.3 Message Generators: create_generators(11, api_id) = (Q_1, H_1, ..., H_10).
    private static readonly string[] Section843Generators =
    [
        "a9ec65b70a7fbe40c874c9eb041c2cb0a7af36ccec1bea48fa2ba4c2eb67ef7f9ecb17ed27d38d27cdeddff44c8137be",
        "98cd5313283aaf5db1b3ba8611fe6070d19e605de4078c38df36019fbaad0bd28dd090fd24ed27f7f4d22d5ff5dea7d4",
        "a31fbe20c5c135bcaa8d9fc4e4ac665cc6db0226f35e737507e803044093f37697a9d452490a970eea6f9ad6c3dcaa3a",
        "b479263445f4d2108965a9086f9d1fdc8cde77d14a91c856769521ad3344754cc5ce90d9bc4c696dffbc9ef1d6ad1b62",
        "ac0401766d2128d4791d922557c7b4d1ae9a9b508ce266575244a8d6f32110d7b0b7557b77604869633bb49afbe20035",
        "b95d2898370ebc542857746a316ce32fa5151c31f9b57915e308ee9d1de7db69127d919e984ea0747f5223821b596335",
        "8f19359ae6ee508157492c06765b7df09e2e5ad591115742f2de9c08572bb2845cbf03fd7e23b7f031ed9c7564e52f39",
        "abc914abe2926324b2c848e8a411a2b6df18cbe7758db8644145fefb0bf0a2d558a8c9946bd35e00c69d167aadf304c1",
        "80755b3eb0dd4249cbefd20f177cee88e0761c066b71794825c9997b551f24051c352567ba6c01e57ac75dff763eaa17",
        "82701eb98070728e1769525e73abff1783cedc364adb20c05c897a62f2ab2927f86f118dcb7819a7b218d8f3fee4bd7f",
        "a1f229540474f4d6f1134761b92b788128c7ac8dc9b0c52d59493132679673032ac7db3fb3d79b46b13c1c41ee495bca",
    ];

    // draft-10 §8.2 messages, as listed in §8.4.5.3 (m_1 ... m_10).
    private static readonly string[] Section82Messages =
    [
        "9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02",
        "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80",
        "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73",
        "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c",
        "496694774c5604ab1b2544eababcf0f53278ff50",
        "515ae153e22aae04ad16f759e07237b4",
        "d183ddc6e2665aa4e2f088af",
        "ac55fb33a75909ed",
        "96012096",
        "",
    ];

    // draft-10 §8.4.2 Map Messages to Scalars: msg_scalar_1 and msg_scalar_2.
    private const string Section842Scalar1 = "1cb5bb86114b34dc438a911617655a1db595abafac92f47c5001799cf624b430";
    private const string Section842Scalar2 = "154249d503c093ac2df516d4bb88b510d54fd97e8d7121aede420a25d9521952";

    // draft-10 §8.4.5.3 Valid Multi-Message, Some Messages Disclosed Proof.
    internal const string Section8453PublicKey =
        "a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c";
    private const string Section8453Header = "11223344556677889900aabbccddeeff";
    private const string Section8453PresentationHeader = "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501";
    private static readonly int[] Section8453RevealedIndexes = [0, 2, 4, 6];
    private const string Section8453T1 = "84719c2b5bb275ee74913dbf95fb9054f690c8e4035f1259e184e9024544bc4bbea9c244e7897f9db7c82b7b14b27d28";
    private const string Section8453T2 = "8f5f191c956aefd5c960e57d2dfbab6761eb0ebc5efdba1aca1403dcc19e05296b16c9feb7636cb4ef2a360c5a148483";
    private const string Section8453Domain = "6272832582a0ac96e6fe53e879422f24c51680b25fbf17bad22a35ea93ce5b47";
    private const string Section8453Proof =
        "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc4151" +
        "99462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f" +
        "897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac48135" +
        "6918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5" +
        "b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e45" +
        "3b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f43341744147827" +
        "6ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a786" +
        "2b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e" +
        "160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870" +
        "341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a";

    private static byte[] Hex(string hex) => Convert.FromHexString(hex);

    [Fact]
    public void CreateGenerators_MatchesDraft10Section843()
    {
        var generators = BbsProofForger.CreateGenerators(11);

        generators.Select(Convert.ToHexString).Should().Equal(
            Section843Generators.Select(h => h.ToUpperInvariant()),
            "create_generators(11) must reproduce draft-10 §8.4.3 Q_1, H_1, ..., H_10");
    }

    [Fact]
    public void MapToScalar_MatchesDraft10Section842()
    {
        Convert.ToHexString(BbsProofForger.Scalar(BbsProofForger.MapToScalar(Hex(Section82Messages[0]))))
            .Should().BeEquivalentTo(Section842Scalar1, "draft-10 §8.4.2 msg_scalar_1");
        Convert.ToHexString(BbsProofForger.Scalar(BbsProofForger.MapToScalar(Hex(Section82Messages[1]))))
            .Should().BeEquivalentTo(Section842Scalar2, "draft-10 §8.4.2 msg_scalar_2");
    }

    [Fact]
    public void Domain_MatchesDraft10Section8453()
    {
        var generators = BbsProofForger.CreateGenerators(Section82Messages.Length + 1);

        var domain = BbsProofForger.Domain(
            Hex(Section8453PublicKey), generators[0], generators.Skip(1).ToList(), Hex(Section8453Header));

        Convert.ToHexString(BbsProofForger.Scalar(domain)).Should().BeEquivalentTo(Section8453Domain,
            "calculate_domain must reproduce the domain of draft-10 §8.4.5.3");
    }

    [Fact]
    public void Challenge_RecomputedFromThePublishedTrace_MatchesTheDraft10Section8453Proof()
    {
        var proof = Hex(Section8453Proof);
        var disclosed = Section8453RevealedIndexes
            .Select(i => (i, BbsProofForger.MapToScalar(Hex(Section82Messages[i]))))
            .ToList();

        var challenge = BbsProofForger.Challenge(
            disclosed, proof[..48], proof[48..96], proof[96..144],
            Hex(Section8453T1), Hex(Section8453T2), BbsProofForger.ScalarFrom(Hex(Section8453Domain)),
            Hex(Section8453PresentationHeader));

        BbsProofForger.Scalar(challenge).Should().Equal(proof[^32..],
            "ProofChallengeCalculate over the published Abar, Bbar, D, T1, T2 and domain must give the " +
            "challenge the published proof ends with (draft-10 §8.4.5.3)");
    }

    public static TheoryData<int, int[], bool> ForgeryShapes => new()
    {
        { 3, [0, 2], true },
        { 1, [0], true },
        { 0, [], true },
        { 5, [], true },
        { 10, [3, 7], true },
        { 4, [1], false },
    };

    internal static Dictionary<int, byte[]> AttackerChosen(int[] revealed) =>
        revealed.ToDictionary(i => i, i => System.Text.Encoding.UTF8.GetBytes($"attacker-chosen claim {i}"));

    // The non-vacuity half of the issue #51 regression: what BbsIdentityForgeryTests hands the
    // provider is a real forgery, accepted by the draft-10 equations once the identity check is
    // left out — on every run, not only when the fix is reverted.
    [Theory]
    [MemberData(nameof(ForgeryShapes))]
    public void ForgedProof_SatisfiesTheDraft10VerificationEquations_WithoutTheIdentityCheck(
        int messageCount, int[] revealed, bool withHeaders)
    {
        var publicKey = Hex(Section8453PublicKey);
        var disclosed = AttackerChosen(revealed);
        var header = withHeaders ? "issuer header"u8.ToArray() : [];
        var presentationHeader = withHeaders ? "verifier nonce"u8.ToArray() : [];

        var proof = BbsProofForger.ForgeProof(publicKey, messageCount, disclosed, header, presentationHeader);

        proof.Length.Should().Be(272 + 32 * (messageCount - revealed.Length));
        proof[..48].Should().Equal(BbsProofForger.IdentityG1(), "Abar is the identity");
        proof[48..96].Should().Equal(BbsProofForger.IdentityG1(), "Bbar is the identity");
        BbsProofForger.SatisfiesVerificationEquations(publicKey, proof, disclosed, header, presentationHeader)
            .Should().BeTrue("the forged challenge must equal the one a verifier recomputes");
    }

    // The reference check must be able to say no, or the test above proves nothing.
    [Fact]
    public void ReferenceCheck_RejectsAForgedProofForOtherMessagesOrAnotherPresentationHeaderOrAnAlteredScalar()
    {
        var publicKey = Hex(Section8453PublicKey);
        var disclosed = AttackerChosen([0, 2]);
        var header = "issuer header"u8.ToArray();
        var ph = "verifier nonce"u8.ToArray();
        var proof = BbsProofForger.ForgeProof(publicKey, 3, disclosed, header, ph);

        var otherMessage = new Dictionary<int, byte[]>(disclosed) { [2] = "something else"u8.ToArray() };
        BbsProofForger.SatisfiesVerificationEquations(publicKey, proof, otherMessage, header, ph).Should().BeFalse();
        BbsProofForger.SatisfiesVerificationEquations(publicKey, proof, disclosed, header, "other"u8.ToArray()).Should().BeFalse();
        BbsProofForger.SatisfiesVerificationEquations(publicKey, proof, disclosed, "other"u8.ToArray(), ph).Should().BeFalse();

        var altered = (byte[])proof.Clone();
        altered[208 + 31] ^= 0x01; // r3^
        BbsProofForger.SatisfiesVerificationEquations(publicKey, altered, disclosed, header, ph).Should().BeFalse();

        BbsProofForger.SatisfiesVerificationEquations(publicKey, Hex(Section8453Proof),
                Section8453RevealedIndexes.ToDictionary(i => i, i => Hex(Section82Messages[i])),
                Hex(Section8453Header), Hex(Section8453PresentationHeader))
            .Should().BeFalse("an honest proof has Abar and Bbar off the identity, which this check does not cover");
    }

    // With W = Identity_G2, e(A, W + BP2*e) * e(B, -BP2) = 1 reduces to A*e = B.
    [Fact]
    public void IdentityKeySignature_SatisfiesTheVerificationEquationForTheIdentityKey()
    {
        var messages = new[] { "m0"u8.ToArray(), "m1"u8.ToArray(), "m2"u8.ToArray() };

        var (signature, b) = BbsProofForger.ForgeIdentityKeySignature(messages, "issuer header"u8.ToArray());

        signature.Length.Should().Be(80);
        var e = BbsProofForger.ScalarFrom(signature.AsSpan(48, 32));
        BbsProofForger.Mul(signature[..48], e).Should().Equal(b, "A * e must equal B");
        e.Should().NotBe(BigInteger.Zero);
    }
}
