using System.Collections;
using FluentAssertions;
using NetCrypto;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// <see cref="DefaultBbsCryptoProvider.VerifyProof"/> takes the revealed indices in strictly
/// ascending order, with each message at the same position as its index (draft-10 §3.5.4), and
/// returns <c>false</c> for any other order or a repeated index (issue #51).
/// </summary>
/// <remarks>
/// zkryptium 0.6.1 sorted and de-duplicated the indices but not the messages, so it accepted
/// unsorted indices next to messages in ascending order, and a repeated index next to one message.
/// zkryptium 0.9.0 sorts index/message pairs, so it accepts unsorted indices with the messages in
/// the same order. The second implementation NetCrypto is checked against
/// (@digitalbazaar/bbs-signatures) accepts neither, and neither does the draft. The provider checks
/// the order itself. What <see cref="DefaultBbsCryptoProvider.DeriveProof"/> does with unsorted
/// indices, and whether <c>VerifyProof</c> should throw instead, is issue #49.
/// </remarks>
[Trait("Category", "NativeFFI")]
public class BbsVerifyProofIndexOrderTests
{
    private static readonly byte[] PresentationHeader = "verifier nonce"u8.ToArray();
    private static readonly byte[] Header = "issuer header"u8.ToArray();
    private readonly DefaultBbsCryptoProvider _bbs = new();

    private (byte[] PublicKey, byte[][] Messages, byte[] Signature) Signed(int count)
    {
        var key = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var messages = Enumerable.Range(0, count).Select(i => System.Text.Encoding.UTF8.GetBytes($"message {i}")).ToArray();
        return (key.PublicKey, messages, _bbs.Sign(key.PrivateKey, messages, Header));
    }

    private byte[] Derive((byte[] PublicKey, byte[][] Messages, byte[] Signature) s, int[] revealed) =>
        _bbs.DeriveProof(s.PublicKey, s.Signature, s.Messages, revealed, PresentationHeader, Header);

    private bool Verify((byte[] PublicKey, byte[][] Messages, byte[] Signature) s, byte[] proof, int[] indices, int[] messageIndices) =>
        _bbs.VerifyProof(s.PublicKey, proof, messageIndices.Select(i => s.Messages[i]).ToList(), indices, PresentationHeader, Header);

    [Fact]
    public void AscendingIndices_Verify()
    {
        var s = Signed(4);
        var proof = Derive(s, [0, 2]);

        Verify(s, proof, [0, 2], [0, 2]).Should().BeTrue();
    }

    // Regression against zkryptium 0.9.0, which sorts index/message pairs and would accept these.
    [Theory]
    [InlineData(new[] { 0, 2 }, new[] { 2, 0 })]
    [InlineData(new[] { 0, 1, 3 }, new[] { 3, 0, 1 })]
    [InlineData(new[] { 0, 1, 3 }, new[] { 1, 0, 3 })]
    [InlineData(new[] { 0, 1, 3 }, new[] { 0, 3, 1 })]
    public void UnsortedIndices_WithMessagesInTheSameOrder_DoNotVerify(int[] derived, int[] presented)
    {
        var s = Signed(4);
        var proof = Derive(s, derived);

        Verify(s, proof, presented, presented).Should().BeFalse(
            "the indices must be strictly ascending (draft-10 §3.5.4), whatever order the messages follow");
    }

    // Regression against zkryptium 0.6.1, which sorted the indices but not the messages.
    [Theory]
    [InlineData(new[] { 0, 2 }, new[] { 2, 0 })]
    [InlineData(new[] { 0, 1, 3 }, new[] { 3, 0, 1 })]
    public void UnsortedIndices_WithMessagesInAscendingOrder_DoNotVerify(int[] derived, int[] presented)
    {
        var s = Signed(4);
        var proof = Derive(s, derived);

        Verify(s, proof, presented, derived).Should().BeFalse(
            "each message must sit at the same position as its index");
    }

    // Regression against zkryptium 0.6.1, which de-duplicated the indices.
    [Theory]
    [InlineData(new[] { 0 }, new[] { 0, 0 }, new[] { 0 })]
    [InlineData(new[] { 0, 2 }, new[] { 0, 2, 2 }, new[] { 0, 2 })]
    [InlineData(new[] { 0 }, new[] { 0, 0 }, new[] { 0, 0 })]
    [InlineData(new[] { 0, 2 }, new[] { 0, 0, 2 }, new[] { 0, 0, 2 })]
    public void ARepeatedIndex_DoesNotVerify(int[] derived, int[] presented, int[] messageIndices)
    {
        var s = Signed(4);
        var proof = Derive(s, derived);

        Verify(s, proof, presented, messageIndices).Should().BeFalse("an index may appear once");
    }

    // The order is checked as each index is read: a list out of order at its first pair is
    // rejected after two reads, without reading the rest or enumerating it.
    [Theory]
    [InlineData(2, 0)]
    [InlineData(0, 0)]
    public void NonAscendingIndex_StopsTheReadAtThatIndex(int first, int second)
    {
        var s = Signed(4);
        var proof = Derive(s, [0, 2]);
        var indices = new CountingList([first, second, 1, 3]);

        var verified = _bbs.VerifyProof(s.PublicKey, proof, [s.Messages[2], s.Messages[0]], indices, PresentationHeader, Header);

        verified.Should().BeFalse();
        indices.CountReads.Should().Be(1);
        indices.IndexerReads.Should().Be(2, "the second index must be greater than the first");
        indices.Enumerations.Should().Be(0);
    }

    // The messages are still read first: a null message is reported whatever the indices are.
    [Fact]
    public void ANullMessage_IsStillReported_WhenTheIndicesAreOutOfOrder()
    {
        var s = Signed(4);
        var proof = Derive(s, [0, 2]);

        var act = () => _bbs.VerifyProof(s.PublicKey, proof, [s.Messages[2], null!], [2, 0], PresentationHeader, Header);

        act.Should().Throw<ArgumentException>().WithParameterName("revealedMessages");
    }

    private sealed class CountingList(int[] items) : IReadOnlyList<int>
    {
        public int CountReads { get; private set; }
        public int IndexerReads { get; private set; }
        public int Enumerations { get; private set; }

        public int Count
        {
            get
            {
                CountReads++;
                return items.Length;
            }
        }

        public int this[int index]
        {
            get
            {
                IndexerReads++;
                return items[index];
            }
        }

        public IEnumerator<int> GetEnumerator()
        {
            Enumerations++;
            return ((IEnumerable<int>)items).GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
