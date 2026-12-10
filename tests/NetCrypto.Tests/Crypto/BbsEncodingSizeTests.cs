using FluentAssertions;
using NetCrypto;
using NetCrypto.Native;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// Issues #43 and #50, and the review of PR #108: a BBS message or index list too long to
/// encode for the native call is an <see cref="ArgumentException"/> naming the public method's
/// own parameter. The fault is raised at the first element whose read takes the encoding past
/// the limit. It comes before the encoded buffer is allocated and before anything after that
/// element is read.
/// <para>
/// Every test calls <c>Sign</c>, <c>Verify</c>, <c>DeriveProof</c> or <c>VerifyProof</c>, so these
/// tests catch a wrong name at a call site and a bypassed check. The tests this class replaces
/// passed a name to the size helper and asserted that the same name came back, which caught
/// neither.
/// </para>
/// <para>
/// <b>Messages are tested at the real limit</b>, <see cref="Array.MaxLength"/>. The list returns
/// one 1 MiB array 2,047 times, then a tail that ends the encoding exactly at the limit or past
/// it, then throws. The arrays allocate about 2 MiB, and each call less than 1 MiB.
/// <b>Indices are tested at a lowered limit</b>, the internal
/// <see cref="DefaultBbsCryptoProvider.MaxEncodedLength"/>. An index list reaches the real limit
/// only after a 2 GiB snapshot. A separate test pins the real default.
/// </para>
/// </summary>
[Trait("Category", "NativeFFI")]
public class BbsEncodingSizeTests
{
    private static readonly DefaultBbsCryptoProvider Bbs = new();

    // Every call here stops while reading a list, before a key, signature or proof is decoded,
    // so placeholders of the right length are enough.
    private static readonly byte[] PrivateKey = new byte[32];
    private static readonly byte[] PublicKey = new byte[96];
    private static readonly byte[] Signature = new byte[80];
    private static readonly byte[] Proof = new byte[272];
    private static readonly byte[] PresentationHeader = "verifier challenge 43"u8.ToArray();
    private static readonly IReadOnlyList<byte[]> NoMessages = [];
    private static readonly IReadOnlyList<int> NoIndices = [];

    private const long OneMiB = 1024 * 1024;

    private static readonly string[] OperationNames = ["Sign", "Verify", "DeriveProof", "VerifyProof"];

    // ══════════════════ Messages, at the real limit ══════════════════

    // The encoding is a u32 count, then a u32 length and the bytes of each message.
    private const int BlockLength = 1 << 20;
    private static readonly byte[] Block = new byte[BlockLength];

    // 2,047 blocks fit after the count. The tail is what remains of Array.MaxLength after its
    // own length field.
    private static readonly int FullBlocks =
        (int)((Array.MaxLength - sizeof(uint)) / (sizeof(uint) + (long)BlockLength));

    private static readonly int ExactTailLength =
        (int)(Array.MaxLength - sizeof(uint) - FullBlocks * (sizeof(uint) + (long)BlockLength) - sizeof(uint));

    private static readonly InvalidOperationException ReadPastTheTail = new("the element after the tail was read");

    /// <summary>
    /// A list of <see cref="FullBlocks"/> references to <see cref="Block"/>, then
    /// <paramref name="tail"/>, then an element whose read throws <see cref="ReadPastTheTail"/>.
    /// </summary>
    private static ReadList<byte[]> MessagesEndingIn(byte[] tail) =>
        new(FullBlocks + 2, i => i < FullBlocks ? Block : i == FullBlocks ? tail : throw ReadPastTheTail);

    private static Action WithMessages(
        string operation, IReadOnlyList<byte[]> messages, DefaultBbsCryptoProvider? provider = null)
    {
        var bbs = provider ?? Bbs;
        return operation switch
        {
            "Sign" => () => bbs.Sign(PrivateKey, messages),
            "Verify" => () => bbs.Verify(PublicKey, Signature, messages),
            "DeriveProof" => () => bbs.DeriveProof(PublicKey, Signature, messages, NoIndices, PresentationHeader),
            "VerifyProof" => () => bbs.VerifyProof(PublicKey, Proof, messages, NoIndices, PresentationHeader),
            _ => throw new ArgumentOutOfRangeException(nameof(operation)),
        };
    }

    // The public parameter that receives the messages in each operation.
    private static string MessagesParameter(string operation) =>
        operation == "VerifyProof" ? "revealedMessages" : "messages";

    public static TheoryData<string> Operations()
    {
        var data = new TheoryData<string>();
        foreach (var operation in OperationNames)
            data.Add(operation);
        return data;
    }

    public static TheoryData<string, long> Crossings()
    {
        var data = new TheoryData<string, long>();
        foreach (var operation in OperationNames)
        {
            data.Add(operation, 1);                                      // one byte past the limit
            data.Add(operation, int.MaxValue - (long)Array.MaxLength + 1); // past int.MaxValue: a sum that must be widened
        }

        return data;
    }

    [Fact]
    public void TheMessageLists_EncodeToExactlyTheLimit()
    {
        // The arithmetic the message tests depend on, summed element by element from the list.
        var messages = MessagesEndingIn(new byte[ExactTailLength]);
        long encoded = sizeof(uint);
        for (var i = 0; i <= FullBlocks; i++)
            encoded += sizeof(uint) + messages[i].Length;

        encoded.Should().Be(Array.MaxLength);
        FullBlocks.Should().Be(2047);
        ExactTailLength.Should().BeInRange(0, BlockLength);
    }

    [Theory]
    [MemberData(nameof(Operations))]
    public void AMessageListEndingExactlyAtTheLimit_IsAccepted(string operation)
    {
        var tail = new byte[ExactTailLength];
        Rejection(WithMessages(operation, MessagesEndingIn(tail)));
        var messages = MessagesEndingIn(tail);

        var (thrown, allocated) = Rejection(WithMessages(operation, messages));

        thrown.Should().BeSameAs(ReadPastTheTail,
            "a tail that ends exactly at the limit is accepted, so the next element is read");
        messages.ElementReads.Should().Be(FullBlocks + 2);
        allocated.Should().BeLessThan(OneMiB);
    }

    [Theory]
    [MemberData(nameof(Crossings))]
    public void AMessageListPastTheLimit_IsRejectedAtTheReadThatCrosses(string operation, long overshoot)
    {
        var tail = new byte[ExactTailLength + overshoot];
        Rejection(WithMessages(operation, MessagesEndingIn(tail)));
        var messages = MessagesEndingIn(tail);

        var (thrown, allocated) = Rejection(WithMessages(operation, messages));

        var exception = thrown.Should().BeOfType<ArgumentException>().Which;
        exception.ParamName.Should().Be(MessagesParameter(operation));
        exception.Message.Should().Contain("maximum supported byte array length");
        messages.ElementReads.Should().Be(FullBlocks + 1,
            "the tail is the read that crosses the limit, and nothing after it is read");
        allocated.Should().BeLessThan(OneMiB, "the 2 GiB encoded buffer is never allocated");
    }

    // ══════════════════ Indices, at a lowered limit ══════════════════

    // The count and 40 indices take 164 bytes, so the 41st index, at position 40, crosses.
    private const int IndicesAtTheLimit = 40;
    private const int ExactIndexLimit = sizeof(uint) * (1 + IndicesAtTheLimit);

    // Array.MaxLength leaves 3 when divided by 4, so at the real limit the longest index list that
    // fits ends three bytes short of it. This limit does the same, at the same 40 indices; an
    // index length computed a byte or two short passes at 164 and fails here, as it would at the
    // real limit (adversarial pass on PR #108).
    private const int IndexLimitLikeArrayMaxLength = ExactIndexLimit + 3;

    private static DefaultBbsCryptoProvider LoweredTo(int limit) => new() { MaxEncodedLength = limit };

    private static readonly InvalidOperationException MessageRead = new("a message was read");
    private static readonly InvalidOperationException IndexerFault = new("the caller's indexer failed");

    /// <summary>
    /// Ascending indices 0, 1, 2, …, except at position 40, the read that crosses the lowered
    /// limit, where the list holds <paramref name="atTheCrossing"/>.
    /// </summary>
    private static ReadList<int> Indices(string atTheCrossing = "ascending", int count = 1000) =>
        new(count, i => i != IndicesAtTheLimit ? i : atTheCrossing switch
        {
            "ascending" => i,
            "indexer throws" => throw IndexerFault,
            "out of range" => -1,
            "repeated" => i - 1,
            _ => throw new ArgumentOutOfRangeException(nameof(atTheCrossing)),
        });

    // A message list that claims every index is in range and throws if an element is read.
    private static ReadList<byte[]> UnreadMessages() => new(int.MaxValue, _ => throw MessageRead);

    private static Action Derive(
        IReadOnlyList<byte[]> messages, IReadOnlyList<int> indices, int limit = ExactIndexLimit) =>
        () => LoweredTo(limit).DeriveProof(PublicKey, Signature, messages, indices, PresentationHeader);

    private static Func<bool> VerifyProof(
        IReadOnlyList<byte[]> messages, IReadOnlyList<int> indices, int limit = ExactIndexLimit) =>
        () => LoweredTo(limit).VerifyProof(PublicKey, Proof, messages, indices, PresentationHeader);

    [Fact]
    public void TheSecondIndexLimit_LeavesTheSameRemainderAsTheRealOne()
    {
        (IndexLimitLikeArrayMaxLength % sizeof(uint)).Should().Be(Array.MaxLength % sizeof(uint));
        (sizeof(uint) * (2 + IndicesAtTheLimit)).Should().BeGreaterThan(IndexLimitLikeArrayMaxLength,
            "the 41st index still crosses it");
    }

    [Theory]
    [InlineData(ExactIndexLimit)]
    [InlineData(IndexLimitLikeArrayMaxLength)]
    public void DeriveProof_AnIndexListPastTheLimit_IsRejectedAtTheIndexThatCrosses_BeforeAnyMessageIsRead(int limit)
    {
        var indices = Indices();
        var messages = UnreadMessages();

        var exception = Derive(messages, indices, limit).Should().ThrowExactly<ArgumentException>().Which;

        exception.ParamName.Should().Be("revealedIndices");
        exception.Message.Should().Contain("maximum supported byte array length");
        indices.ElementReads.Should().Be(IndicesAtTheLimit + 1, "the 41st index crosses, and nothing after it is read");
        messages.ElementReads.Should().Be(0);
    }

    // At 164 the 40 indices end exactly at the limit; at 167, three bytes short of it.
    [Theory]
    [InlineData(ExactIndexLimit)]
    [InlineData(IndexLimitLikeArrayMaxLength)]
    public void DeriveProof_TheLongestIndexListThatFits_IsAccepted(int limit)
    {
        var indices = Indices(count: IndicesAtTheLimit);
        var messages = UnreadMessages();

        Derive(messages, indices, limit).Should().Throw<InvalidOperationException>()
            .Which.Should().BeSameAs(MessageRead, "the indices are accepted, so the messages are read next");
        indices.ElementReads.Should().Be(IndicesAtTheLimit);
        messages.ElementReads.Should().Be(1);
    }

    // The index that crosses the limit is read and checked as any other index; its size is
    // checked last.
    [Theory]
    [InlineData("indexer throws", typeof(InvalidOperationException), "the caller's indexer failed")]
    [InlineData("out of range", typeof(ArgumentOutOfRangeException), "out of range")]
    [InlineData("repeated", typeof(ArgumentException), "strictly ascending")]
    public void DeriveProof_AtTheIndexThatCrosses_EarlierFaultsTakePrecedence(
        string atTheCrossing, Type expected, string messageFragment)
    {
        var indices = Indices(atTheCrossing);
        var messages = UnreadMessages();

        var (thrown, _) = Rejection(Derive(messages, indices));

        thrown.Should().BeOfType(expected);
        thrown!.Message.Should().Contain(messageFragment);
        if (thrown is ArgumentException argument)
            argument.ParamName.Should().Be("revealedIndices");
        indices.ElementReads.Should().Be(IndicesAtTheLimit + 1);
        messages.ElementReads.Should().Be(0);
    }

    [Theory]
    [InlineData(ExactIndexLimit)]
    [InlineData(IndexLimitLikeArrayMaxLength)]
    public void VerifyProof_AnIndexListPastTheLimit_IsRejectedAtTheIndexThatCrosses_WithFewerMessages(int limit)
    {
        var indices = Indices();

        var exception = VerifyProof(NoMessages, indices, limit).Should().ThrowExactly<ArgumentException>().Which;

        exception.ParamName.Should().Be("revealedIndices");
        exception.Message.Should().Contain("maximum supported byte array length");
        indices.ElementReads.Should().Be(IndicesAtTheLimit + 1,
            "the list is not read to its end before the count mismatch is found");
    }

    [Theory]
    [InlineData(ExactIndexLimit)]
    [InlineData(IndexLimitLikeArrayMaxLength)]
    public void VerifyProof_TheLongestIndexListThatFits_IsAccepted(int limit)
    {
        var indices = Indices(count: IndicesAtTheLimit);

        VerifyProof(NoMessages, indices, limit)().Should().BeFalse(
            "the indices are accepted; forty indices with no messages do not verify");
        indices.ElementReads.Should().Be(IndicesAtTheLimit);
    }

    [Fact]
    public void VerifyProof_AtTheIndexThatCrosses_TheCallersIndexerExceptionTakesPrecedence()
    {
        var indices = Indices("indexer throws");

        VerifyProof(NoMessages, indices).Should().Throw<InvalidOperationException>()
            .Which.Should().BeSameAs(IndexerFault);
        indices.ElementReads.Should().Be(IndicesAtTheLimit + 1);
    }

    [Fact]
    public void VerifyProof_AtTheIndexThatCrosses_AnIndexOutOfOrderStillDoesNotVerify()
    {
        var indices = Indices("repeated");

        VerifyProof(NoMessages, indices)().Should().BeFalse();
        indices.ElementReads.Should().Be(IndicesAtTheLimit + 1);
    }

    [Fact]
    public void VerifyProof_WithEqualCounts_TheMessagesAreReportedFirst()
    {
        // Forty-one empty messages encode to 168 bytes, as forty-one indices do, and the messages
        // are read first.
        var messages = new ReadList<byte[]>(IndicesAtTheLimit + 1, _ => []);
        var indices = Indices(count: IndicesAtTheLimit + 1);

        var exception = VerifyProof(messages, indices).Should().ThrowExactly<ArgumentException>().Which;

        exception.ParamName.Should().Be("revealedMessages");
        messages.ElementReads.Should().Be(IndicesAtTheLimit + 1);
        indices.ElementReads.Should().Be(0);
    }

    // ══════════════════ The first element, and the snapshot ══════════════════

    private static readonly byte[] EmptyMessage = [];

    // At the smallest limit, four bytes, only an empty list fits, so the first element crosses.
    [Theory]
    [MemberData(nameof(Operations))]
    public void AtTheSmallestLimit_TheFirstMessageCrosses(string operation)
    {
        var messages = new ReadList<byte[]>(10, _ => EmptyMessage);

        var (thrown, _) = Rejection(WithMessages(operation, messages, LoweredTo(sizeof(uint))));

        thrown.Should().BeOfType<ArgumentException>().Which.ParamName.Should().Be(MessagesParameter(operation));
        messages.ElementReads.Should().Be(1);
    }

    [Fact]
    public void AtTheSmallestLimit_TheFirstIndexCrosses()
    {
        var derived = Indices(count: 10);
        var unread = UnreadMessages();
        var verified = Indices(count: 10);

        Derive(unread, derived, sizeof(uint)).Should().ThrowExactly<ArgumentException>()
            .WithParameterName("revealedIndices");
        VerifyProof(NoMessages, verified, sizeof(uint)).Should().ThrowExactly<ArgumentException>()
            .WithParameterName("revealedIndices");

        derived.ElementReads.Should().Be(1);
        unread.ElementReads.Should().Be(0);
        verified.ElementReads.Should().Be(1);
    }

    // The element that crosses is rejected before the snapshot grows for it. At a limit of 4,100
    // bytes, empty messages and indices cross at position 1,024, where a full snapshot of 1,024
    // slots would double. At 4,096 they cross at position 1,023, where it would not. Both
    // rejections build the same snapshots on the way, so they allocate the same amount.
    [Theory]
    [InlineData("Sign messages")]
    [InlineData("DeriveProof revealedIndices")]
    [InlineData("VerifyProof revealedIndices")]
    public void TheSnapshotDoesNotGrowForTheElementThatCrosses(string list)
    {
        (long Allocated, int Reads) Rejecting(int limit)
        {
            var provider = LoweredTo(limit);
            Action Call(ReadList<byte[]> messages, ReadList<int> indices) => list switch
            {
                "Sign messages" => () => provider.Sign(PrivateKey, messages),
                "DeriveProof revealedIndices" => () =>
                    provider.DeriveProof(PublicKey, Signature, UnreadMessages(), indices, PresentationHeader),
                "VerifyProof revealedIndices" => () =>
                    provider.VerifyProof(PublicKey, Proof, NoMessages, indices, PresentationHeader),
                _ => throw new ArgumentOutOfRangeException(nameof(list)),
            };
            ReadList<byte[]> Messages() => new(4096, _ => EmptyMessage);
            ReadList<int> Ascending() => new(4096, i => i);

            Rejection(Call(Messages(), Ascending()));
            var (messages, indices) = (Messages(), Ascending());
            var (thrown, allocated) = Rejection(Call(messages, indices));

            thrown.Should().BeOfType<ArgumentException>();
            return (allocated, list == "Sign messages" ? messages.ElementReads : indices.ElementReads);
        }

        var atAGrowthStep = Rejecting(4100);
        var beforeIt = Rejecting(4096);

        atAGrowthStep.Reads.Should().Be(1025);
        beforeIt.Reads.Should().Be(1024);
        (atAGrowthStep.Allocated - beforeIt.Allocated).Should().BeLessThan(1024,
            "a doubled snapshot would add 8 KiB of indices or 16 KiB of message references");
    }

    // The wire format the FFI decodes: a u32 count, then a u32 length and the bytes of each
    // message, or a u32 per index, all little-endian. The FFI ignores trailing bytes, so only a
    // byte-for-byte pin shows that an encoder writes exactly the length the reader bounded
    // (adversarial pass on PR #108).
    [Fact]
    public void TheEncoders_WriteExactlyTheWireFormat()
    {
        ZkryptiumNative.EncodeIndices([]).Should().Equal(0, 0, 0, 0);
        ZkryptiumNative.EncodeIndices([0, 5, 0x01020304]).Should().Equal(
            3, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 4, 3, 2, 1);
        ZkryptiumNative.EncodeMessages([], sizeof(uint)).Should().Equal(0, 0, 0, 0);
        ZkryptiumNative.EncodeMessages([[0xAA], [], [1, 2]], 19).Should().Equal(
            3, 0, 0, 0, 1, 0, 0, 0, 0xAA, 0, 0, 0, 0, 2, 0, 0, 0, 1, 2);
    }

    // ══════════════════ The limit itself ══════════════════

    [Fact]
    public void TheDefaultLimit_IsTheLargestByteArray()
    {
        new DefaultBbsCryptoProvider().MaxEncodedLength.Should().Be(Array.MaxLength);
        new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256).MaxEncodedLength.Should().Be(Array.MaxLength);
    }

    [Fact]
    public void TheLimit_StaysBetweenAnEmptyListAndTheLargestByteArray()
    {
        foreach (var value in new[] { int.MinValue, 0, sizeof(uint) - 1, Array.MaxLength + 1, int.MaxValue })
            ((Action)(() => _ = new DefaultBbsCryptoProvider { MaxEncodedLength = value }))
                .Should().ThrowExactly<ArgumentOutOfRangeException>($"{value} is outside the range");

        foreach (var value in new[] { sizeof(uint), Array.MaxLength })
            new DefaultBbsCryptoProvider { MaxEncodedLength = value }.MaxEncodedLength.Should().Be(value);
    }

    // ══════════════════ Helpers ══════════════════

    /// <summary>
    /// Runs <paramref name="call"/>, returning what it threw and what this thread allocated
    /// while it ran. A first call also pays one-time costs, so callers run the same call once,
    /// unmeasured, before the one they assert on.
    /// </summary>
    private static (Exception? Thrown, long AllocatedBytes) Rejection(Action call)
    {
        Exception? thrown = null;
        var before = GC.GetAllocatedBytesForCurrentThread();
        try
        {
            call();
        }
        catch (Exception ex)
        {
            thrown = ex;
        }

        return (thrown, GC.GetAllocatedBytesForCurrentThread() - before);
    }

    /// <summary>
    /// A list that returns <paramref name="element"/>(index) and counts every indexed read, including
    /// one that throws. The provider reads lists only by index, so enumerating this one fails.
    /// </summary>
    private sealed class ReadList<T>(int count, Func<int, T> element) : IReadOnlyList<T>
    {
        internal int ElementReads { get; private set; }

        public int Count => count;

        public T this[int index]
        {
            get
            {
                ElementReads++;
                return element(index);
            }
        }

        public IEnumerator<T> GetEnumerator() =>
            throw new InvalidOperationException("the provider reads lists by index");

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
