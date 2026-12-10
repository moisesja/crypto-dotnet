using FluentAssertions;
using NetCrypto;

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

    private static Action WithMessages(string operation, IReadOnlyList<byte[]> messages) => operation switch
    {
        "Sign" => () => Bbs.Sign(PrivateKey, messages),
        "Verify" => () => Bbs.Verify(PublicKey, Signature, messages),
        "DeriveProof" => () => Bbs.DeriveProof(PublicKey, Signature, messages, NoIndices, PresentationHeader),
        "VerifyProof" => () => Bbs.VerifyProof(PublicKey, Proof, messages, NoIndices, PresentationHeader),
        _ => throw new ArgumentOutOfRangeException(nameof(operation)),
    };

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

    private static readonly DefaultBbsCryptoProvider Lowered =
        new() { MaxEncodedLength = sizeof(uint) * (1 + IndicesAtTheLimit) };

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

    private static Action Derive(IReadOnlyList<byte[]> messages, IReadOnlyList<int> indices) =>
        () => Lowered.DeriveProof(PublicKey, Signature, messages, indices, PresentationHeader);

    private static Func<bool> VerifyProof(IReadOnlyList<byte[]> messages, IReadOnlyList<int> indices) =>
        () => Lowered.VerifyProof(PublicKey, Proof, messages, indices, PresentationHeader);

    [Fact]
    public void DeriveProof_AnIndexListPastTheLimit_IsRejectedAtTheIndexThatCrosses_BeforeAnyMessageIsRead()
    {
        var indices = Indices();
        var messages = UnreadMessages();

        var exception = Derive(messages, indices).Should().ThrowExactly<ArgumentException>().Which;

        exception.ParamName.Should().Be("revealedIndices");
        exception.Message.Should().Contain("maximum supported byte array length");
        indices.ElementReads.Should().Be(IndicesAtTheLimit + 1, "the 41st index crosses, and nothing after it is read");
        messages.ElementReads.Should().Be(0);
    }

    [Fact]
    public void DeriveProof_AnIndexListEndingExactlyAtTheLimit_IsAccepted()
    {
        var indices = Indices(count: IndicesAtTheLimit);
        var messages = UnreadMessages();

        Derive(messages, indices).Should().Throw<InvalidOperationException>()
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

    [Fact]
    public void VerifyProof_AnIndexListPastTheLimit_IsRejectedAtTheIndexThatCrosses_WhateverTheMessageCount()
    {
        var indices = Indices();

        var exception = VerifyProof(NoMessages, indices).Should().ThrowExactly<ArgumentException>().Which;

        exception.ParamName.Should().Be("revealedIndices");
        exception.Message.Should().Contain("maximum supported byte array length");
        indices.ElementReads.Should().Be(IndicesAtTheLimit + 1,
            "the list is not read to its end before the count mismatch is found");
    }

    [Fact]
    public void VerifyProof_AnIndexListEndingExactlyAtTheLimit_IsAccepted()
    {
        var indices = Indices(count: IndicesAtTheLimit);

        VerifyProof(NoMessages, indices)().Should().BeFalse(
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
