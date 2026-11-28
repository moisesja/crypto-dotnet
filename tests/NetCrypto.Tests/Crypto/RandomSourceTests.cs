using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using FluentAssertions;

namespace NetCrypto.Tests.Crypto;

/// <summary>
/// FR-23 — <see cref="IRandomSource"/>, <see cref="DefaultRandomSource"/> and
/// <see cref="RandomSourceExtensions.GetBytes"/>.
/// </summary>
/// <remarks>
/// Random output has no expected value, so every assertion here is either a certainty (a length,
/// a reference, an untouched canary, a zero) or carries its false-failure probability in a
/// comment, and that probability is far below anything a test run can observe. An assertion that
/// a valid output fails one run in 256 is a flake, not a test. What these tests cannot show is
/// that the bytes are unpredictable; <c>RandomSourceWiringTests</c> pins where they come from.
/// </remarks>
public class RandomSourceTests
{
    // ── DefaultRandomSource.Fill ──

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(16)]
    [InlineData(32)]
    [InlineData(33)]
    [InlineData(4096)]
    [InlineData(4097)]
    [InlineData(100_000)]
    public void Fill_WritesEveryPosition(int length)
    {
        // A position the source never writes keeps its canary in every round. A position it does
        // write matches the canary by chance with probability 1/256 per round, so after 40 rounds
        // it is still unflagged with probability 2^-320. Across 100,000 positions the chance that
        // this test fails against a correct source is below 2^-300.
        const int rounds = 40;
        var source = new DefaultRandomSource();
        var buffer = new byte[length];
        var written = new bool[length];

        for (var round = 0; round < rounds; round++)
        {
            var canary = (byte)round;
            Array.Fill(buffer, canary);

            source.Fill(buffer);

            for (var i = 0; i < length; i++)
                written[i] |= buffer[i] != canary;
        }

        Array.IndexOf(written, false).Should().Be(-1,
            "Fill must overwrite the whole destination: every position, first and last included");
    }

    [Fact]
    public void Fill_EmptySpan_DoesNothing()
    {
        var act = () => new DefaultRandomSource().Fill(Span<byte>.Empty);

        act.Should().NotThrow();
    }

    [Fact]
    public void Fill_Slice_LeavesBytesOutsideTheSliceUntouched()
    {
        var buffer = new byte[64];
        Array.Fill(buffer, (byte)0xA5);

        new DefaultRandomSource().Fill(buffer.AsSpan(16, 32));

        buffer[..16].Should().OnlyContain(b => b == 0xA5);
        buffer[48..].Should().OnlyContain(b => b == 0xA5);
    }

    // ── RandomSourceExtensions.GetBytes: shape ──

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(32)]
    [InlineData(1024)]
    [InlineData(4 * 1024 * 1024)] // well above any plausible internal cap: the only limit is the array limit
    public void GetBytes_ReturnsExactlyCountBytes(int count)
    {
        IRandomSource source = new DefaultRandomSource();

        source.GetBytes(count).Should().HaveCount(count);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(32)]
    [InlineData(2048)]
    [InlineData(100_000)]
    public void GetBytes_ReturnsANewArrayOnEveryCall(int count)
    {
        IRandomSource source = new DefaultRandomSource();

        var first = source.GetBytes(count);
        var second = source.GetBytes(count);

        second.Should().NotBeSameAs(first, "a buffer shared between two draws would let one caller's bytes change under another");
        // Two independent draws of 32 bytes or more are equal with probability at most 2^-256.
        if (count >= 32)
            second.AsSpan().SequenceEqual(first).Should().BeFalse("two draws must not return the same bytes");
    }

    // ── RandomSourceExtensions.GetBytes: arguments (NFR-3) ──

    [Fact]
    public void GetBytes_NullSource_ThrowsArgumentNullExceptionNamingSource()
    {
        IRandomSource source = null!;

        var act = () => source.GetBytes(16);

        act.Should().Throw<ArgumentNullException>().WithParameterName("source");
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(int.MinValue)]
    public void GetBytes_NegativeCount_ThrowsArgumentOutOfRangeExceptionNamingCount(int count)
    {
        var source = new RecordingSource();

        var act = () => source.GetBytes(count);

        act.Should().Throw<ArgumentOutOfRangeException>().WithParameterName("count");
        source.FillLengths.Should().BeEmpty("the count is rejected before the source is asked for anything");
    }

    [Fact]
    public void GetBytes_CountAboveTheLargestArray_ThrowsArgumentOutOfRangeExceptionNamingCount()
    {
        // Both values are beyond what any array can hold. Unguarded, the allocation itself would
        // throw OutOfMemoryException, which is not an argument error and names no parameter.
        var source = new RecordingSource();

        foreach (var count in new[] { Array.MaxLength + 1, int.MaxValue })
        {
            var act = () => source.GetBytes(count);

            act.Should().Throw<ArgumentOutOfRangeException>().WithParameterName("count");
        }

        source.FillLengths.Should().BeEmpty("the count is rejected before the source is asked for anything");
    }

    // ── RandomSourceExtensions.GetBytes over an injected source (NFR-6) ──

    [Theory]
    [InlineData(1)]
    [InlineData(32)]
    [InlineData(1000)]
    public void GetBytes_AsksTheSourceOnceForTheWholeLength(int count)
    {
        var source = new RecordingSource();

        source.GetBytes(count);

        source.FillLengths.Should().Equal(count);
    }

    [Fact]
    public void GetBytes_ReturnsExactlyWhatTheSourceWrote()
    {
        // The test-vector use: a double that hands out known bytes gets them back unaltered and in
        // order. The lengths differ so that a draw served from the wrong offset cannot pass.
        byte[] script = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A];
        var source = new ScriptedSource(script);

        source.GetBytes(3).Should().Equal(0x01, 0x02, 0x03);
        source.GetBytes(7).Should().Equal(0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(32)]
    [InlineData(4096)]
    [InlineData(100_000)]
    public void GetBytes_SourceThatWritesNothing_ReturnsZerosNeverLeftoverMemory(int count)
    {
        // Leave recognisable garbage in freed memory first, so that a GetBytes which handed out
        // uninitialised memory would have something to leak.
        for (var i = 0; i < 8; i++)
            Array.Fill(new byte[count], (byte)0xEE);
        GC.Collect();

        for (var draw = 0; draw < 16; draw++)
        {
            var result = new SilentSource().GetBytes(count);

            // The length is NetCrypto's to guarantee, and so is this: a byte the source did not
            // write is zero, not whatever the process had in that memory before. Zeros are not
            // random bytes — nothing here claims the output of such a source is usable.
            result.Should().HaveCount(count);
            result.AsSpan().IndexOfAnyExcept((byte)0).Should().Be(-1,
                "bytes the source leaves unwritten must be zero, never leftover memory");
        }
    }

    public static TheoryData<Exception> SourceFailures() => new()
    {
        new InvalidOperationException("the generator is offline"),
        // Exception types NetCrypto itself uses for other things must not be mistaken for its own.
        new OperationCanceledException("cancelled inside the source"),
        new ObjectDisposedException("generator"),
        new ArgumentOutOfRangeException("count", "raised by the source, not by GetBytes"),
        new System.Security.Cryptography.CryptographicException("hardware fault"),
    };

    [Theory]
    [MemberData(nameof(SourceFailures))]
    public void GetBytes_SourceThrows_SameExceptionPropagatesAndNothingIsReturned(Exception thrown)
    {
        var source = new ThrowingSource(thrown);
        byte[]? result = null;

        var act = () => result = source.GetBytes(16);

        act.Should().Throw<Exception>().Which.Should().BeSameAs(thrown);
        result.Should().BeNull();
    }

    [Fact]
    public void GetBytes_SourceThatReentersGetBytes_EachCallGetsItsOwnArray()
    {
        // A source whose Fill draws again from itself must not disturb the outer draw: nothing is
        // shared between two GetBytes calls.
        var source = new ReentrantSource();

        var outer = source.GetBytes(4);

        outer.Should().Equal(0x11, 0x11, 0x11, 0x11);
        source.Inner.Should().Equal(0x22, 0x22);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(32)]
    [InlineData(4096)]
    [InlineData(100_000)]
    public void GetBytes_SourceThatKeepsTheBufferItWasHanded_CannotReachTheReturnedArray(int count)
    {
        // NFR-6: a backend that keeps a buffer it was handed and writes to it after returning must
        // not change what the caller observes. The double recovers the array behind the span and
        // keeps it — which a source can do without the unsafe keyword — then writes to it later.
        var source = new BufferKeepingSource();

        var result = source.GetBytes(count);

        result.AsSpan().IndexOfAnyExcept((byte)0x7E).Should().Be(-1, "the bytes the source wrote are what comes back");

        // Premise: the double did get hold of the buffer. If it could not, this test proves nothing.
        source.Kept.Should().NotBeNull("the double must recover the array it was handed for this test to mean anything");
        source.Kept.Should().NotBeSameAs(result, "the source must never be handed the array the caller receives");
        source.Kept.AsSpan().IndexOfAnyExcept((byte)0).Should().Be(-1,
            "the scratch buffer is cleared before GetBytes returns, so no second copy of the drawn bytes outlives the call");

        Array.Fill(source.Kept!, (byte)0xFF); // the late write

        result.AsSpan().IndexOfAnyExcept((byte)0x7E).Should().Be(-1,
            "a write through the kept buffer must not reach the array the caller holds");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(32)]
    [InlineData(4096)]
    public void GetBytes_SourceThatWritesThenThrows_LeavesNoDrawnBytesBehind(int count)
    {
        // NFR-3: a security postcondition holds even when caller-supplied code throws. The bytes
        // the source had already written must not survive in the scratch buffer.
        var thrown = new InvalidOperationException("failed after writing");
        var source = new BufferKeepingSource(thrown);

        var act = () => source.GetBytes(count);

        act.Should().Throw<InvalidOperationException>().Which.Should().BeSameAs(thrown);
        source.Kept.Should().NotBeNull("the double must recover the array it was handed for this test to mean anything");
        source.Kept.AsSpan().IndexOfAnyExcept((byte)0).Should().Be(-1,
            "the scratch buffer is cleared on the failure path too");
    }

    // ── NFR-4 ──

    [Fact]
    public void SharedDefaultSource_EightThreadsDrawingAtOnce_AllCompleteWithDistinctOutput()
    {
        // Dedicated threads released together by a barrier: eight callers are inside the source at
        // once whatever the machine's core count (a Parallel.For with a degree of eight may run on
        // fewer). Background threads, bounded waits and captured exceptions, so a regression fails
        // this test instead of hanging the run.
        const int threadCount = 8;
        const int opsPerThread = 100;
        var timeout = TimeSpan.FromSeconds(60);
        var source = new DefaultRandomSource();
        var outputs = new ConcurrentBag<byte[]>();
        var failures = new ConcurrentBag<Exception>();
        using var barrier = new Barrier(threadCount);

        var threads = Enumerable.Range(0, threadCount).Select(_ => new Thread(() =>
        {
            try
            {
                if (!barrier.SignalAndWait(timeout))
                    throw new TimeoutException("the other worker threads never arrived at the barrier");

                Span<byte> filled = stackalloc byte[32];
                for (var op = 0; op < opsPerThread; op++)
                {
                    outputs.Add(source.GetBytes(32));

                    source.Fill(filled);
                    outputs.Add(filled.ToArray());
                }
            }
            catch (Exception ex)
            {
                failures.Add(ex);
            }
        })
        { IsBackground = true }).ToList();

        threads.ForEach(thread => thread.Start());
        threads.Should().OnlyContain(thread => thread.Join(timeout), "every worker must finish");

        failures.Should().BeEmpty();
        outputs.Should().HaveCount(threadCount * opsPerThread * 2);
        outputs.Should().OnlyContain(output => output.Length == 32);
        // 1600 independent 32-byte draws: any two collide with probability 2^-256, so some pair
        // collides with probability below 2^-235. A generator whose state is corrupted by
        // concurrent callers repeats output far more often than that.
        outputs.Select(Convert.ToHexString).Distinct().Should().HaveCount(outputs.Count);
    }

    // ── Test doubles ──

    /// <summary>Records the length of every destination it is handed and writes nothing.</summary>
    private sealed class RecordingSource : IRandomSource
    {
        public List<int> FillLengths { get; } = [];

        public void Fill(Span<byte> destination) => FillLengths.Add(destination.Length);
    }

    /// <summary>Hands out a fixed byte sequence in order: what a test-vector double looks like.</summary>
    private sealed class ScriptedSource(byte[] script) : IRandomSource
    {
        private int _position;

        public void Fill(Span<byte> destination)
        {
            script.AsSpan(_position, destination.Length).CopyTo(destination);
            _position += destination.Length;
        }
    }

    /// <summary>The bug a hand-written source most easily has: it writes nothing at all.</summary>
    private sealed class SilentSource : IRandomSource
    {
        public void Fill(Span<byte> destination)
        {
        }
    }

    private sealed class ThrowingSource(Exception exception) : IRandomSource
    {
        public void Fill(Span<byte> destination) => throw exception;
    }

    /// <summary>Draws from itself, once, while filling.</summary>
    private sealed class ReentrantSource : IRandomSource
    {
        private bool _inside;

        public byte[]? Inner { get; private set; }

        public void Fill(Span<byte> destination)
        {
            if (_inside)
            {
                destination.Fill(0x22);
                return;
            }

            _inside = true;
            Inner = this.GetBytes(2);
            _inside = false;
            destination.Fill(0x11);
        }
    }

    /// <summary>
    /// Writes <c>0x7E</c> everywhere and keeps the array behind the span it was handed, the way a
    /// hostile source can: no <c>unsafe</c> keyword and no reflection, only
    /// <see cref="Unsafe"/> and <see cref="MemoryMarshal"/>. It relies on how the runtime lays out
    /// an array (a type word and a length word in front of the first element) and checks both
    /// before trusting them, so on a span that is not a whole <c>byte[]</c> it keeps nothing.
    /// </summary>
    private sealed class BufferKeepingSource(Exception? throwAfterWriting = null) : IRandomSource
    {
        private static readonly nint ByteArrayTypeWord = ReadTypeWord(new byte[1]);

        public byte[]? Kept { get; private set; }

        public void Fill(Span<byte> destination)
        {
            destination.Fill(0x7E);

            ref byte objectStart = ref ObjectStart(ref MemoryMarshal.GetReference(destination));
            var typeWord = Unsafe.ReadUnaligned<nint>(ref objectStart);
            var length = Unsafe.ReadUnaligned<int>(ref Unsafe.AddByteOffset(ref objectStart, (nint)IntPtr.Size));
            if (typeWord == ByteArrayTypeWord && length == destination.Length)
            {
                // A managed pointer to the first word of an object has the bits of a reference to it.
                var holder = new RefHolder { Reference = ref objectStart };
                Kept = Unsafe.As<RefHolder, ArrayHolder>(ref holder).Array;
            }

            if (throwAfterWriting is not null)
                throw throwAfterWriting;
        }

        private static nint ReadTypeWord(byte[] array) =>
            Unsafe.ReadUnaligned<nint>(ref ObjectStart(ref MemoryMarshal.GetArrayDataReference(array)));

        private static ref byte ObjectStart(ref byte firstElement) =>
            ref Unsafe.SubtractByteOffset(ref firstElement, (nint)(2 * IntPtr.Size));

        private ref struct RefHolder
        {
            public ref byte Reference;
        }

        // Never assigned by name: it is read through a reinterpreted RefHolder.
#pragma warning disable CS0649
        private struct ArrayHolder
        {
            public byte[]? Array;
        }
#pragma warning restore CS0649
    }
}
