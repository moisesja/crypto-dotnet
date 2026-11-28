namespace NetCrypto;

/// <summary>
/// Operations NetCrypto provides on top of any <see cref="IRandomSource"/>.
/// </summary>
public static class RandomSourceExtensions
{
    /// <summary>
    /// Returns a new array of <paramref name="count"/> random bytes drawn from
    /// <paramref name="source"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The array is allocated here, zero-initialised, and filled by one
    /// <see cref="IRandomSource.Fill"/> call over its whole length. The source never chooses a
    /// length and never returns a buffer, so the result is never <c>null</c>, is exactly
    /// <paramref name="count"/> bytes long, and holds zero — never leftover memory — wherever the
    /// source wrote nothing. The bytes themselves are the source's: see
    /// <see cref="IRandomSource"/> for what NetCrypto cannot check.
    /// </para>
    /// <para>
    /// All of this assumes the source is memory-safe code. It sees the array only as a span, for
    /// the duration of that one call, and memory-safe code cannot store a span, so such a source
    /// cannot keep the array or change it after this method returns. A source that uses the
    /// runtime's unverifiable facilities — for example <c>unsafe</c> code, platform invoke,
    /// runtime code generation, or the unsafe helper APIs
    /// (<see cref="System.Runtime.CompilerServices.Unsafe"/>,
    /// <see cref="System.Runtime.InteropServices.MemoryMarshal"/>,
    /// <see cref="System.Runtime.InteropServices.Marshal"/>,
    /// <see cref="System.Runtime.InteropServices.GCHandle"/>); the list is not exhaustive — can
    /// read and write any memory in the process, this array and its length included, and nothing
    /// a managed library does can prevent that. An <see cref="IRandomSource"/> is trusted code.
    /// </para>
    /// <para>
    /// An exception thrown by the source's <see cref="IRandomSource.Fill"/> propagates unchanged,
    /// and no array is returned.
    /// </para>
    /// <para>
    /// This is the method that runs when the receiver is typed as <see cref="IRandomSource"/>,
    /// which is what a container hands out. A class that declares an instance method of the same
    /// name and is called through a variable of its own type runs its own method instead, and
    /// none of the above applies to it.
    /// </para>
    /// </remarks>
    /// <param name="source">The source to draw from.</param>
    /// <param name="count">The number of bytes to return. Zero returns an empty array.</param>
    /// <returns>A new array of exactly <paramref name="count"/> bytes.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="source"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="count"/> is negative or
    /// greater than <see cref="Array.MaxLength"/>.</exception>
    /// <exception cref="OutOfMemoryException">The process cannot allocate an array of
    /// <paramref name="count"/> bytes. The source is not called.</exception>
    public static byte[] GetBytes(this IRandomSource source, int count)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, Array.MaxLength);

        // Zero-initialised on purpose: whatever the source fails to write must not be leftover
        // memory. Filled in place: a copy through a scratch buffer was tried and does not stop
        // a source that leaves memory safety (it finds the adjacent array), so it bought nothing
        // and left a second copy of the drawn bytes to clear. See PRD FR-23 rule 3.
        var bytes = new byte[count];
        source.Fill(bytes);
        return bytes;
    }
}
