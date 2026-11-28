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
    /// The array is allocated here and filled by one <see cref="IRandomSource.Fill"/> call over
    /// its whole length. The source therefore never chooses a length and never returns a buffer:
    /// whatever it does, the result is never <c>null</c> and never shorter or longer than
    /// <paramref name="count"/>, and a byte the source leaves unwritten is zero, never leftover
    /// memory. The bytes themselves are the source's: see <see cref="IRandomSource"/> for what
    /// NetCrypto cannot check.
    /// </para>
    /// <para>
    /// The source sees the array only as a span, for the duration of that one call. A span
    /// cannot be stored, so an implementation written in memory-safe code has no way to keep the
    /// array or to change it after this method returns. That is the limit of the guarantee: an
    /// implementation that leaves memory safety (<c>unsafe</c> code, or the reinterpreting
    /// helpers of <see cref="System.Runtime.CompilerServices.Unsafe"/>) can read and write any
    /// memory in the process, this array included, and no managed API can prevent that.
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
        // code that leaves memory safety (it finds the adjacent array), so it bought nothing
        // and left a second copy of the drawn bytes to clear. See PRD FR-23 rule 3.
        var bytes = new byte[count];
        source.Fill(bytes);
        return bytes;
    }
}
