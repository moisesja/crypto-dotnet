using System.Security.Cryptography;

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
    /// The source never sees the array that is returned. It fills a scratch buffer in one
    /// <see cref="IRandomSource.Fill"/> call over the whole length; the bytes are then copied into
    /// a new array and the scratch buffer is cleared. So whatever the source does — including
    /// keeping hold of the buffer it was handed and writing to it later — the result is never
    /// <c>null</c>, never shorter or longer than <paramref name="count"/>, and never memory the
    /// source can reach. A byte the source leaves unwritten is zero, never leftover memory.
    /// </para>
    /// <para>
    /// The bytes themselves are the source's: see <see cref="IRandomSource"/> for what NetCrypto
    /// cannot check. An exception thrown by the source's <see cref="IRandomSource.Fill"/>
    /// propagates unchanged, and no array is returned.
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
    /// <exception cref="OutOfMemoryException">The process cannot allocate two buffers of
    /// <paramref name="count"/> bytes. The source is not called.</exception>
    public static byte[] GetBytes(this IRandomSource source, int count)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, Array.MaxLength);

        // Both buffers exist before the source runs, so an allocation failure cannot leave drawn
        // bytes behind. The source is handed the scratch buffer only: code that recovers the array
        // behind a span and keeps it (NFR-6) ends up holding a cleared buffer nobody reads, not
        // the array the caller goes on to use.
        var scratch = new byte[count];
        var bytes = new byte[count];
        try
        {
            source.Fill(scratch);
            scratch.CopyTo(bytes, 0);
            return bytes;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scratch);
        }
    }
}
