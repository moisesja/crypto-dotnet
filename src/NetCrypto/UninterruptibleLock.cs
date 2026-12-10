namespace NetCrypto;

/// <summary>
/// Holds a monitor for a section that wipes secret material or takes a terminal state, which an
/// interrupt must not skip (FR-18, issue #122). Use it as
/// <c>using (UninterruptibleLock.Enter(gate)) { … }</c>.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="Monitor.Enter(object, ref bool)"/> throws <see cref="ThreadInterruptedException"/>
/// when the thread is interrupted while it waits, before the lock is taken, so a plain
/// <c>lock</c> body that wipes a key would not run at all. <see cref="Enter"/> keeps waiting
/// instead and remembers the interrupt. <see cref="Dispose"/> releases the lock and then
/// interrupts the current thread again, so the interrupt is delayed, never lost: the thread is
/// left as it would be had the interrupt arrived just after the section ended.
/// </para>
/// <para>
/// An interrupt cannot end this wait. Use it only where the wipe or the state change has to
/// happen, and never to hold the lock across a call into caller code.
/// </para>
/// </remarks>
internal readonly struct UninterruptibleLock : IDisposable
{
    private readonly object _gate;
    private readonly bool _interrupted;

    private UninterruptibleLock(object gate, bool interrupted)
    {
        _gate = gate;
        _interrupted = interrupted;
    }

    /// <summary>Takes <paramref name="gate"/>, waiting through any interrupt.</summary>
    internal static UninterruptibleLock Enter(object gate)
    {
        var interrupted = false;
        while (true)
        {
            var taken = false;
            try
            {
                Monitor.Enter(gate, ref taken);
            }
            catch (ThreadInterruptedException)
            {
                interrupted = true;
            }

            if (taken)
                return new UninterruptibleLock(gate, interrupted);
        }
    }

    /// <summary>Releases the lock, then re-raises an interrupt that arrived while waiting for it.</summary>
    public void Dispose()
    {
        Monitor.Exit(_gate);
        if (_interrupted)
            Thread.CurrentThread.Interrupt();
    }
}
