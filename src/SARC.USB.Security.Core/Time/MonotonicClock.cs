using System.Diagnostics;

namespace SARC.USB.Security.Core.Time;

/// <summary>
/// Monotonic elapsed-time source. Client-side lease expiry is measured with this clock only,
/// never with the wall clock, so changing the Windows system time has no effect on how long
/// an authorization lasts (requirement 22: protection against local clock manipulation).
/// </summary>
public interface IMonotonicClock
{
    /// <summary>Time elapsed since an arbitrary fixed origin. Never goes backwards.</summary>
    TimeSpan Now { get; }
}

/// <summary>
/// Stopwatch-based monotonic clock (QueryPerformanceCounter on Windows).
/// Behaviour across sleep/hibernate is NOT relied upon: sessions are terminated on suspend,
/// so no lease is ever evaluated across a power transition.
/// </summary>
public sealed class SystemMonotonicClock : IMonotonicClock
{
    private readonly long _origin = Stopwatch.GetTimestamp();

    public TimeSpan Now => Stopwatch.GetElapsedTime(_origin);
}
