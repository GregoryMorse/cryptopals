namespace Cryptopals.Set3;

public sealed class SimulatedClock(uint now)
{
    public uint Now { get; private set; } = now;

    public void Advance(int seconds)
    {
        if (seconds < 0 || (ulong)Now + (uint)seconds > uint.MaxValue)
            throw new ArgumentException("Clock must stay within unsigned 32-bit Unix seconds.");
        Now += (uint)seconds;
    }
}

public sealed class TimestampOracle(SimulatedClock clock, IEntropy? entropy = null)
{
    private readonly SimulatedClock _clock = clock;
    private readonly IEntropy _entropy = entropy ?? new SecureEntropy();

    public uint Issue()
    {
        _clock.Advance(40 + _entropy.Below(961));
        var generator = new MT19937(_clock.Now);
        _clock.Advance(40 + _entropy.Below(961));
        return generator.NextUInt32();
    }
}

public static class Solution3_22
{
    public static uint[] RecentSeeds(uint output, uint now, int window = 2000)
    {
        if (window < 0)
            throw new ArgumentException("Search window must be nonnegative.");
        var matches = new List<uint>();
        long first = Math.Max(0, (long)now - window);
        for (long seed = now; seed >= first; seed--)
            if (new MT19937((uint)seed).NextUInt32() == output)
                matches.Add((uint)seed);
        return matches.ToArray();
    }

    public static uint[] Solve()
    {
        var clock = new SimulatedClock(1_700_000_000);
        var service = new TimestampOracle(clock, new FixtureEntropy("Timestamp seed"u8.ToArray()));
        uint output = service.Issue();
        return RecentSeeds(output, clock.Now);
    }

    public static bool Challenge22()
    {
        var entropy = new FixtureEntropy("Timestamp seed"u8.ToArray());
        uint expected = 1_700_000_000 + 40 + (uint)entropy.Below(961);
        return Solve().SequenceEqual([expected]);
    }
}
