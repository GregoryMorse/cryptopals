using System.Numerics;

namespace Cryptopals.Set6;

public sealed record SearchBand(string Phase, BigInteger First, BigInteger Last,
    BigInteger? Accepted, BigInteger? Quotient = null);

public sealed record RefinementStep(BigInteger Multiplier, Interval[] Before,
    Interval[] After, int Queries);

/// <summary>Public attacker observations; no private exponent or oracle plaintext.</summary>
public sealed class BleichenbacherTrace
{
    public int InitialQueries { get; internal set; }
    public BigInteger BlindingFactor { get; internal set; }
    public List<SearchBand> Bands { get; } = [];
    public List<RefinementStep> Rounds { get; } = [];
}
