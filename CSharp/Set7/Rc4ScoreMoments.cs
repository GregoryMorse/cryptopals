using System.Numerics;

namespace Cryptopals.Set7;

/// <summary>
/// Exact fixed-reference score-moment preflight checks. Statistical
/// qualification does not bound the chance that calibration rejects.
/// </summary>
public static class Rc4ScoreMoments
{
    public const long MinimumCalibrationSamples = 100L * (1L << 27);
    public const long TotalMinimumCalibrationSamples = 100L * (1L << 29);
    public const long EmpiricalInteriorMinimumSamples = 1L << 39;
    public static readonly BigInteger Scale = BigInteger.One << 64;

    public sealed record MomentCheck(
        int Shift,
        BigInteger WeightedSum,
        BigInteger WeightedSquareSum,
        bool RangePassed,
        bool MeanPassed,
        bool VariancePassed)
    {
        public bool Passed => RangePassed && MeanPassed && VariancePassed;
    }

    public sealed record RowCheck(
        int Position, BigInteger Samples, MomentCheck[] Checks, bool TotalCalibration = false)
    {
        public bool ObservedGuardPassed => Checks.All(check => check.Passed);
        public bool SampleBudgetMet => Samples >= (TotalCalibration
            ? TotalMinimumCalibrationSamples : MinimumCalibrationSamples);
    }

    public sealed record EmpiricalInteriorRowCheck(
        int Position, BigInteger Samples, MomentCheck[] Checks)
    {
        public bool ObservedGuardPassed => Checks.All(check => check.Passed);
        public bool SampleBudgetMet => Samples >= EmpiricalInteriorMinimumSamples;
    }

    /// <summary>
    /// Ceil 2^64 times U-1, where U=(a²+6ab+b²)/(4b(a+b)) bounds sqrt(a/b).
    /// U²-a/b=(a-b)^4/(16b²(a+b)²). Every operation is an exact integer.
    /// </summary>
    public static BigInteger UpperRootRatioWeight(BigInteger numerator, BigInteger denominator)
    {
        if (numerator <= 0 || denominator <= 0)
            throw new ArgumentOutOfRangeException(nameof(numerator),
                "RC4 reference counts must be positive.");
        BigInteger top = Scale * (numerator - denominator) * (numerator + 3 * denominator);
        BigInteger bottom = 4 * denominator * (numerator + denominator);
        BigInteger quotient = BigInteger.DivRem(top, bottom, out BigInteger remainder);
        return remainder > 0 ? quotient + 1 : quotient;
    }

    /// <summary>
    /// Reference and thresholds must be fixed before fresh calibration.
    /// The input is a known-keystream histogram; no cookie bytes are used.
    /// </summary>
    public static RowCheck CheckRow(IReadOnlyList<long> histogram, int position) =>
        CheckRowCore(histogram, position, totalCalibration: false);

    /// <summary>
    /// Full-rejection guard. Its total bound requires exact population
    /// interior inequalities, which observed passing checks do not establish.
    /// </summary>
    public static RowCheck CheckTotalRow(IReadOnlyList<long> histogram, int position) =>
        CheckRowCore(histogram, position, totalCalibration: true);

    /// <summary>
    /// Predeclared high-confidence test of the explicit Interior premise.
    /// Under fresh IID uniform-key sampling independent of the table used to
    /// choose weights, false certification across both rows occurs with
    /// probability at most 2^-130. The fitted paper table cannot certify itself.
    /// </summary>
    public static EmpiricalInteriorRowCheck CheckEmpiricalInteriorRow(
        IReadOnlyList<long> histogram, int position)
    {
        RowCheck baseline = CheckTotalRow(histogram, position);
        BigInteger firstBound = (position == 0
            ? -(3 * (BigInteger.One << 42) + (BigInteger.One << 41))
            : -((BigInteger.One << 43) + 3 * (BigInteger.One << 38))) * baseline.Samples;
        BigInteger secondBound = (position == 0
            ? 7 * (BigInteger.One << 107) - (BigInteger.One << 101)
            : 7 * (BigInteger.One << 106) - (BigInteger.One << 101)) * baseline.Samples;
        MomentCheck[] checks = baseline.Checks.Select(check => new MomentCheck(
            check.Shift, check.WeightedSum, check.WeightedSquareSum,
            check.RangePassed, check.WeightedSum <= firstBound,
            check.WeightedSquareSum <= secondBound)).ToArray();
        return new(position, baseline.Samples, checks);
    }

    private static RowCheck CheckRowCore(
        IReadOnlyList<long> histogram, int position, bool totalCalibration)
    {
        if (position is not (0 or 1))
            throw new ArgumentOutOfRangeException(nameof(position));
        if (histogram.Count != 256 || histogram.Any(value => value < 0))
            throw new ArgumentException("RC4 histogram requires 256 nonnegative counts.");
        BigInteger samples = histogram.Aggregate(BigInteger.Zero, (sum, value) => sum + value);
        if (samples.IsZero)
            throw new ArgumentException("RC4 moment check needs at least one sample.");
        var references = Solution7_56.ReferenceCounts();
        long[] reference = position == 0 ? references.Z16 : references.Z32;
        BigInteger meanBound = totalCalibration
            ? (position == 0 ? -(BigInteger.One << 43) : -3 * (BigInteger.One << 41)) * samples
            : (position == 0 ? -3 * (BigInteger.One << 42) : -(BigInteger.One << 43)) * samples;
        BigInteger squareBound = totalCalibration
            ? 15 * (BigInteger.One << (position == 0 ? 106 : 105)) * samples
            : 7 * (BigInteger.One << (position == 0 ? 107 : 106)) * samples;
        var checks = new MomentCheck[255];
        for (int shift = 1; shift < 256; shift++)
        {
            BigInteger sum = 0, squares = 0;
            bool range = true;
            for (int value = 0; value < 256; value++)
            {
                BigInteger weight = UpperRootRatioWeight(reference[value ^ shift], reference[value]);
                range &= BigInteger.Abs(weight) <= Scale / 16;
                sum += histogram[value] * weight;
                squares += histogram[value] * weight * weight;
            }
            checks[shift - 1] = new(shift, sum, squares, range,
                sum <= meanBound, squares <= squareBound);
        }
        return new(position, samples, checks, totalCalibration);
    }
}
