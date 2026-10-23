using System.Numerics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Cryptopals.Set7;

public readonly record struct ProbabilityGap(BigInteger Numerator, BigInteger Denominator);

public enum BiasEstimator { Mode, Likelihood, Correlation, Reference }

public sealed record BiasResult(byte[]? Recovered, byte[]? Candidate,
    BigInteger? SampleBudgetPerAlignment, int Alignments,
    long OracleQueries, (byte Z16, byte Z32)? CalibratedModes, bool CertifiedEmpirically)
{
    public BigInteger[]? ReferenceMargins { get; init; }
}

public sealed class Rc4CookieOracle(byte[]? secret = null, IEntropy? entropy = null)
{
    private readonly byte[] _secret = secret is null ? Solution7_56.Cookie.ToArray() : (byte[])secret.Clone();
    private readonly IEntropy _entropy = entropy ?? new SecureEntropy();
    public long Queries { get; private set; }

    public byte[] Encrypt(byte[] request)
    {
        checked { Queries++; }
        return Solution7_56.Rc4([.. request, .. _secret], _entropy.Bytes(16));
    }
}

public static class Solution7_56
{
    public static readonly byte[] Cookie = "BE SURE TO DRINK YOUR OVALTINE"u8.ToArray();
    public const int Z16Index = 15;
    public const int Z32Index = 31;
    public const byte Z16Bias = 0xf0;
    public const byte Z32Bias = 0xe0;
    public const string ReferenceTableSha256 =
        "de08d923f9b049a0f5a14fb1889c35dcff9d681989d9a4f7327c6598cbe6c9f9";
    public const long ReferenceConditionalSampleBudget = 1_016_985_400;
    public const int ReferenceLogScaleBits = 96;
    private const long ReferenceLogCenter = 1L << 37;
    private const int OddLcm = 45_045;

    public static (long[] Z16, long[] Z32) ReferenceCounts()
    {
        byte[] raw = File.ReadAllBytes(ChallengeData.PathTo("rc4_reference_z16_z32.tsv"));
        if (Convert.ToHexStringLower(SHA256.HashData(raw)) != ReferenceTableSha256)
            throw new InvalidDataException("RC4 reference table hash mismatch.");
        long[] z16 = new long[256], z32 = new long[256];
        bool[] seen16 = new bool[256], seen32 = new bool[256];
        using StringReader reader = new(Encoding.ASCII.GetString(raw));
        while (reader.ReadLine() is { } line)
        {
            if (line.Length == 0 || line[0] == '#') continue;
            string[] fields = line.Split('\t');
            if (fields.Length != 3) throw new InvalidDataException("Invalid RC4 reference row.");
            int position = int.Parse(fields[0], CultureInfo.InvariantCulture);
            int value = int.Parse(fields[1], CultureInfo.InvariantCulture);
            long count = long.Parse(fields[2], CultureInfo.InvariantCulture);
            if (value is < 0 or > 255 || count <= 0 || position is not (Z16Index or Z32Index))
                throw new InvalidDataException("Invalid RC4 reference row.");
            long[] row = position == Z16Index ? z16 : z32;
            bool[] seen = position == Z16Index ? seen16 : seen32;
            if (seen[value]) throw new InvalidDataException("Duplicate RC4 reference row.");
            row[value] = count;
            seen[value] = true;
        }
        if (seen16.Any(value => !value) || seen32.Any(value => !value) ||
            z16.Sum() != (1L << 45) || z32.Sum() != (1L << 45))
            throw new InvalidDataException("Incomplete RC4 reference table.");
        return (z16, z32);
    }

    /// <summary>Observable fresh-table bounds used by the selective Lean theorem.</summary>
    public static bool ReferenceObservedGuard(long[] row)
    {
        if (row.Length != 256 || row.Any(count => count < 0))
            throw new ArgumentException("RC4 reference guard needs 256 nonnegative counts.");
        if (row.Min() < 137_209_261_181 || row.Max() > 142_391_746_746 ||
            row.Sum() != 1L << 45)
            return false;
        long margin = ModeAndMargin(row).Margin;
        if (margin < 2_592_348_203) return false;
        for (int shift = 0; shift < 256; shift++)
        {
            long distance = 0;
            for (int value = 0; value < 256; value++)
                distance += Math.Abs(row[value ^ shift] - row[value]);
            if (distance > 82_427_965_852) return false;
        }
        return true;
    }

    /// <summary>Full-bin published-reference score; numerical certification is pending.</summary>
    public static byte ReferenceLikelihoodByte(long[] ciphertextCounts, long[] reference)
    {
        if (ciphertextCounts.Length != 256 || reference.Length != 256 ||
            ciphertextCounts.Any(count => count < 0) || reference.Any(count => count <= 0))
            throw new ArgumentException("RC4 reference scorer needs nonnegative samples and positive weights.");
        // A common log(2^37) cancels from every candidate. Centering keeps
        // score accumulation near zero and improves floating-point resolution.
        double[] logWeights = reference.Select(count => Math.Log((double)count / (1L << 37))).ToArray();
        byte best = 0;
        double bestScore = double.NegativeInfinity;
        for (int candidate = 0; candidate < 256; candidate++)
        {
            double score = 0;
            for (int value = 0; value < 256; value++)
                score += ciphertextCounts[value ^ candidate] * logWeights[value];
            if (score > bestScore)
            {
                best = (byte)candidate;
                bestScore = score;
            }
        }
        return best;
    }

    /// <summary>Floor 2^96 times eight terms of the centered log series.</summary>
    public static BigInteger ReferenceIntegerWeight(long count)
    {
        if (count <= 0) throw new ArgumentException("Reference count must be positive.");
        BigInteger numerator = (BigInteger)count - ReferenceLogCenter;
        BigInteger denominator = (BigInteger)count + ReferenceLogCenter;
        BigInteger polynomialNumerator = BigInteger.Zero;
        for (int odd = 1; odd <= 15; odd += 2)
            polynomialNumerator += (OddLcm / odd) *
                PowerManual(numerator, odd) * PowerManual(denominator, 15 - odd);
        polynomialNumerator *= 2;
        BigInteger polynomialDenominator = OddLcm * PowerManual(denominator, 15);
        BigInteger scaled = polynomialNumerator << ReferenceLogScaleBits;
        BigInteger quotient = BigInteger.DivRem(scaled, polynomialDenominator,
            out BigInteger remainder);
        return scaled.Sign < 0 && !remainder.IsZero ? quotient - 1 : quotient;
    }

    private static byte ReferenceIntegerLikelihoodByte(long[] ciphertextCounts,
        BigInteger[] weights)
        => ReferenceIntegerLikelihoodMargin(ciphertextCounts, weights).Candidate;

    private static (byte Candidate, BigInteger Margin) ReferenceIntegerLikelihoodMargin(
        long[] ciphertextCounts, BigInteger[] weights)
    {
        if (ciphertextCounts.Length != 256 || ciphertextCounts.Any(count => count < 0))
            throw new ArgumentException("RC4 reference scorer needs 256 nonnegative bins.");
        if (weights.Length != 256)
            throw new ArgumentException("RC4 reference scorer needs 256 weights.");
        byte best = 0;
        BigInteger bestScore = BigInteger.Zero;
        BigInteger[] scores = new BigInteger[256];
        for (int candidate = 0; candidate < 256; candidate++)
        {
            BigInteger score = BigInteger.Zero;
            for (int value = 0; value < 256; value++)
                score += ciphertextCounts[value ^ candidate] * weights[value];
            scores[candidate] = score;
            if (candidate == 0 || score > bestScore)
            {
                best = (byte)candidate;
                bestScore = score;
            }
        }
        BigInteger runnerUp = scores.Where((_, index) => index != best).Max();
        return (best, bestScore - runnerUp);
    }

    public static byte ReferenceIntegerLikelihoodByte(long[] ciphertextCounts,
        long[] reference)
    {
        if (reference.Length != 256)
            throw new ArgumentException("RC4 reference scorer needs 256 weights.");
        BigInteger[] weights = reference.Select(ReferenceIntegerWeight).ToArray();
        return ReferenceIntegerLikelihoodByte(ciphertextCounts, weights);
    }

    public static (byte Candidate, BigInteger Margin) ReferenceIntegerLikelihoodMargin(
        long[] ciphertextCounts, long[] reference)
    {
        if (reference.Length != 256)
            throw new ArgumentException("RC4 reference scorer needs 256 weights.");
        return ReferenceIntegerLikelihoodMargin(ciphertextCounts,
            reference.Select(ReferenceIntegerWeight).ToArray());
    }

    /// <summary>Explicit score, first-maximum and runner-up folds for the proof route.</summary>
    public static (byte Candidate, BigInteger Margin) ReferenceIntegerLikelihoodMarginManual(
        long[] ciphertextCounts, long[] reference)
    {
        if (ciphertextCounts.Length != 256 || reference.Length != 256)
            throw new ArgumentException("RC4 reference scorer needs two 256-bin histograms.");
        BigInteger[] weights = new BigInteger[256];
        for (int value = 0; value < 256; value++)
        {
            if (ciphertextCounts[value] < 0)
                throw new ArgumentException("RC4 counts must be nonnegative.");
            weights[value] = ReferenceIntegerWeight(reference[value]);
        }
        BigInteger[] scores = new BigInteger[256];
        byte winner = 0;
        for (int candidate = 0; candidate < 256; candidate++)
        {
            for (int value = 0; value < 256; value++)
                scores[candidate] += ciphertextCounts[value ^ candidate] * weights[value];
            if (scores[candidate] > scores[winner]) winner = (byte)candidate;
        }
        BigInteger runnerUp = scores[winner == 0 ? 1 : 0];
        for (int rival = 0; rival < 256; rival++)
            if (rival != winner && scores[rival] > runnerUp) runnerUp = scores[rival];
        return (winner, scores[winner] - runnerUp);
    }

    public static byte[] Rc4(byte[] data, byte[] key)
    {
        if (key.Length == 0) throw new ArgumentException("RC4 key must be nonempty.");
        byte[] state = Enumerable.Range(0, 256).Select(value => (byte)value).ToArray();
        int j = 0;
        for (int i = 0; i < 256; i++)
        {
            j = (j + state[i] + key[i % key.Length]) & 255;
            (state[i], state[j]) = (state[j], state[i]);
        }
        byte[] output = new byte[data.Length];
        int x = 0; j = 0;
        for (int offset = 0; offset < data.Length; offset++)
        {
            x = (x + 1) & 255;
            j = (j + state[x]) & 255;
            (state[x], state[j]) = (state[j], state[x]);
            output[offset] = (byte)(data[offset] ^ state[(state[x] + state[j]) & 255]);
        }
        return output;
    }

    /// <summary>The jointly uniform first 16 KSA swap indices of a 128-bit key.</summary>
    public static byte[] KsaFirstPivots(byte[] key)
    {
        if (key.Length != 16)
            throw new ArgumentException("RC4 pivot coordinates require a 16-byte key.");
        byte[] state = Enumerable.Range(0, 256).Select(value => (byte)value).ToArray();
        byte[] pivots = new byte[16];
        int j = 0;
        for (int i = 0; i < 16; i++)
        {
            j = (j + state[i] + key[i]) & 255;
            pivots[i] = (byte)j;
            (state[i], state[j]) = (state[j], state[i]);
        }
        return pivots;
    }

    /// <summary>Invert the first-16-pivot coordinates proved bijective in Lean.</summary>
    public static byte[] KeyFromKsaFirstPivots(byte[] pivots)
    {
        if (pivots.Length != 16)
            throw new ArgumentException("RC4 pivot coordinates require 16 swap indices.");
        byte[] state = Enumerable.Range(0, 256).Select(value => (byte)value).ToArray();
        byte[] key = new byte[16];
        int j = 0;
        for (int i = 0; i < 16; i++)
        {
            int pivot = pivots[i];
            key[i] = (byte)((pivot - j - state[i]) & 255);
            j = pivot;
            (state[i], state[j]) = (state[j], state[i]);
        }
        return key;
    }

    public static (byte[] Z16, byte[] Z32) CollectModes(Rc4CookieOracle oracle, long sampleCount, int length)
    {
        var histograms = CollectHistograms(oracle, sampleCount, length);
        return (histograms.Z16.Select(counts => ModeAndMargin(counts).Mode).ToArray(),
            histograms.Z32.Select(counts => ModeAndMargin(counts).Mode).ToArray());
    }

    public static (long[][] Z16, long[][] Z32) CollectHistograms(Rc4CookieOracle oracle, long sampleCount, int length)
    {
        if (sampleCount < 1) throw new ArgumentException("Sample count must be positive.");
        if (length is < 1 or > 32) throw new ArgumentException("z16/z32 alignment supports cookie lengths 1 through 32.");
        List<long[]> firstCounts = []; List<long[]> secondCounts = [];
        for (int index = 0; index < Math.Min(16, length); index++)
        {
            byte[] prefix = Enumerable.Repeat((byte)'A', Z16Index - index).ToArray();
            long[] first = new long[256]; long[] second = new long[256];
            for (long sample = 0; sample < sampleCount; sample++)
            {
                byte[] ciphertext = oracle.Encrypt(prefix);
                first[ciphertext[Z16Index]]++;
                if (index < length - 16) second[ciphertext[Z32Index]]++;
            }
            firstCounts.Add(first);
            if (index < length - 16)
                secondCounts.Add(second);
        }
        return (firstCounts.ToArray(), secondCounts.ToArray());
    }

    internal static (byte Mode, long Margin) ModeAndMargin(long[] counts)
    {
        if (counts.Length != 256) throw new ArgumentException("RC4 histogram needs 256 counts.");
        int winner = Enumerable.Range(0, 256).MaxBy(index => counts[index]);
        long runnerUp = Enumerable.Range(0, 256).Where(index => index != winner)
            .Max(index => counts[index]);
        return ((byte)winner, counts[winner] - runnerUp);
    }

    /// <summary>Paper Algorithm 4 with one calibration pseudocount per byte.</summary>
    public static byte LikelihoodByte(long[] ciphertextCounts, long[] keystreamCounts)
    {
        if (ciphertextCounts.Length != 256 || keystreamCounts.Length != 256 ||
            ciphertextCounts.Any(count => count < 0) || keystreamCounts.Any(count => count < 0) ||
            !ciphertextCounts.Any(count => count > 0) || !keystreamCounts.Any(count => count > 0))
            throw new ArgumentException("RC4 likelihood needs two nonempty 256-bin histograms.");
        double[] logWeights = keystreamCounts.Select(count => Math.Log(count + 1.0)).ToArray();
        byte best = 0;
        double bestScore = double.NegativeInfinity;
        for (int candidate = 0; candidate < 256; candidate++)
        {
            double score = 0;
            for (int value = 0; value < 256; value++)
                score += ciphertextCounts[value ^ candidate] * logWeights[value];
            if (score > bestScore)
            {
                best = (byte)candidate;
                bestScore = score;
            }
        }
        return best;
    }

    private static BigInteger PowerManual(BigInteger number, long exponent)
    {
        BigInteger result = BigInteger.One;
        while (exponent > 0)
        {
            if ((exponent & 1) != 0) result *= number;
            number *= number;
            exponent >>= 1;
        }
        return result;
    }

    /// <summary>Exact integer reference for the smoothed likelihood ranking.</summary>
    public static byte LikelihoodByteExact(long[] ciphertextCounts, long[] keystreamCounts)
    {
        if (ciphertextCounts.Length != 256 || keystreamCounts.Length != 256 ||
            ciphertextCounts.Any(count => count < 0) || keystreamCounts.Any(count => count < 0) ||
            !ciphertextCounts.Any(count => count > 0) || !keystreamCounts.Any(count => count > 0))
            throw new ArgumentException("RC4 likelihood needs two nonempty 256-bin histograms.");
        byte best = 0;
        BigInteger bestScore = BigInteger.MinusOne;
        for (int candidate = 0; candidate < 256; candidate++)
        {
            BigInteger score = BigInteger.One;
            for (int value = 0; value < 256; value++)
            {
                long exponent = ciphertextCounts[value ^ candidate];
                if (exponent != 0)
                    score *= PowerManual((BigInteger)keystreamCounts[value] + 1, exponent);
            }
            if (score > bestScore)
            {
                best = (byte)candidate;
                bestScore = score;
            }
        }
        return best;
    }

    /// <summary>Exact all-bin cross-correlation against an independent calibration.</summary>
    public static byte CorrelationByte(long[] ciphertextCounts, long[] keystreamCounts)
    {
        if (ciphertextCounts.Length != 256 || keystreamCounts.Length != 256 ||
            ciphertextCounts.Any(count => count < 0) || keystreamCounts.Any(count => count < 0) ||
            !ciphertextCounts.Any(count => count > 0) || !keystreamCounts.Any(count => count > 0))
            throw new ArgumentException("RC4 correlation needs two nonempty 256-bin histograms.");
        byte best = 0;
        BigInteger bestScore = BigInteger.MinusOne;
        for (int candidate = 0; candidate < 256; candidate++)
        {
            BigInteger score = BigInteger.Zero;
            for (int value = 0; value < 256; value++)
                score += (BigInteger)ciphertextCounts[value ^ candidate] * keystreamCounts[value];
            if (score > bestScore)
            {
                best = (byte)candidate;
                bestScore = score;
            }
        }
        return best;
    }

    public static bool CorrelationIsCertified(long[] ciphertextCounts, long[] keystreamCounts,
        ProbabilityGap radius)
    {
        if (radius.Numerator <= 0 || radius.Denominator <= 0 ||
            radius.Numerator > radius.Denominator)
            throw new ArgumentException("Use an exact radius in (0, 1].");
        if (ciphertextCounts.Length != 256 || keystreamCounts.Length != 256 ||
            ciphertextCounts.Any(count => count < 0) || keystreamCounts.Any(count => count < 0))
            throw new ArgumentException("RC4 correlation needs nonnegative 256-bin histograms.");
        BigInteger n = ciphertextCounts.Aggregate(BigInteger.Zero, (sum, count) => sum + count);
        if (n < 1 || keystreamCounts.Aggregate(BigInteger.Zero, (sum, count) => sum + count) != n)
            throw new ArgumentException("RC4 histograms need equal positive sample counts.");
        BigInteger a = radius.Numerator, d = radius.Denominator;
        if (n * a * a < 71 * d * d) return false;
        BigInteger[] scores = new BigInteger[256];
        for (int candidate = 0; candidate < 256; candidate++)
            for (int value = 0; value < 256; value++)
                scores[candidate] += (BigInteger)ciphertextCounts[value ^ candidate] *
                    keystreamCounts[value];
        int winner = 0;
        for (int candidate = 1; candidate < 256; candidate++)
            if (scores[candidate] > scores[winner]) winner = candidate;
        BigInteger runnerUp = BigInteger.MinusOne;
        for (int candidate = 0; candidate < 256; candidate++)
            if (candidate != winner && scores[candidate] > runnerUp) runnerUp = scores[candidate];
        return (scores[winner] - runnerUp) * d > 4 * a * n * n;
    }

    public static byte[] RecoverFromCorrelation(long[][] z16Counts, long[][] z32Counts,
        long[] key16, long[] key32, int length)
    {
        if (length is < 1 or > 32 || z16Counts.Length < Math.Min(16, length) ||
            z32Counts.Length < Math.Max(0, length - 16))
            throw new ArgumentException("Insufficient RC4 histograms.");
        byte[] result = new byte[length];
        for (int index = 0; index < Math.Min(16, length); index++)
            result[index] = CorrelationByte(z16Counts[index], key16);
        for (int index = 0; index < Math.Max(0, length - 16); index++)
            result[index + 16] = CorrelationByte(z32Counts[index], key32);
        return result;
    }

    public static byte[] RecoverFromLikelihood(long[][] z16Counts, long[][] z32Counts,
        long[] key16, long[] key32, int length)
    {
        if (length is < 1 or > 32 || z16Counts.Length < Math.Min(16, length) ||
            z32Counts.Length < Math.Max(0, length - 16))
            throw new ArgumentException("Insufficient RC4 histograms.");
        byte[] result = new byte[length];
        for (int index = 0; index < Math.Min(16, length); index++)
            result[index] = LikelihoodByte(z16Counts[index], key16);
        for (int index = 0; index < Math.Max(0, length - 16); index++)
            result[index + 16] = LikelihoodByte(z32Counts[index], key32);
        return result;
    }

    public static byte[] RecoverFromReference(long[][] z16Counts, long[][] z32Counts,
        long[] key16, long[] key32, int length)
    {
        if (length is < 1 or > 32 || z16Counts.Length < Math.Min(16, length) ||
            z32Counts.Length < Math.Max(0, length - 16))
            throw new ArgumentException("Insufficient RC4 histograms.");
        if (key16.Length != 256 || key32.Length != 256)
            throw new ArgumentException("RC4 reference scorer needs 256 weights.");
        BigInteger[] weights16 = key16.Select(ReferenceIntegerWeight).ToArray();
        BigInteger[] weights32 = key32.Select(ReferenceIntegerWeight).ToArray();
        byte[] result = new byte[length];
        for (int index = 0; index < Math.Min(16, length); index++)
            result[index] = ReferenceIntegerLikelihoodByte(z16Counts[index], weights16);
        for (int index = 0; index < Math.Max(0, length - 16); index++)
            result[index + 16] = ReferenceIntegerLikelihoodByte(z32Counts[index], weights32);
        return result;
    }

    public static (long[] Z16, long[] Z32) CalibrateKeystream(Rc4CookieOracle oracle, long sampleCount)
    {
        if (sampleCount < 1) throw new ArgumentException("Sample count must be positive.");
        long[] first = new long[256], second = new long[256];
        for (long sample = 0; sample < sampleCount; sample++)
        {
            byte[] stream = oracle.Encrypt(new byte[32]);
            first[stream[Z16Index]]++;
            second[stream[Z32Index]]++;
        }
        return (first, second);
    }

    public static bool ModeIsCertified(long[] histogram, int comparisons,
        int securityBits = Reliability.SecurityBits)
    {
        BigInteger samples = histogram.Aggregate(BigInteger.Zero, (sum, count) => sum + count);
        if (samples < 1 || comparisons < 1 || securityBits < 0)
            throw new ArgumentException("Invalid empirical confidence parameters.");
        long margin = ModeAndMargin(histogram).Margin;
        int ceilingLog2 = comparisons == 1 ? 0 : BitOperations.Log2((uint)(comparisons - 1)) + 1;
        return margin > 0 && (BigInteger)margin * margin >=
            (BigInteger)2 * samples * ((BigInteger)securityBits + ceilingLog2);
    }

    public static byte[] RecoverFromModes(byte[] z16Modes, byte[] z32Modes, int length,
        byte z16Bias = Z16Bias, byte z32Bias = Z32Bias)
    {
        if (length is < 1 or > 32 || z16Modes.Length < Math.Min(16, length))
            throw new ArgumentException("Insufficient z16 modes.");
        byte[] output = new byte[length];
        for (int index = 0; index < Math.Min(16, length); index++) output[index] = (byte)(z16Modes[index] ^ z16Bias);
        for (int offset = 0; offset < Math.Max(0, length - 16); offset++)
        {
            if (offset >= z32Modes.Length) throw new ArgumentException("Insufficient z32 modes.");
            output[offset + 16] = (byte)(z32Modes[offset] ^ z32Bias);
        }
        return output;
    }

    public static BigInteger HoeffdingSampleBudget(int recoveredBytes, ProbabilityGap minimumGap,
        int securityBits = Reliability.SecurityBits)
    {
        if (recoveredBytes is < 1 or > 32 || securityBits < 0 || minimumGap.Numerator <= 0 ||
            minimumGap.Numerator > minimumGap.Denominator)
            throw new ArgumentException("Use 1–32 bytes, valid bits, and an exact gap in (0, 1].");
        int histograms = recoveredBytes + (recoveredBytes <= 16 ? 1 : 2);
        int comparisons = histograms * 255;
        int ceilingLog2 = BitOperations.Log2((uint)(comparisons - 1)) + 1;
        BigInteger numerator = 2 * ((BigInteger)securityBits + ceilingLog2) *
            minimumGap.Denominator * minimumGap.Denominator;
        BigInteger denominator = minimumGap.Numerator * minimumGap.Numerator;
        return (numerator + denominator - 1) / denominator;
    }

    public static BigInteger TotalFailureSampleBudget(int recoveredBytes, ProbabilityGap minimumGap,
        int securityBits = Reliability.SecurityBits)
    {
        if (recoveredBytes is < 1 or > 32 || securityBits < 0 || minimumGap.Numerator <= 0 ||
            minimumGap.Numerator > minimumGap.Denominator)
            throw new ArgumentException("Use 1–32 bytes, valid bits, and an exact gap in (0, 1].");
        int histograms = recoveredBytes + (recoveredBytes <= 16 ? 1 : 2);
        int comparisons = histograms * 256 * 255;
        BigInteger exponent = (BigInteger)securityBits + 1 +
            BitOperations.Log2((uint)(comparisons - 1)) + 1;
        BigInteger numerator = minimumGap.Numerator;
        BigInteger denominator = minimumGap.Denominator;
        BigInteger sufficient = 8 * exponent * denominator * denominator +
            4 * numerator * denominator;
        return (sufficient - 1) / (numerator * numerator) + 1;
    }

    public static BigInteger CorrelationSampleBudget(ProbabilityGap minimumGap)
    {
        if (minimumGap.Numerator <= 0 || minimumGap.Denominator <= 0 ||
            minimumGap.Numerator > minimumGap.Denominator)
            throw new ArgumentException("Use an exact correlation gap in (0, 1].");
        BigInteger numerator = 32 * (Reliability.SecurityBits + 14) *
            minimumGap.Denominator * minimumGap.Denominator;
        return numerator / (minimumGap.Numerator * minimumGap.Numerator) + 1;
    }

    public static BigInteger CorrelationTotalFailureBudget(ProbabilityGap minimumGap)
    {
        if (minimumGap.Numerator <= 0 || minimumGap.Denominator <= 0 ||
            minimumGap.Numerator > minimumGap.Denominator)
            throw new ArgumentException("Use an exact correlation gap in (0, 1].");
        return 18176 * minimumGap.Denominator * minimumGap.Denominator /
            (minimumGap.Numerator * minimumGap.Numerator) + 1;
    }

    public static BiasResult Solve(long sampleCount = 0, Rc4CookieOracle? oracle = null,
        ProbabilityGap? minimumGap = null, BiasEstimator estimator = BiasEstimator.Mode,
        ProbabilityGap? correlationRadius = null)
    {
        byte[] vector = Rc4(new byte[32], Enumerable.Range(1, 16).Select(value => (byte)value).ToArray());
        if (Convert.ToHexStringLower(vector) != "9ac7cc9a609d1ef7b2932899cde41b97" +
            "5248c4959014126a6e8a84f11d1a9e1c")
            throw new InvalidOperationException("RC4 implementation failed the RFC 6229 vector.");
        if (sampleCount < 0) throw new ArgumentException("Sample count cannot be negative.");
        if (estimator is not (BiasEstimator.Mode or BiasEstimator.Likelihood or
            BiasEstimator.Correlation or BiasEstimator.Reference))
            throw new ArgumentException("Unknown RC4 estimator.");
        if (estimator != BiasEstimator.Mode && minimumGap is not null)
            throw new ArgumentException("The mode-gap budget does not certify this estimator.");
        if (estimator != BiasEstimator.Correlation && correlationRadius is not null)
            throw new ArgumentException("The correlation radius applies only to that estimator.");
        oracle ??= new Rc4CookieOracle();
        int length = oracle.Encrypt([]).Length;
        int runs = Math.Min(16, length) + (estimator == BiasEstimator.Reference ? 0 : 1);
        if (sampleCount > (long.MaxValue - oracle.Queries) / runs)
            throw new ArgumentOutOfRangeException(nameof(sampleCount),
                "The 17-run query count would exceed the signed 64-bit counter.");
        BigInteger? budget = estimator == BiasEstimator.Reference ?
            ReferenceConditionalSampleBudget :
            minimumGap is null ? null : TotalFailureSampleBudget(length, minimumGap.Value);
        if (sampleCount == 0)
            return new(null, null, budget, Math.Min(16, length), oracle.Queries, null, false);
        var histograms = CollectHistograms(oracle, sampleCount, length);
        var calibration = estimator == BiasEstimator.Reference ? ReferenceCounts() :
            CalibrateKeystream(oracle, sampleCount);
        byte bias16 = ModeAndMargin(calibration.Z16).Mode;
        byte bias32 = ModeAndMargin(calibration.Z32).Mode;
        byte[] firstModes = histograms.Z16.Select(counts => ModeAndMargin(counts).Mode).ToArray();
        byte[] secondModes = histograms.Z32.Select(counts => ModeAndMargin(counts).Mode).ToArray();
        List<long[]> required = [.. histograms.Z16, .. histograms.Z32, calibration.Z16];
        if (length > 16) required.Add(calibration.Z32);
        int comparisons = required.Count * 256 * 255;
        byte[] candidate = estimator switch
        {
            BiasEstimator.Mode => RecoverFromModes(firstModes, secondModes, length, bias16, bias32),
            BiasEstimator.Likelihood => RecoverFromLikelihood(histograms.Z16, histograms.Z32,
                calibration.Z16, calibration.Z32, length),
            BiasEstimator.Reference => RecoverFromReference(histograms.Z16, histograms.Z32,
                calibration.Z16, calibration.Z32, length),
            _ => RecoverFromCorrelation(histograms.Z16, histograms.Z32,
                calibration.Z16, calibration.Z32, length)
        };
        BigInteger plannedMargin = minimumGap is null ? BigInteger.Zero :
            (BigInteger)sampleCount * minimumGap.Value.Numerator / (2 * minimumGap.Value.Denominator);
        bool modeCertified = estimator == BiasEstimator.Mode && required.All(histogram =>
            ModeIsCertified(histogram, comparisons, Reliability.SecurityBits + 1) &&
            ModeAndMargin(histogram).Margin >= plannedMargin);
        bool correlationCertified = estimator == BiasEstimator.Correlation &&
            correlationRadius is not null &&
            histograms.Z16.All(histogram => CorrelationIsCertified(histogram,
                calibration.Z16, correlationRadius.Value)) &&
            histograms.Z32.All(histogram => CorrelationIsCertified(histogram,
                calibration.Z32, correlationRadius.Value));
        bool certified = modeCertified || correlationCertified;
        BigInteger[]? referenceMargins = null;
        if (estimator == BiasEstimator.Reference)
        {
            BigInteger[] weights16 = calibration.Z16.Select(ReferenceIntegerWeight).ToArray();
            BigInteger[] weights32 = calibration.Z32.Select(ReferenceIntegerWeight).ToArray();
            referenceMargins = [
                .. histograms.Z16.Select(histogram =>
                    ReferenceIntegerLikelihoodMargin(histogram, weights16).Margin),
                .. histograms.Z32.Select(histogram =>
                    ReferenceIntegerLikelihoodMargin(histogram, weights32).Margin)
            ];
        }
        return new(certified ? candidate : null, candidate, budget, Math.Min(16, length),
            oracle.Queries,
            estimator == BiasEstimator.Reference ? null : (bias16, bias32), certified)
        { ReferenceMargins = referenceMargins };
    }

    public static bool Challenge56()
    {
        BiasResult result = Solve();
        return result.Recovered is null && result.SampleBudgetPerAlignment is null &&
            HoeffdingSampleBudget(30, new(7, 160_000)) == 147_330_612_245 &&
            TotalFailureSampleBudget(30, new(7, 160_000)) == 626_938_866_939;
    }
}
