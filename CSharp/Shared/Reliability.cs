using System.Numerics;

namespace Cryptopals;

/// <summary>Exact constants and retry budgets for a 2^-128 failure baseline.</summary>
public static class Reliability
{
    public const int SecurityBits = 128;
    public const int UniformRejectionAttempts = 256;
    public const int OperationRetryLimit = 256;
    public const int PrimalityRounds = 80;
    public const int PrimeCandidateLimit = 1 << 17;

    public static int CeilLog2(int value)
    {
        if (value < 1) throw new ArgumentException("Value must be positive.");
        int result = 0;
        for (int remaining = value - 1; remaining > 0; remaining >>= 1) result++;
        return result;
    }

    /// <summary>
    /// Miller-Rabin rounds allocating at most 2^-errorBits false acceptances
    /// across maxTests. Sampler and search exhaustion have separate budgets.
    /// </summary>
    public static int PrimalityRoundsForTests(int maxTests, int errorBits)
    {
        if (maxTests < 1 || errorBits < 1)
            throw new ArgumentException("Use positive test count and error bits.");
        return checked((errorBits + CeilLog2(maxTests) + 1) / 2);
    }

    public static int ByteRejectionAttempts(int outputCount)
    {
        if (outputCount < 0) throw new ArgumentException("Output count must be nonnegative.");
        return outputCount == 0 ? 0 : (SecurityBits + CeilLog2(outputCount) + 7) / 8;
    }

    /// <summary>Smallest n with (failure/total)^n at most 2^-securityBits.</summary>
    public static int RetryBudget(int failure, int total, int securityBits = SecurityBits)
    {
        if (failure < 0 || total < 1 || failure >= total || securityBits < 0)
            throw new ArgumentException("Use 0 <= failure < total and nonnegative security bits.");
        if (securityBits == 0 || failure == 0) return 1;
        BigInteger failed = 1;
        BigInteger outcomes = 1;
        BigInteger scale = BigInteger.One << securityBits;
        for (int attempts = 1; ; attempts++)
        {
            failed *= failure;
            outcomes *= total;
            if (failed * scale <= outcomes) return attempts;
        }
    }
}
