using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>Exact bounded auxiliary-prime selection, mirrored by the Lean source model.</summary>
internal static class SchoofPrimes
{
    internal static bool TrialPrime(int value)
    {
        if (value < 2) return false;
        for (int divisor = 2; divisor <= value / divisor; divisor++)
            if (value % divisor == 0) return false;
        return true;
    }

    internal static int NextPrime(int previous)
    {
        if (previous < 1) throw new ArgumentOutOfRangeException(nameof(previous));
        int upper = checked(2 * previous);
        for (int candidate = checked(previous + 1); candidate <= upper; candidate++)
            if (TrialPrime(candidate)) return candidate;
        throw new ArithmeticException("The bounded prime search contradicted Bertrand's theorem.");
    }

    internal static int[] SelectOdd(BigInteger field, BigInteger bound)
    {
        if (field < 5 || bound < 0)
            throw new ArgumentOutOfRangeException(nameof(bound),
                "Use a field of at least five and a nonnegative bound.");
        int fuel = checked((int)(2 * bound).GetBitLength());
        int previous = 2;
        BigInteger modulus = 1;
        List<int> primes = [];
        for (int step = 0; step < fuel; step++)
        {
            if (modulus > 2 * bound) return [.. primes];
            int prime = NextPrime(previous);
            if (prime == field) prime = NextPrime(prime);
            primes.Add(prime);
            previous = prime;
            modulus *= prime;
        }
        if (modulus > 2 * bound) return [.. primes];
        throw new ArithmeticException("The auxiliary-prime prefix exceeded its proved fuel bound.");
    }
}
