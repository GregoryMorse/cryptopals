using System.Numerics;

namespace Cryptopals.Set5;

public sealed record LucasNode(BigInteger Value, BigInteger Base, BigInteger[] Factors);

/// <summary>Exact P-1 primality certificates with recursively certified factors.</summary>
public static class PrimalityCertificate
{
    private static bool SmallPrime(BigInteger value)
    {
        if (value < 2 || value >= 1_000_000) return false;
        for (BigInteger divisor = 2; divisor <= value / divisor; divisor++)
            if (value % divisor == 0) return false;
        return true;
    }

    /// <summary>
    /// Each node's factors multiply to n-1. Its base has order divisible by
    /// every prime-power factor of n-1, so every prime divisor of n is at
    /// least n. Small leaf factors are established by exact trial division.
    /// </summary>
    public static bool VerifyLucas(IEnumerable<BigInteger> roots,
        IEnumerable<LucasNode> nodes, bool manual = false)
    {
        BigInteger[] requested = roots.ToArray();
        if (requested.Length == 0) return false;
        HashSet<BigInteger> certified = [];
        BigInteger Power(BigInteger value, BigInteger exponent, BigInteger modulus) =>
            manual ? Arithmetic.ModExp(value, exponent, modulus) : BigInteger.ModPow(value, exponent, modulus);
        BigInteger Gcd(BigInteger left, BigInteger right) => manual
            ? Arithmetic.ExtendedGcd(left, right).Gcd : BigInteger.GreatestCommonDivisor(left, right);
        foreach (LucasNode node in nodes)
        {
            BigInteger n = node.Value;
            BigInteger[] factors = node.Factors;
            if (n <= 2 || certified.Contains(n) || factors.Length == 0) return false;
            if (factors.Any(factor => !certified.Contains(factor) && !SmallPrime(factor))) return false;
            if (factors.Aggregate(BigInteger.One, (product, factor) => product * factor) != n - 1
                || Power(node.Base, n - 1, n) != 1) return false;
            if (factors.Distinct().Any(factor =>
                Gcd(Power(node.Base, (n - 1) / factor, n) - 1, n) != 1)) return false;
            certified.Add(n);
        }
        return requested.All(root => certified.Contains(root) || SmallPrime(root));
    }
}
