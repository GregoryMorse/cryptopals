using System.Numerics;
using Cryptopals.Set5;

namespace Cryptopals.Set8;

internal sealed record OrderCertificate(BigInteger CurveB, BigInteger ProposedOrder, EcPoint Witness,
    BigInteger GuaranteedPointOrder, BigInteger HasseIntervalWidth,
    BigInteger[] PrimeFactors);

/// <summary>
/// Checks a proposed curve order without enumerating the full curve. A point
/// whose order exceeds the Hasse interval permits only one group order.
/// </summary>
internal static class OrderCertificates
{
    internal static BigInteger IntegerSqrt(BigInteger value)
    {
        if (value < 0) throw new ArgumentException("Square root requires a nonnegative integer.");
        if (value < 2) return value;
        BigInteger estimate = BigInteger.One << checked((int)((value.GetBitLength() + 1) / 2));
        return IntegerSqrtFrom(value, estimate);
    }

    internal static BigInteger IntegerSqrtManual(BigInteger value)
    {
        if (value < 0) throw new ArgumentException("Square root requires a nonnegative integer.");
        if (value < 2) return value;
        return IntegerSqrtFrom(value, value);
    }

    private static BigInteger IntegerSqrtFrom(BigInteger value, BigInteger estimate)
    {
        while (true)
        {
            BigInteger next = (estimate + value / estimate) / 2;
            if (next >= estimate) return estimate;
            estimate = next;
        }
    }

    private static BigInteger RhoFactor(BigInteger value)
    {
        if (value.IsEven) return 2;
        for (int constant = 1; constant <= 64; constant++)
        {
            BigInteger slow = 2, fast = 2;
            for (int step = 0; step < 1 << 20; step++)
            {
                slow = (slow * slow + constant) % value;
                fast = (fast * fast + constant) % value;
                fast = (fast * fast + constant) % value;
                BigInteger divisor = BigInteger.GreatestCommonDivisor(BigInteger.Abs(slow - fast), value);
                if (divisor == 1) continue;
                if (divisor != value) return divisor;
                break;
            }
        }
        throw new InvalidOperationException("Bounded Pollard-rho factorization exhausted.");
    }

    internal static BigInteger[] FactorOrder(BigInteger order)
    {
        if (order < 2) throw new ArgumentException("Group order must exceed one.");
        List<BigInteger> factors = [];
        foreach (int small in NumberTheory.SmallPrimeFactors(order, 1 << 20))
        {
            while (order % small == 0)
            {
                factors.Add(small);
                order /= small;
            }
        }
        void Split(BigInteger remainder)
        {
            if (remainder == 1) return;
            if (Arithmetic.IsProbablePrime(remainder))
            {
                factors.Add(remainder);
                return;
            }
            BigInteger divisor = RhoFactor(remainder);
            Split(divisor);
            Split(remainder / divisor);
        }
        Split(order);
        factors.Sort();
        return [.. factors];
    }

    internal static OrderCertificate Certify(WeierstrassCurve curve, BigInteger proposedOrder,
        int candidateLimit = 1000)
    {
        if (proposedOrder < 2 || candidateLimit < 1)
            throw new ArgumentException("Invalid certificate search bounds.");
        BigInteger prime = curve.Prime;
        if (!Arithmetic.IsProbablePrime(prime)) throw new ArgumentException("Field must be prime.");
        if (NumberTheory.Mod(4 * BigInteger.Pow(curve.A, 3) +
            27 * BigInteger.Pow(curve.B, 2), prime) == 0)
            throw new ArgumentException("Curve must be nonsingular.");
        BigInteger root = IntegerSqrt(prime);
        if (BigInteger.Abs(prime + 1 - proposedOrder) > 2 * root + 1)
            throw new ArgumentException("Proposed order violates the Hasse bound.");
        BigInteger[] factors = FactorOrder(proposedOrder);
        if (factors.Aggregate(BigInteger.One, (product, factor) => product * factor) != proposedOrder)
            throw new ArithmeticException("Incomplete order factorization.");
        BigInteger width = 4 * root + 4;
        foreach (BigInteger x in Enumerable.Range(2, candidateLimit).Select(value => new BigInteger(value)))
        {
            EcPoint? point = curve.PointFromX(x);
            if (point is null || curve.Scale(point, proposedOrder) is not null) continue;
            BigInteger guaranteed = 1;
            foreach (BigInteger factor in factors.Distinct())
            {
                if (curve.Scale(point, proposedOrder / factor) is null) continue;
                BigInteger power = factor;
                while (proposedOrder % (power * factor) == 0) power *= factor;
                guaranteed *= power;
            }
            if (guaranteed > width)
                return new(curve.B, proposedOrder, point.Value, guaranteed, width, factors);
        }
        throw new InvalidOperationException("No Hasse-width-spanning point found.");
    }
}
