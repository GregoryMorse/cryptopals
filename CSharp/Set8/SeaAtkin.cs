using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>
/// Complete general Atkin candidate sets. The modular interpretation requires
/// ordinary reduction, which the counting controller must establish independently.
/// A squarefree specialization alone does not discharge that hypothesis.
/// </summary>
internal static class SeaAtkin
{
    internal sealed record Restriction(int Ell, int ProjectiveOrder, int[] Candidates);
    private readonly record struct Matrix(BigInteger A, BigInteger B, BigInteger C, BigInteger D);

    private static Matrix Multiply(Matrix x, Matrix y, int ell) => new(
        NumberTheory.Mod(x.A * y.A + x.B * y.C, ell), NumberTheory.Mod(x.A * y.B + x.B * y.D, ell),
        NumberTheory.Mod(x.C * y.A + x.D * y.C, ell), NumberTheory.Mod(x.C * y.B + x.D * y.D, ell));

    private static Matrix Power(Matrix value, int exponent, int ell)
    {
        Matrix result = new(1, 0, 0, 1);
        while (exponent != 0)
        {
            if ((exponent & 1) != 0) result = Multiply(result, value, ell);
            exponent >>= 1;
            if (exponent != 0) value = Multiply(value, value, ell);
        }
        return result;
    }

    private static bool IsScalar(Matrix value) =>
        value.B.IsZero && value.C.IsZero && value.A == value.D && !value.A.IsZero;

    internal static int[] PrimeDivisors(int value)
    {
        var factors = new List<int>();
        for (int divisor = 2; divisor <= value / divisor; ++divisor)
            if (value % divisor == 0)
            {
                factors.Add(divisor);
                while (value % divisor == 0) value /= divisor;
            }
        if (value > 1) factors.Add(value);
        return factors.ToArray();
    }

    internal static int[] CandidatesFromProjectiveOrder(int ell, BigInteger determinant, int order)
    {
        if (ell < 3 || !SchoofPrimes.TrialPrime(ell) || determinant % ell == 0)
            throw new ArgumentException("Expected an odd prime and nonzero determinant.");
        if (order < 2 || (ell + 1) % order != 0)
            throw new ArgumentException("Atkin projective order must divide ell+1 and exceed one.");
        determinant = NumberTheory.Mod(determinant, ell);
        int[] divisors = PrimeDivisors(order);
        var result = new List<int>();
        for (int trace = 0; trace < ell; ++trace)
        {
            if (PrimeField.LegendreManual((BigInteger)trace * trace - 4 * determinant, ell) != -1) continue;
            Matrix companion = new(0, NumberTheory.Mod(-determinant, ell), 1, trace);
            if (!IsScalar(Power(companion, order, ell))) continue;
            if (divisors.Any(q => IsScalar(Power(companion, order / q, ell)))) continue;
            result.Add(trace);
        }
        return result.ToArray();
    }

    private static BigInteger[] Compose(PolynomialField polys, BigInteger[] modulus,
        BigInteger[] polynomial, BigInteger[] value)
    {
        BigInteger[] result = [];
        for (int i = polynomial.Length - 1; i >= 0; --i)
            result = polys.Div(polys.Add(polys.Mul(result, value), [polynomial[i]]), modulus).Remainder;
        return result;
    }

    internal static int? EqualFactorDegree(BigInteger[] monic, BigInteger p, int ell)
    {
        if (monic.Length != ell + 2 || monic[^1] != 1) return null;
        var polys = new PolynomialField(p);
        BigInteger[] derivative = polys.Normalize(Enumerable.Range(1, monic.Length - 1)
            .Select(i => i * monic[i]));
        if (polys.Gcd(monic, derivative).Length != 1) return null;
        BigInteger[] x = [0, 1];
        var powers = new List<BigInteger[]> { polys.PowerMod(x, p, monic) };
        if (polys.Gcd(monic, polys.Add(powers[0], polys.Neg(x))).Length != 1) return null;
        BigInteger[] Frobenius(int iterations)
        {
            BigInteger[] result = x;
            int bit = 0;
            while (iterations != 0)
            {
                if (bit == powers.Count) powers.Add(Compose(polys, monic, powers[^1], powers[^1]));
                if ((iterations & 1) != 0) result = Compose(polys, monic, result, powers[bit]);
                ++bit;
                iterations >>= 1;
            }
            return result;
        }
        for (int order = 2; order <= ell + 1; ++order)
        {
            if ((ell + 1) % order != 0 || !Frobenius(order).SequenceEqual(x)) continue;
            foreach (int divisor in PrimeDivisors(order))
                if (polys.Gcd(monic, polys.Add(Frobenius(order / divisor), polys.Neg(x))).Length != 1)
                    return null;
            return order;
        }
        return null;
    }

    internal static Restriction? TraceRestriction(BigInteger a, BigInteger b, BigInteger p,
        int ell, bool integerRelation = false)
    {
        if (p <= 3 || ell < 3 || !SchoofPrimes.TrialPrime(ell) || p % ell == 0)
            throw new ArgumentException("Expected an odd auxiliary prime distinct from the characteristic.");
        BigInteger denominator = NumberTheory.Mod(4 * a * a * a + 27 * b * b, p);
        if (denominator.IsZero) throw new ArgumentException("Singular curve.");
        BigInteger j = NumberTheory.Mod(1728 * 4 * a * a * a * NumberTheory.Inverse(denominator, p), p);
        if (j.IsZero || j == 1728 % p) return null;
        EtaModular.Relation relation;
        try { relation = EtaModular.Generate(ell, integerRelation ? null : p); }
        catch (ArgumentException) { return null; }
        int? order = EqualFactorDegree(relation.Specialize(j, p), p, ell);
        if (order is null || !SeaProposal.AllRootsGuarded(relation, j, p)) return null;
        int[] candidates = CandidatesFromProjectiveOrder(ell, p, order.Value);
        return candidates.Length == 0 ? null : new Restriction(ell, order.Value, candidates);
    }
}
