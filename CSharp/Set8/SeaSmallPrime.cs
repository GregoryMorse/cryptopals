using System.Numerics;
using Cryptopals.Set5;

namespace Cryptopals.Set8;

/// <summary>
/// The explicit level-three Elkies/Atkin branch. Phi_3 coefficients are the
/// classical integer polynomial, not a computer-algebra service. Atkin's
/// modular-equation result requires ordinary reduction and nonspecial j, so
/// its candidate set is diagnostic until those hypotheses are certified.
/// </summary>
internal static class SeaSmallPrime
{
    private static readonly (int X, int Y, BigInteger Coefficient)[] Phi3Half =
    [
        (1, 0, BigInteger.Parse("1855425871872000000000")),
        (1, 1, BigInteger.Parse("-770845966336000000")),
        (2, 0, BigInteger.Parse("452984832000000")),
        (2, 1, BigInteger.Parse("8900222976000")),
        (2, 2, BigInteger.Parse("2587918086")),
        (3, 0, BigInteger.Parse("36864000")),
        (3, 1, BigInteger.Parse("-1069956")),
        (3, 2, BigInteger.Parse("2232")),
        (3, 3, -1),
        (4, 0, 1),
    ];

    internal static BigInteger CurveJ(BigInteger a, BigInteger b, BigInteger field)
    {
        BigInteger numerator = NumberTheory.Mod(4 * BigInteger.ModPow(a, 3, field), field);
        BigInteger denominator = NumberTheory.Mod(
            numerator + 27 * BigInteger.ModPow(b, 2, field), field);
        if (denominator.IsZero) throw new ArgumentException("Singular curve.");
        return NumberTheory.Mod(1728 * numerator * NumberTheory.Inverse(denominator, field), field);
    }

    internal static BigInteger[] ClassicalPhi3At(BigInteger j, BigInteger field)
    {
        BigInteger[] coefficients = new BigInteger[5];
        BigInteger[] powers = Enumerable.Range(0, 5)
            .Select(k => BigInteger.ModPow(NumberTheory.Mod(j, field), k, field)).ToArray();
        foreach (var (x, y, coefficient) in Phi3Half)
        {
            coefficients[y] = NumberTheory.Mod(coefficients[y] + coefficient * powers[x], field);
            if (x != y)
                coefficients[x] = NumberTheory.Mod(coefficients[x] + coefficient * powers[y], field);
        }
        return coefficients;
    }

    internal static int[]? FactorDegreesSquarefree(BigInteger[] polynomial, BigInteger field)
    {
        PolynomialField ring = new(field);
        BigInteger[] derivative = Enumerable.Range(1, polynomial.Length - 1)
            .Select(i => i * polynomial[i]).ToArray();
        if (ring.Gcd(polynomial, ring.Normalize(derivative)).Length != 1) return null;
        BigInteger[] y = [0, 1], iterate = y;
        Dictionary<int, int> counts = [];
        int degree = polynomial.Length - 1;
        for (int k = 1; k <= degree; k++)
        {
            iterate = ring.PowerMod(iterate, field, polynomial);
            int fixedPoints = ring.Gcd(polynomial, ring.Add(iterate, ring.Neg(y))).Length - 1;
            int accounted = counts.Where(pair => k % pair.Key == 0)
                .Sum(pair => pair.Key * pair.Value);
            if ((fixedPoints - accounted) % k != 0)
                throw new ArithmeticException("Invalid Frobenius orbit count.");
            counts[k] = (fixedPoints - accounted) / k;
        }
        int[] degrees = counts.SelectMany(pair => Enumerable.Repeat(pair.Key, pair.Value))
            .Order().ToArray();
        if (degrees.Sum() != degree)
            throw new ArithmeticException("Frobenius orbits do not cover Phi_3.");
        return degrees;
    }

    // 0 = infinity; 1, 2, 3 = (1,0), (1,1), (1,2) in P^1(F_3).
    private static int ProjectiveImage(int a, int b, int c, int d, int point)
    {
        int x = point == 0 ? 0 : 1;
        int y = point == 0 ? 1 : point - 1;
        int nextX = (a * x + b * y) % 3;
        int nextY = (c * x + d * y) % 3;
        return nextX == 0 ? 0 : 1 + nextY * nextX % 3;
    }

    private static HashSet<int> TraceCandidatesForCycleType(int determinant, int[] degrees)
    {
        HashSet<int> candidates = [];
        for (int a = 0; a < 3; a++)
        for (int b = 0; b < 3; b++)
        for (int c = 0; c < 3; c++)
        for (int d = 0; d < 3; d++)
        {
            if ((a * d - b * c + 9) % 3 != determinant) continue;
            bool[] seen = new bool[4];
            List<int> cycles = [];
            for (int start = 0; start < 4; start++)
            {
                if (seen[start]) continue;
                int length = 0, current = start;
                while (!seen[current])
                {
                    seen[current] = true;
                    current = ProjectiveImage(a, b, c, d, current);
                    length++;
                }
                cycles.Add(length);
            }
            if (cycles.Order().SequenceEqual(degrees)) candidates.Add((a + d) % 3);
        }
        return candidates;
    }

    internal static IReadOnlySet<int>? AtkinTraceCandidates3(
        BigInteger a, BigInteger b, BigInteger field)
    {
        if (field <= 3 || field % 3 == 0)
            throw new ArgumentException("Characteristic must be greater than and distinct from 3.");
        BigInteger j = CurveJ(a, b, field);
        if (j.IsZero || j == 1728 % field) return null;
        int[]? degrees = FactorDegreesSquarefree(ClassicalPhi3At(j, field), field);
        if (degrees is null) return null;
        HashSet<int> candidates = TraceCandidatesForCycleType((int)(field % 3), degrees);
        if (candidates.Count == 0)
            throw new ArithmeticException("Phi_3 cycle type is incompatible with Frobenius.");
        return candidates;
    }

    internal static int? ElkiesTraceResidue3(BigInteger a, BigInteger b, BigInteger field)
    {
        if (field <= 3 || field % 3 == 0)
            throw new ArgumentException("Characteristic must be greater than and distinct from 3.");
        PolynomialField ring = new(field);
        BigInteger[] psi = new DivisionPolynomials(field, a, b).Odd(3);
        BigInteger[] x = [0, 1];
        BigInteger[] fixedX = ring.Gcd(psi,
            ring.Add(ring.PowerMod(x, field, psi), ring.Neg(x)));
        if (fixedX.Length == 1) return null;
        BigInteger[] rhs = [NumberTheory.Mod(b, field), NumberTheory.Mod(a, field), 0, 1];
        BigInteger[] symbol = ring.PowerMod(rhs, (field - 1) / 2, fixedX);
        bool plus = ring.Gcd(fixedX, ring.Add(symbol, ring.Neg([1]))).Length > 1;
        bool minus = ring.Gcd(fixedX, ring.Add(symbol, [1])).Length > 1;
        if (!plus && !minus)
            throw new ArithmeticException("A rational 3-kernel has no Frobenius sign.");
        int positiveTrace = (int)NumberTheory.Mod(1 + field, 3);
        if (plus && minus && positiveTrace != (3 - positiveTrace) % 3)
            throw new ArithmeticException("Rational 3-kernels yield conflicting traces.");
        return plus ? positiveTrace : (3 - positiveTrace) % 3;
    }

    internal static bool SelfCheck()
    {
        if (!ClassicalPhi3At(0, 7).SequenceEqual(
            new BigInteger[] { 0, 1, 6, 5, 1 })) return false;
        for (int j = 0; j < 3; j++)
            if (!ClassicalPhi3At(j, 3).SequenceEqual(new BigInteger[]
                { j * j % 3, (3 - j) % 3, 0, (3 - j) % 3, 1 })) return false;
        foreach (int field in new[] { 5, 7, 11, 13, 17, 19, 23, 31, 37, 41, 43 })
        for (int a = 0; a < Math.Min(field, 5); a++)
        for (int b = 0; b < Math.Min(field, 5); b++)
        {
            if ((4 * a * a * a + 27 * b * b) % field == 0) continue;
            int exact = 1;
            for (int x = 0; x < field; x++)
            for (int y = 0; y < field; y++)
                if ((y * y - x * x * x - a * x - b) % field == 0) exact++;
            int trace = (field + 1 - exact + 3 * field) % 3;
            int? elkies = ElkiesTraceResidue3(a, b, field);
            IReadOnlySet<int>? atkin = AtkinTraceCandidates3(a, b, field);
            if (elkies.HasValue && elkies.Value != trace) return false;
            if (atkin is not null && !atkin.Contains(trace)) return false;
        }
        SchoofCount ordinary = Schoof.Count(2, 3, 2_147_483_647);
        SchoofCount hybrid = Schoof.CountWithLevelThreeElkies(2, 3, 2_147_483_647);
        IReadOnlySet<int>? publishedCandidates = AtkinTraceCandidates3(
            Curves.Weierstrass.A, Curves.Weierstrass.B, Curves.Field);
        return publishedCandidates is not null && publishedCandidates.SetEquals([0]) &&
            ElkiesTraceResidue3(Curves.Weierstrass.A, Curves.Weierstrass.B,
                Curves.Field) is null &&
            ordinary.Order == hybrid.Order && ordinary.Trace == hybrid.Trace &&
            ordinary.Residues.SequenceEqual(hybrid.Residues);
    }
}
