using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>
/// Manual integer and finite-field generators for the legacy SEA convention
/// G_ell(f(q), j(q^ell)) = 0, where f=(eta(q)/eta(q^ell))^(2s).
/// This is an eta-quotient relation, not the classical j-j modular polynomial.
/// Exact finite-series checks do not by themselves prove its global modular
/// interpretation or certify an isogeny kernel. See docs/RESEARCH_PAPERS.md.
/// </summary>
internal static class EtaModular
{
    internal enum NewtonOrder { Series, Polynomial }

    internal sealed record Relation(
        int Ell, int S, int PoleOrder, BigInteger[][] Coefficients,
        BigInteger? Modulus, int CheckedPositiveTerms)
    {
        // Low-first in both X and Y; coefficients[x][y] multiplies X^x Y^y.
        internal BigInteger[] Specialize(BigInteger j, BigInteger modulus)
        {
            if (modulus < 2) throw new ArgumentOutOfRangeException(nameof(modulus));
            if (Modulus is not null && Modulus != modulus)
                throw new ArgumentException("Cannot change the coefficient field.", nameof(modulus));
            return Coefficients.Select(row =>
            {
                BigInteger value = 0;
                for (int k = row.Length - 1; k >= 0; --k)
                    value = Mod(value * j + row[k], modulus);
                return value;
            }).ToArray();
        }
    }

    private static BigInteger Mod(BigInteger value, BigInteger modulus) =>
        (value % modulus + modulus) % modulus;

    private sealed class SeriesRing(BigInteger? modulus)
    {
        internal BigInteger Reduce(BigInteger value) =>
            modulus is { } m ? Mod(value, m) : value;

        internal BigInteger[] Multiply(BigInteger[] left, BigInteger[] right, int precision)
        {
            var result = new BigInteger[precision];
            for (int i = 0; i < Math.Min(left.Length, precision); ++i)
                if (!left[i].IsZero)
                    for (int j = 0; j < Math.Min(right.Length, precision - i); ++j)
                        if (!right[j].IsZero) result[i + j] += left[i] * right[j];
            return result.Select(Reduce).ToArray();
        }

        internal BigInteger[] Power(BigInteger[] value, int exponent, int precision)
        {
            var result = new BigInteger[precision];
            result[0] = 1;
            while (exponent != 0)
            {
                if ((exponent & 1) != 0) result = Multiply(result, value, precision);
                exponent >>= 1;
                if (exponent != 0) value = Multiply(value, value, precision);
            }
            return result;
        }

        internal BigInteger[] InverseUnit(BigInteger[] value, int precision)
        {
            if (value.Length == 0 || value[0] != 1)
                throw new ArgumentException("Expected a unit series with constant one.", nameof(value));
            var result = new BigInteger[precision];
            result[0] = 1;
            for (int n = 1; n < precision; ++n)
            {
                BigInteger total = 0;
                for (int i = 1; i < Math.Min(n + 1, value.Length); ++i)
                    total += value[i] * result[n - i];
                result[n] = Reduce(-total);
            }
            return result;
        }

        internal BigInteger Divide(BigInteger value, int divisor)
        {
            if (modulus is { } m)
            {
                // Handwritten extended Euclid; reject every nonunit denominator.
                BigInteger oldR = divisor, r = m, oldS = 1, s = 0;
                while (!r.IsZero)
                {
                    BigInteger q = oldR / r;
                    (oldR, r) = (r, oldR - q * r);
                    (oldS, s) = (s, oldS - q * s);
                }
                if (oldR != 1) throw new ArgumentException("Newton denominator is not a unit.");
                return Mod(value * oldS, m);
            }
            BigInteger quotient = BigInteger.DivRem(value, divisor, out BigInteger remainder);
            if (!remainder.IsZero) throw new ArithmeticException("Newton division is not exact.");
            return quotient;
        }
    }

    private static BigInteger[] EtaUnit(int precision)
    {
        var result = new BigInteger[precision];
        result[0] = 1;
        for (long k = 1; k * (3 * k - 1) / 2 < precision; ++k)
            foreach (long exponent in new[] { k * (3 * k - 1) / 2, k * (3 * k + 1) / 2 })
                if (exponent < precision) result[(int)exponent] = (k & 1) != 0 ? -1 : 1;
        return result;
    }

    private static BigInteger[] Substitute(BigInteger[] value, int degree, int precision)
    {
        var result = new BigInteger[precision];
        for (int n = 0; n < precision; n += degree) result[n] = value[n / degree];
        return result;
    }

    private static BigInteger[] JUnit(SeriesRing ring, int precision)
    {
        var e4 = new BigInteger[precision];
        e4[0] = 1;
        for (int divisor = 1; divisor < precision; ++divisor)
            for (int n = divisor; n < precision; n += divisor)
                e4[n] += 240 * (BigInteger)divisor * divisor * divisor;
        BigInteger[] eta24 = ring.Power(EtaUnit(precision), 24, precision);
        return ring.Multiply(ring.Power(e4, 3, precision), ring.InverseUnit(eta24, precision), precision);
    }

    private static List<BigInteger[]> ExtractJRows(
        SeriesRing ring, IReadOnlyList<BigInteger[]> series, int[] weights,
        BigInteger[][] jPowers, int precision)
    {
        var rows = new List<BigInteger[]>();
        for (int i = 0; i < series.Count; ++i)
        {
            BigInteger[] residual = (BigInteger[])series[i].Clone();
            var row = new BigInteger[weights[i] + 1];
            for (int degree = weights[i]; degree >= 0; --degree)
            {
                int shift = weights[i] - degree;
                BigInteger value = residual[shift];
                row[degree] = value;
                for (int k = 0; k < precision - shift; ++k)
                    residual[k + shift] = ring.Reduce(residual[k + shift] - value * jPowers[degree][k]);
            }
            if (residual.Any(value => !value.IsZero))
                throw new ArithmeticException("Eta relation has a nonzero finite-series residual.");
            rows.Add(row);
        }
        return rows;
    }

    internal static Relation Generate(
        int ell, BigInteger? modulus = null, int verificationTerms = 2,
        NewtonOrder newtonOrder = NewtonOrder.Series)
    {
        bool prime = ell >= 3 && (ell & 1) != 0;
        for (int d = 2; prime && d <= ell / d; ++d) prime = ell % d != 0;
        if (!prime) throw new ArgumentException("ell must be an odd prime.", nameof(ell));
        if (modulus is { } m && m < 2) throw new ArgumentOutOfRangeException(nameof(modulus));
        if (verificationTerms < 0) throw new ArgumentOutOfRangeException(nameof(verificationTerms));
        if (newtonOrder is not NewtonOrder.Series and not NewtonOrder.Polynomial)
            throw new ArgumentOutOfRangeException(nameof(newtonOrder));
        var ring = new SeriesRing(modulus);
        for (int divisor = 1; divisor <= ell + 1; ++divisor) ring.Divide(0, divisor);
        int s = 1;
        while (checked(s * (ell - 1)) % 12 != 0) ++s;
        int v = checked(s * (ell - 1) / 12);
        int precision = checked(v + 2 + verificationTerms), expanded = checked(ell * precision);
        BigInteger[] eta = EtaUnit(expanded);
        BigInteger[] quotient = ring.Multiply(
            eta, ring.InverseUnit(Substitute(eta, ell, expanded), expanded), expanded);
        BigInteger[] unit = ring.Power(quotient, 2 * s, expanded);
        BigInteger[] reciprocal = ring.InverseUnit(unit.Take(precision).ToArray(), precision);
        int[] weights = Enumerable.Range(0, ell + 2).Select(i => checked(i * v / ell)).ToArray();
        var fPower = new BigInteger[expanded];
        fPower[0] = 1;
        var reciprocalPower = new BigInteger[precision];
        reciprocalPower[0] = 1;
        var zeroPower = new BigInteger[precision];
        zeroPower[0] = ell + 1;
        var sums = new List<BigInteger[]> { zeroPower };
        for (int i = 1; i <= ell + 1; ++i)
        {
            fPower = ring.Multiply(fPower, unit, expanded);
            reciprocalPower = ring.Multiply(reciprocalPower, reciprocal, precision);
            var row = new BigInteger[precision];
            // ell*(n-weights[i])+i*v = ell*n+(i*v % ell), always below expanded.
            int sourceRemainder = checked(i * v) % ell;
            BigInteger exceptional = ring.Power([ell], s * i, 1)[0];
            for (int n = 0; n < precision; ++n)
            {
                int exponent = n - weights[i], source = checked(ell * n + sourceRemainder);
                row[n] += ell * fPower[source];
                if (exponent >= i * v) row[n] += exceptional * reciprocalPower[exponent - i * v];
                row[n] = ring.Reduce(row[n]);
            }
            sums.Add(row);
        }
        BigInteger[] jUnit = JUnit(ring, precision);
        BigInteger[][] jPowers = Enumerable.Range(0, v + 1)
            .Select(d => ring.Power(jUnit, d, precision)).ToArray();
        List<BigInteger[]> rows;
        if (newtonOrder == NewtonOrder.Polynomial)
        {
            List<BigInteger[]> powerSums = ExtractJRows(ring, sums, weights, jPowers, precision);
            rows = [new BigInteger[] { 1 }];
            for (int i = 1; i <= ell + 1; ++i)
            {
                var total = new BigInteger[weights[i] + 1];
                for (int j = 1; j <= i; ++j)
                {
                    BigInteger[] product = ring.Multiply(powerSums[j], rows[i - j], total.Length);
                    for (int k = 0; k < product.Length; ++k) total[k] += product[k];
                }
                rows.Add(total.Select(value => ring.Divide(-value, i)).ToArray());
            }
        }
        else
        {
            var one = new BigInteger[precision];
            one[0] = 1;
            var newton = new List<BigInteger[]> { one };
            for (int i = 1; i <= ell + 1; ++i)
            {
                var total = new BigInteger[precision];
                for (int j = 1; j <= i; ++j)
                {
                    int shift = weights[i] - weights[j] - weights[i - j];
                    BigInteger[] product = ring.Multiply(sums[j], newton[i - j], precision - shift);
                    for (int k = 0; k < product.Length; ++k) total[k + shift] += product[k];
                }
                newton.Add(total.Select(value => ring.Divide(-value, i)).ToArray());
            }
            rows = ExtractJRows(ring, newton, weights, jPowers, precision);
        }
        var canonical = new List<BigInteger[]>();
        foreach (BigInteger[] row in rows)
        {
            int length = row.Length;
            while (length > 0 && row[length - 1].IsZero) --length;
            canonical.Add(row.Take(length).ToArray());
        }
        canonical.Reverse();
        return new Relation(ell, s, v, canonical.ToArray(), modulus, precision - v - 1);
    }
}
