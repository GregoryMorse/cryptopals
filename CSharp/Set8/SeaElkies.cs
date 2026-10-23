using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>
/// General Elkies kernels from the legacy eta-quotient relation, its derivatives,
/// and the section-8 Weierstrass exponential/extraction algorithm. A proposed
/// order never enters the interface. Each accepted kernel is checked on the
/// small quotient and both Frobenius coordinates determine its signed eigenvalue.
/// Global modular/isogeny formalization remains a separate research obligation.
/// </summary>
internal static class SeaElkies
{
    internal sealed record Residue(int Ell, BigInteger ModularRoot, BigInteger[] Kernel,
        BigInteger TargetA, BigInteger TargetB, BigInteger CoordinateSum,
        int Eigenvalue, int Trace);

    private static BigInteger Partial(EtaModular.Relation relation,
        BigInteger x, BigInteger y, BigInteger p, int dx, int dy)
    {
        BigInteger result = 0;
        for (int i = dx; i < relation.Coefficients.Length; ++i)
            for (int j = dy; j < relation.Coefficients[i].Length; ++j)
            {
                BigInteger coefficient = relation.Coefficients[i][j];
                if (coefficient.IsZero) continue;
                for (int k = 0; k < dx; ++k) coefficient *= i - k;
                for (int k = 0; k < dy; ++k) coefficient *= j - k;
                result += coefficient * NumberTheory.PowModManual(x, i - dx, p)
                    * NumberTheory.PowModManual(y, j - dy, p);
            }
        return NumberTheory.Mod(result, p);
    }

    private static IEnumerable<(BigInteger A, BigInteger B, BigInteger Sum)> IsogenousCurves(
        BigInteger a, BigInteger b, BigInteger p, EtaModular.Relation relation, BigInteger g)
    {
        int ell = relation.Ell, s = relation.S;
        BigInteger M(BigInteger v) => NumberTheory.Mod(v, p);
        BigInteger Inv(BigInteger v) => NumberTheory.Inverse(v, p);
        BigInteger Power(BigInteger v, int n) => NumberTheory.PowModManual(v, n, p);
        BigInteger e4 = M(-a * Inv(3)), e6 = M(-b * Inv(2));
        BigInteger delta = M((e4 * e4 * e4 - e6 * e6) * Inv(1728));
        BigInteger j = M(e4 * e4 * e4 * Inv(delta));
        BigInteger eg = Partial(relation, g, j, p, 1, 0), ej = Partial(relation, g, j, p, 0, 1);
        BigInteger exy = Partial(relation, g, j, p, 1, 1);
        BigInteger dg = M(g * eg), dj = M(j * ej);
        BigInteger deltaL = M(delta * Power(g, 12 / s) * Inv(Power(ell, 12)));
        BigInteger jDot = M(-e4 * e4 * e6 * Inv(delta));
        if (dj.IsZero)
        {
            // Differentiate Phi(g,j)=0 twice; its j-j partial need not vanish.
            BigInteger e2Dot = M(12 * Partial(relation, g, j, p, 0, 2)
                * jDot * jDot * Inv(s * dg));
            BigInteger e4L = M((e4 + 12 * e2Dot) * Inv((BigInteger)ell * ell));
            BigInteger jL = M(e4L * e4L * e4L * Inv(deltaL));
            BigInteger? root = PrimeField.SquareRootManual((jL - 1728) * deltaL, p, checked((int)p.GetBitLength()));
            if (root is null) yield break;
            BigInteger aL = M(-3 * Power(ell, 4) * e4L);
            foreach (BigInteger bL in new[] { M(2 * Power(ell, 6) * root.Value),
                         M(-2 * Power(ell, 6) * root.Value) }.Distinct().Order())
                yield return (aL, bL, 0);
            yield break;
        }
        BigInteger e2 = M(-12 * e6 * dj * Inv(s * e4 * dg));
        BigInteger gDot = M(-s * Inv(12) * e2 * g);
        BigInteger e0 = M(e6 * Inv(e4 * e2));
        BigInteger dgDot = M(gDot * eg + g * (gDot * Partial(relation, g, j, p, 2, 0) + jDot * exy));
        BigInteger djDot = M(jDot * ej + j * (jDot * Partial(relation, g, j, p, 0, 2) + gDot * exy));
        BigInteger e0Dot = M((-s * dgDot * Inv(12) - e0 * djDot) * Inv(dj));
        BigInteger e4Target = M((e4 - e2 * (12 * e0Dot * Inv(e0) + 6 * e4 * e4 * Inv(e6)
            - 4 * e6 * Inv(e4)) + e2 * e2) * Inv((BigInteger)ell * ell));
        BigInteger jTarget = M(e4Target * e4Target * e4Target * Inv(deltaL));
        BigInteger f = M(Power(ell, s) * Inv(g));
        BigInteger fDot = M(s * e2 * f * Inv(12));
        BigInteger jTargetDot = M(-fDot * Partial(relation, f, jTarget, p, 1, 0)
            * Inv(ell * Partial(relation, f, jTarget, p, 0, 1)));
        BigInteger e6Target = M(-e4Target * jTargetDot * Inv(jTarget));
        yield return (M(-3 * Power(ell, 4) * e4Target),
            M(-2 * Power(ell, 6) * e6Target), M(-ell * e2 * Inv(2)));
    }

    private static BigInteger[] WeierstrassCoefficients(int terms, BigInteger a, BigInteger b, BigInteger p)
    {
        var c = new BigInteger[terms + 1];
        if (terms >= 1) c[1] = NumberTheory.Mod(-a * NumberTheory.Inverse(5, p), p);
        if (terms >= 2) c[2] = NumberTheory.Mod(-b * NumberTheory.Inverse(7, p), p);
        for (int k = 3; k <= terms; ++k)
        {
            BigInteger sum = 0;
            for (int h = 1; h < k - 1; ++h) sum += c[h] * c[k - 1 - h];
            c[k] = NumberTheory.Mod(3 * sum * NumberTheory.Inverse((BigInteger)(k - 2) * (2 * k + 3), p), p);
        }
        if (!c.SequenceEqual(WeierstrassCoefficientsFromOde(terms, a, b, p)))
            throw new InvalidOperationException("Weierstrass coefficient routes disagree.");
        return c;
    }

    private static BigInteger[] WeierstrassCoefficientsFromOde(
        int terms, BigInteger a, BigInteger b, BigInteger p)
    {
        // For U(t) = t*wp(z), t=z^2: (t U' - U)^2 = U^3 + a*t^2*U + b*t^3.
        var unit = new BigInteger[terms + 2];
        var differential = new BigInteger[terms + 2];
        unit[0] = 1;
        differential[0] = -1;
        for (int n = 2; n < unit.Length; ++n)
        {
            BigInteger left = 0, cube = 0;
            for (int i = 1; i < n; ++i)
                left += differential[i] * differential[n - i];
            for (int i = 0; i <= n; ++i)
                for (int j = 0; j <= n - i; ++j)
                    cube += unit[i] * unit[j] * unit[n - i - j];
            unit[n] = NumberTheory.Mod((left - cube - a * unit[n - 2]
                - (n == 3 ? b : 0)) * NumberTheory.Inverse(2 * n + 1, p), p);
            differential[n] = NumberTheory.Mod((n - 1) * unit[n], p);
        }
        var coefficients = new BigInteger[terms + 1];
        Array.Copy(unit, 2, coefficients, 1, terms);
        return coefficients;
    }

    private static BigInteger[] TruncatedMultiply(
        BigInteger[] left, BigInteger[] right, int precision, BigInteger p)
    {
        var result = new BigInteger[precision];
        for (int i = 0; i < Math.Min(left.Length, precision); ++i)
            for (int j = 0; j < Math.Min(right.Length, precision - i); ++j)
                result[i + j] += left[i] * right[j];
        return result.Select(v => NumberTheory.Mod(v, p)).ToArray();
    }

    internal static BigInteger[] KernelFromIsogenousCurve(int ell, BigInteger a, BigInteger b,
        BigInteger targetA, BigInteger targetB, BigInteger coordinateSum, BigInteger p)
    {
        if (ell < 3 || !SchoofPrimes.TrialPrime(ell) || p <= 3 || p % ell == 0)
            throw new ArgumentException("Expected an odd auxiliary prime distinct from the characteristic.");
        int d = (ell - 1) / 2;
        BigInteger[] c = WeierstrassCoefficients(d - 1, a, b, p);
        BigInteger[] target = WeierstrassCoefficients(d - 1, targetA, targetB, p);
        var y = new BigInteger[d + 1];
        y[1] = NumberTheory.Mod(-coordinateSum, p);
        for (int k = 1; k < d; ++k)
            y[k + 1] = NumberTheory.Mod((ell * c[k] - target[k])
                * NumberTheory.Inverse((BigInteger)(2 * k + 1) * (2 * k + 2), p), p);
        var h = new BigInteger[d + 1];
        h[0] = 1;
        for (int n = 1; n <= d; ++n)
        {
            BigInteger sum = 0;
            for (int k = 1; k <= n; ++k) sum += k * y[k] * h[n - k];
            h[n] = NumberTheory.Mod(sum * NumberTheory.Inverse(n, p), p);
        }
        BigInteger[] wpUnit = [1, 0, .. c.Skip(1)];
        var one = new BigInteger[d + 1];
        one[0] = 1;
        var powers = new List<BigInteger[]> { one };
        for (int degree = 1; degree <= d; ++degree)
            powers.Add(TruncatedMultiply(powers[^1], wpUnit, d + 1, p));
        var kernel = new BigInteger[d + 1];
        BigInteger[] residual = (BigInteger[])h.Clone();
        for (int degree = d; degree >= 0; --degree)
        {
            int shift = d - degree;
            BigInteger coefficient = residual[shift];
            kernel[degree] = coefficient;
            for (int k = 0; k < d + 1 - shift; ++k)
                residual[k + shift] = NumberTheory.Mod(residual[k + shift]
                    - coefficient * powers[degree][k], p);
        }
        if (residual.Any(v => !v.IsZero) || kernel[^1] != 1)
            throw new ArithmeticException("Kernel-series extraction failed.");
        return kernel;
    }

    /// <summary>
    /// Recover the normalized Vélu target from a monic cyclic x-kernel.
    /// Newton's first three power sums avoid factoring the polynomial.
    /// </summary>
    internal static (BigInteger A, BigInteger B, BigInteger Sum) VeluTargetFromKernel(
        BigInteger a, BigInteger b, BigInteger[] kernel, BigInteger p)
    {
        if (p <= 3 || kernel.Length < 2 || NumberTheory.Mod(kernel[^1], p) != 1)
            throw new ArgumentException("Expected a positive-degree monic kernel.");
        int d = kernel.Length - 1;
        BigInteger c1 = NumberTheory.Mod(kernel[d - 1], p);
        BigInteger c2 = d >= 2 ? NumberTheory.Mod(kernel[d - 2], p) : 0;
        BigInteger c3 = d >= 3 ? NumberTheory.Mod(kernel[d - 3], p) : 0;
        BigInteger s1 = NumberTheory.Mod(-c1, p);
        BigInteger s2 = NumberTheory.Mod(c1 * c1 - 2 * c2, p);
        BigInteger s3 = NumberTheory.Mod(-c1 * s2 - c2 * s1 - 3 * c3, p);
        return (
            NumberTheory.Mod(a - 5 * (6 * s2 + 2 * a * d), p),
            NumberTheory.Mod(b - 7 * (10 * s3 + 6 * a * s1 + 4 * b * d), p),
            s1);
    }

    private static TorsionElement KernelAtPoint(TorsionRing ring, BigInteger[] kernel, TorsionPoint point)
    {
        TorsionElement zSquared = ring.Mul(point.Z, point.Z), zPower = ring.One;
        TorsionElement value = ring.Scale(ring.One, kernel[^1]);
        for (int i = kernel.Length - 2; i >= 0; --i)
        {
            zPower = ring.Mul(zPower, zSquared);
            value = ring.Add(ring.Mul(value, point.X), ring.Scale(zPower, kernel[i]));
        }
        return value;
    }

    private static int? SignedEigenvalue(TorsionRing ring, BigInteger p, int ell, BigInteger[] kernel)
    {
        try
        {
            TorsionPoint point = new(ring.X, ring.Y, ring.One);
            TorsionElement xp = ring.Power(ring.X, p);
            TorsionElement yp = ring.Power(ring.Y, p);
            TorsionPoint frobenius = new(xp, yp, ring.One), current = point;
            var matches = new List<int>();
            for (int scalar = 1; scalar <= (ell - 1) / 2; ++scalar)
            {
                TorsionElement closed = KernelAtPoint(ring, kernel, current);
                if (closed.Constant.Length != 0 || closed.TimesY.Length != 0) return null;
                if (ring.SamePoint(frobenius, current)) matches.Add(scalar);
                TorsionPoint opposite = new(current.X, ring.Neg(current.Y), current.Z);
                if (ring.SamePoint(frobenius, opposite)) matches.Add(ell - scalar);
                if (scalar < (ell - 1) / 2) current = ring.AddPoints(current, point);
            }
            return matches.Count == 1 ? matches[0] : null;
        }
        catch (TorsionSplitRequired split)
        {
            int?[] values = ring.Split(split.Value).Select(child => SignedEigenvalue(child, p, ell, kernel))
                .Distinct().ToArray();
            return values.Length == 1 ? values[0] : null;
        }
    }

    internal static int? CheckedKernelEigenvalue(BigInteger a, BigInteger b, BigInteger p,
        int ell, BigInteger[] kernel)
    {
        if (p <= 3 || ell < 3 || !SchoofPrimes.TrialPrime(ell) || p % ell == 0)
            throw new ArgumentException("Expected an odd auxiliary prime distinct from the characteristic.");
        if (NumberTheory.Mod(4 * a * a * a + 27 * b * b, p).IsZero)
            throw new ArgumentException("Singular curve.");
        if (kernel.Length != (ell - 1) / 2 + 1 || kernel[^1] != 1) return null;
        var polys = new PolynomialField(p);
        BigInteger[] derivative = polys.Normalize(Enumerable.Range(1, kernel.Length - 1)
            .Select(i => i * kernel[i]));
        BigInteger[] cubic = [NumberTheory.Mod(b, p), NumberTheory.Mod(a, p), 0, 1];
        if (polys.Gcd(kernel, derivative).Length != 1 ||
            polys.Gcd(kernel, cubic).Length != 1)
            return null;
        if (!UnitBezoutCertificate(polys, derivative, kernel) ||
            !UnitBezoutCertificate(polys, cubic, kernel))
            return null;
        int? eigenvalue = SignedEigenvalue(new TorsionRing(p, a, b, kernel), p, ell, kernel);
        // The division-polynomial factor check certifies prime-order torsion
        // for every kernel root, making a separate scalar guard redundant.
        return eigenvalue is not null && KernelDividesDivisionPolynomial(a, b, p, ell, kernel)
            ? eigenvalue
            : null;
    }

    private static bool UnitBezoutCertificate(PolynomialField field,
        BigInteger[] value, BigInteger[] kernel)
    {
        BigInteger[] inverse;
        try { inverse = field.InverseMod(value, kernel); }
        catch (DivideByZeroException) { return false; }
        BigInteger[] product = field.MulReference(value, inverse);
        var (quotient, remainder) = field.Div(product, kernel);
        return remainder.SequenceEqual(new BigInteger[] { 1 }) &&
            field.Add(field.MulReference(kernel, quotient), [1]).SequenceEqual(product);
    }

    internal static bool KernelDividesDivisionPolynomial(BigInteger a, BigInteger b, BigInteger p,
        int ell, BigInteger[] kernel)
    {
        if (p <= 3 || ell < 3 || !SchoofPrimes.TrialPrime(ell) || p % ell == 0)
            throw new ArgumentException("Expected an odd auxiliary prime distinct from the characteristic.");
        if (kernel.Length == 0) return false;
        var field = new PolynomialField(p);
        BigInteger[] polynomial = new DivisionPolynomials(p, a, b).Odd(ell);
        var (quotient, remainder) = field.Div(polynomial, kernel);
        return remainder.Length == 0 && field.MulReference(quotient, kernel)
            .SequenceEqual(field.Normalize(polynomial));
    }

    internal static Residue? TraceResidue(BigInteger a, BigInteger b, BigInteger p, int ell,
        bool integerRelation = false)
    {
        if (p <= 3 || ell < 3 || !SchoofPrimes.TrialPrime(ell) || p % ell == 0)
            throw new ArgumentException("Expected an odd auxiliary prime distinct from the characteristic.");
        BigInteger denominator = NumberTheory.Mod(4 * a * a * a + 27 * b * b, p);
        if (denominator.IsZero) throw new ArgumentException("Singular curve.");
        // The accepted quotient-coefficient certificate uses local precision
        // max(7, ell); exact Schoof completes the remaining characteristics.
        if (p <= 7 || p <= ell) return null;
        BigInteger j = NumberTheory.Mod(1728 * 4 * a * a * a * NumberTheory.Inverse(denominator, p), p);
        if (j.IsZero || j == 1728 % p) return null;
        EtaModular.Relation relation;
        BigInteger[] roots;
        try
        {
            relation = EtaModular.Generate(ell, integerRelation ? null : p);
            var polys = new PolynomialField(p);
            BigInteger[] specialized = relation.Specialize(j, p);
            BigInteger[] fixedPart = polys.Gcd(specialized,
                polys.Add(polys.PowerMod([0, 1], p, specialized), polys.Neg([0, 1])));
            if (fixedPart.Length == 2) roots = [NumberTheory.Mod(-fixedPart[0], p)];
            else if (fixedPart.Length == 3)
            {
                BigInteger? root = PrimeField.SquareRootManual(fixedPart[1] * fixedPart[1] - 4 * fixedPart[0], p,
                    checked((int)p.GetBitLength()));
                if (root is null) return null;
                roots = new[] { -1, 1 }.Select(sign => NumberTheory.Mod(
                    (-fixedPart[1] + sign * root.Value) * NumberTheory.Inverse(2, p), p))
                    .Distinct().Order().ToArray();
            }
            else return null;
        }
        catch (ArgumentException) { return null; }
        catch (SquareRootSearchExhausted) { return null; }
        foreach (BigInteger root in roots)
        {
            try
            {
                // The regular signed route includes dj=0 and special targets.
                // IsogenousCurves retains the independent dual/square-root route.
                var (targetA, targetB, sum) = SeaRegular.Proposal(a, b, p, relation, root);
                BigInteger[] kernel = KernelFromIsogenousCurve(ell, a, b, targetA, targetB, sum, p);
                if (VeluTargetFromKernel(a, b, kernel, p) !=
                    (NumberTheory.Mod(targetA, p), NumberTheory.Mod(targetB, p),
                        NumberTheory.Mod(sum, p)))
                    continue;
                int? eigenvalue = CheckedKernelEigenvalue(a, b, p, ell, kernel);
                if (eigenvalue is null) continue;
                int trace = (int)NumberTheory.Mod(eigenvalue.Value
                    + p * NumberTheory.Inverse(eigenvalue.Value, ell), ell);
                return new Residue(ell, root, kernel, targetA, targetB, sum, eigenvalue.Value, trace);
            }
            catch (ArgumentException) { /* Vanishing derivative/series denominator: defer to Schoof. */ }
            catch (SquareRootSearchExhausted) { /* Bounded fast path: defer to Schoof. */ }
        }
        return null;
    }
}
