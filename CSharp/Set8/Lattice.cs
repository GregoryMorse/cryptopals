using System.Numerics;

namespace Cryptopals.Set8;

internal readonly record struct LllStep(
    bool IsSwap, int Row, int Previous, BigInteger Multiple);

internal interface IRationalGcd
{
    static abstract BigInteger Gcd(BigInteger left, BigInteger right);
}

internal readonly struct ManualRationalGcd : IRationalGcd
{
    public static BigInteger Gcd(BigInteger left, BigInteger right)
    {
        left = BigInteger.Abs(left);
        right = BigInteger.Abs(right);
        while (!right.IsZero) (left, right) = (right, left % right);
        return left;
    }
}

internal readonly struct ReferenceRationalGcd : IRationalGcd
{
    public static BigInteger Gcd(BigInteger left, BigInteger right) =>
        BigInteger.GreatestCommonDivisor(left, right);
}

internal readonly record struct Rational<TGcd> where TGcd : IRationalGcd
{
    public BigInteger Numerator { get; }
    public BigInteger Denominator { get; }

    public Rational(BigInteger numerator, BigInteger denominator)
    {
        if (denominator.IsZero) throw new DivideByZeroException();
        if (denominator.Sign < 0) (numerator, denominator) = (-numerator, -denominator);
        BigInteger common = TGcd.Gcd(BigInteger.Abs(numerator), denominator);
        Numerator = numerator / common;
        Denominator = denominator / common;
    }

    public static implicit operator Rational<TGcd>(BigInteger value) => new(value, 1);

    public static Rational<TGcd> operator +(Rational<TGcd> a, Rational<TGcd> b) =>
        new(a.Numerator * b.Denominator + b.Numerator * a.Denominator,
            a.Denominator * b.Denominator);

    public static Rational<TGcd> operator -(Rational<TGcd> a, Rational<TGcd> b) =>
        new(a.Numerator * b.Denominator - b.Numerator * a.Denominator,
            a.Denominator * b.Denominator);

    public static Rational<TGcd> operator *(Rational<TGcd> a, Rational<TGcd> b) =>
        new(a.Numerator * b.Numerator, a.Denominator * b.Denominator);

    public static Rational<TGcd> operator /(Rational<TGcd> a, Rational<TGcd> b) =>
        new(a.Numerator * b.Denominator, a.Denominator * b.Numerator);

    public static bool operator <(Rational<TGcd> a, Rational<TGcd> b) =>
        a.Numerator * b.Denominator < b.Numerator * a.Denominator;

    public static bool operator >(Rational<TGcd> a, Rational<TGcd> b) => b < a;
    public static bool operator <=(Rational<TGcd> a, Rational<TGcd> b) => !(a > b);
    public static bool operator >=(Rational<TGcd> a, Rational<TGcd> b) => !(a < b);

    public static Rational<TGcd> Abs(Rational<TGcd> value) =>
        value.Numerator.Sign < 0 ? new(-value.Numerator, value.Denominator) : value;

    public static BigInteger Round(Rational<TGcd> value)
    {
        int sign = value.Numerator.Sign;
        BigInteger numerator = BigInteger.Abs(value.Numerator);
        BigInteger quotient = BigInteger.DivRem(numerator, value.Denominator, out BigInteger remainder);
        if (2 * remainder >= value.Denominator) quotient++;
        return sign < 0 ? -quotient : quotient;
    }
}

internal static class Lattice
{
    public static BigInteger[][] Reduce(
        BigInteger[][] vectors, Action<LllStep>? trace = null, bool manual = false) =>
        manual ? Reduction<ManualRationalGcd>.Reduce(vectors, trace) :
                 Reduction<ReferenceRationalGcd>.Reduce(vectors, trace);

    public static bool IsReduced(BigInteger[][] basis, bool manual = false) =>
        manual ? Reduction<ManualRationalGcd>.IsReduced(basis) :
                 Reduction<ReferenceRationalGcd>.IsReduced(basis);

    private static class Reduction<TGcd> where TGcd : IRationalGcd
    {
        private static Rational<TGcd> Dot(
            IReadOnlyList<Rational<TGcd>> left, IReadOnlyList<Rational<TGcd>> right)
        {
            Rational<TGcd> result = new(0, 1);
            for (int index = 0; index < left.Count; index++) result += left[index] * right[index];
            return result;
        }

        private static (Rational<TGcd>[][] Mu, Rational<TGcd>[] Norms) GramSchmidt(
            BigInteger[][] basis)
        {
            int size = basis.Length;
            if (size == 0 || basis[0].Length == 0 ||
                basis.Any(row => row.Length != basis[0].Length))
                throw new ArgumentException("Basis must be a nonempty rectangular matrix.", nameof(basis));
            Rational<TGcd>[][] orthogonal = new Rational<TGcd>[size][];
            Rational<TGcd>[][] mu = new Rational<TGcd>[size][];
            Rational<TGcd>[] norms = new Rational<TGcd>[size];
            for (int row = 0; row < size; row++)
            {
                mu[row] = new Rational<TGcd>[size];
                Rational<TGcd>[] vector = basis[row].Select(value => (Rational<TGcd>)value).ToArray();
                for (int column = 0; column < row; column++)
                {
                    Rational<TGcd> coefficient = Dot(
                        basis[row].Select(value => (Rational<TGcd>)value).ToArray(),
                        orthogonal[column]) / norms[column];
                    mu[row][column] = coefficient;
                    for (int index = 0; index < vector.Length; index++)
                        vector[index] -= coefficient * orthogonal[column][index];
                }
                orthogonal[row] = vector;
                norms[row] = Dot(vector, vector);
                if (norms[row].Numerator.IsZero)
                    throw new ArgumentException("Basis is not full rank.");
            }
            return (mu, norms);
        }

        public static BigInteger[][] Reduce(
            BigInteger[][] vectors, Action<LllStep>? trace = null)
        {
            BigInteger[][] basis = vectors.Select(row => row.ToArray()).ToArray();
            Rational<TGcd> delta = new(99, 100);
            (Rational<TGcd>[][] mu, Rational<TGcd>[] norms) = GramSchmidt(basis);
            int index = 1;
            while (index < basis.Length)
            {
                for (int previous = index - 1; previous >= 0; previous--)
                {
                    BigInteger multiple = Rational<TGcd>.Round(mu[index][previous]);
                    if (multiple.IsZero) continue;
                    for (int column = 0; column < basis[index].Length; column++)
                        basis[index][column] -= multiple * basis[previous][column];
                    for (int column = 0; column < previous; column++)
                        mu[index][column] -= multiple * mu[previous][column];
                    mu[index][previous] -= multiple;
                    trace?.Invoke(new(false, index, previous, multiple));
                }
                Rational<TGcd> square = mu[index][index - 1] * mu[index][index - 1];
                if (norms[index] >= (delta - square) * norms[index - 1])
                {
                    index++;
                    continue;
                }
                Rational<TGcd> oldMu = mu[index][index - 1];
                Rational<TGcd> combined = norms[index] + oldMu * oldMu * norms[index - 1];
                (basis[index], basis[index - 1]) = (basis[index - 1], basis[index]);
                for (int column = 0; column < index - 1; column++)
                    (mu[index][column], mu[index - 1][column]) =
                        (mu[index - 1][column], mu[index][column]);
                Rational<TGcd> newMu = oldMu * norms[index - 1] / combined;
                norms[index] = norms[index] * norms[index - 1] / combined;
                norms[index - 1] = combined;
                mu[index][index - 1] = newMu;
                for (int row = index + 1; row < basis.Length; row++)
                {
                    Rational<TGcd> oldUpper = mu[row][index];
                    mu[row][index] = mu[row][index - 1] - oldMu * oldUpper;
                    mu[row][index - 1] = oldUpper + newMu * mu[row][index];
                }
                trace?.Invoke(new(true, index, 0, 0));
                index = Math.Max(index - 1, 1);
            }
            return basis;
        }

        public static bool IsReduced(BigInteger[][] basis)
        {
            Rational<TGcd> delta = new(99, 100);
            (Rational<TGcd>[][] mu, Rational<TGcd>[] norms) = GramSchmidt(basis);
            for (int row = 0; row < basis.Length; row++)
                for (int column = 0; column < row; column++)
                    if (Rational<TGcd>.Abs(mu[row][column]) > new Rational<TGcd>(1, 2))
                        return false;
            for (int index = 1; index < basis.Length; index++)
            {
                Rational<TGcd> coefficient = mu[index][index - 1];
                if (norms[index] < (delta - coefficient * coefficient) * norms[index - 1])
                    return false;
            }
            return true;
        }
    }
}
