using System.Numerics;

namespace Cryptopals.Set8;

internal readonly record struct LllStep(bool IsSwap, int Row, int Previous, BigInteger Multiple);

internal readonly record struct Rational
{
    public BigInteger Numerator { get; }
    public BigInteger Denominator { get; }
    public Rational(BigInteger numerator, BigInteger denominator)
    {
        if (denominator.IsZero) throw new DivideByZeroException();
        if (denominator.Sign < 0) { numerator = -numerator; denominator = -denominator; }
        BigInteger common = BigInteger.GreatestCommonDivisor(BigInteger.Abs(numerator), denominator);
        Numerator = numerator / common; Denominator = denominator / common;
    }
    public static implicit operator Rational(BigInteger value) => new(value, 1);
    public static Rational operator +(Rational a, Rational b) =>
        new(a.Numerator * b.Denominator + b.Numerator * a.Denominator, a.Denominator * b.Denominator);
    public static Rational operator -(Rational a, Rational b) =>
        new(a.Numerator * b.Denominator - b.Numerator * a.Denominator, a.Denominator * b.Denominator);
    public static Rational operator *(Rational a, Rational b) =>
        new(a.Numerator * b.Numerator, a.Denominator * b.Denominator);
    public static Rational operator /(Rational a, Rational b) =>
        new(a.Numerator * b.Denominator, a.Denominator * b.Numerator);
    public static bool operator <(Rational a, Rational b) => a.Numerator * b.Denominator < b.Numerator * a.Denominator;
    public static bool operator >(Rational a, Rational b) => b < a;
    public static bool operator <=(Rational a, Rational b) => !(a > b);
    public static bool operator >=(Rational a, Rational b) => !(a < b);
    public static Rational Abs(Rational value) => value.Numerator.Sign < 0 ? new(-value.Numerator, value.Denominator) : value;
    public static BigInteger Round(Rational value)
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
    private static Rational Dot(IReadOnlyList<Rational> left, IReadOnlyList<Rational> right)
    {
        Rational result = new(0, 1);
        for (int index = 0; index < left.Count; index++) result += left[index] * right[index];
        return result;
    }

    private static (Rational[][] Mu, Rational[] Norms) GramSchmidt(BigInteger[][] basis)
    {
        int size = basis.Length;
        if (size == 0 || basis[0].Length == 0 ||
            basis.Any(row => row.Length != basis[0].Length))
            throw new ArgumentException("Basis must be a nonempty rectangular matrix.", nameof(basis));
        Rational[][] orthogonal = new Rational[size][], mu = new Rational[size][];
        Rational[] norms = new Rational[size];
        for (int row = 0; row < size; row++)
        {
            mu[row] = new Rational[size];
            Rational[] vector = basis[row].Select(value => (Rational)value).ToArray();
            for (int column = 0; column < row; column++)
            {
                Rational coefficient = Dot(basis[row].Select(value => (Rational)value).ToArray(), orthogonal[column]) / norms[column];
                mu[row][column] = coefficient;
                for (int index = 0; index < vector.Length; index++) vector[index] -= coefficient * orthogonal[column][index];
            }
            orthogonal[row] = vector;
            norms[row] = Dot(vector, vector);
            if (norms[row].Numerator.IsZero) throw new ArgumentException("Basis is not full rank.");
        }
        return (mu, norms);
    }

    public static BigInteger[][] Reduce(
        BigInteger[][] vectors, Action<LllStep>? trace = null)
    {
        BigInteger[][] basis = vectors.Select(row => row.ToArray()).ToArray();
        Rational delta = new(99, 100);
        (Rational[][] mu, Rational[] norms) = GramSchmidt(basis);
        int index = 1;
        while (index < basis.Length)
        {
            for (int previous = index - 1; previous >= 0; previous--)
            {
                BigInteger multiple = Rational.Round(mu[index][previous]);
                if (multiple.IsZero) continue;
                for (int column = 0; column < basis[index].Length; column++)
                    basis[index][column] -= multiple * basis[previous][column];
                for (int column = 0; column < previous; column++)
                    mu[index][column] -= multiple * mu[previous][column];
                mu[index][previous] -= multiple;
                trace?.Invoke(new(false, index, previous, multiple));
            }
            Rational square = mu[index][index - 1] * mu[index][index - 1];
            if (norms[index] >= (delta - square) * norms[index - 1]) { index++; continue; }
            Rational oldMu = mu[index][index - 1];
            Rational combined = norms[index] + oldMu * oldMu * norms[index - 1];
            (basis[index], basis[index - 1]) = (basis[index - 1], basis[index]);
            for (int column = 0; column < index - 1; column++)
                (mu[index][column], mu[index - 1][column]) = (mu[index - 1][column], mu[index][column]);
            Rational newMu = oldMu * norms[index - 1] / combined;
            norms[index] = norms[index] * norms[index - 1] / combined;
            norms[index - 1] = combined;
            mu[index][index - 1] = newMu;
            for (int row = index + 1; row < basis.Length; row++)
            {
                Rational oldUpper = mu[row][index];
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
        Rational delta = new(99, 100);
        (Rational[][] mu, Rational[] norms) = GramSchmidt(basis);
        for (int row = 0; row < basis.Length; row++)
            for (int column = 0; column < row; column++)
                if (Rational.Abs(mu[row][column]) > new Rational(1, 2)) return false;
        for (int index = 1; index < basis.Length; index++)
            if (norms[index] < (delta - mu[index][index - 1] * mu[index][index - 1]) * norms[index - 1]) return false;
        return true;
    }
}
