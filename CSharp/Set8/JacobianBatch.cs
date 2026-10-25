using System.Numerics;

namespace Cryptopals.Set8;

internal readonly record struct JacobianPoint(BigInteger X, BigInteger Y, BigInteger Z);

/// <summary>Zero-aware batch decoding; primality is an input precondition.</summary>
internal static class JacobianBatch
{
    public static BigInteger[] Inverses(BigInteger[] values, BigInteger prime)
    {
        if (prime <= 1) throw new ArgumentException("Modulus must exceed one.");
        BigInteger[] prefixes = new BigInteger[values.Length];
        BigInteger product = BigInteger.One;
        for (int index = 0; index < values.Length; index++)
        {
            BigInteger value = values[index];
            if (value.Sign < 0 || value >= prime)
                throw new ArgumentException("Denominators must be canonical.");
            prefixes[index] = product;
            if (!value.IsZero) product = product * value % prime;
        }
        BigInteger inverse = NumberTheory.Inverse(product, prime);
        BigInteger[] result = new BigInteger[values.Length];
        for (int index = values.Length - 1; index >= 0; index--)
        {
            BigInteger value = values[index];
            if (value.IsZero) continue;
            result[index] = inverse * prefixes[index] % prime;
            inverse = inverse * value % prime;
        }
        return result;
    }

    public static EcPoint?[] Affine(JacobianPoint[] points, BigInteger prime)
    {
        BigInteger[] inverses = Inverses(Array.ConvertAll(points, point => point.Z), prime);
        EcPoint?[] result = new EcPoint?[points.Length];
        for (int index = 0; index < points.Length; index++)
        {
            BigInteger inverse = inverses[index];
            if (inverse.IsZero) continue;
            JacobianPoint point = points[index];
            BigInteger square = inverse * inverse % prime;
            result[index] = new(NumberTheory.Mod(point.X * square, prime),
                NumberTheory.Mod(point.Y * square * inverse, prime));
        }
        return result;
    }

    public static BigInteger[] X(JacobianPoint[] points, BigInteger prime,
        BigInteger scale, BigInteger shift)
    {
        BigInteger[] inverses = Inverses(Array.ConvertAll(points, point => point.Z), prime);
        BigInteger[] result = new BigInteger[points.Length];
        for (int index = 0; index < points.Length; index++)
        {
            BigInteger inverse = inverses[index];
            if (inverse.IsZero) continue;
            BigInteger x = NumberTheory.Mod(points[index].X * inverse * inverse, prime);
            result[index] = NumberTheory.Mod(x * scale - shift, prime);
        }
        return result;
    }
}
