using System.Numerics;

namespace Cryptopals.Set8;

internal readonly record struct JacobianPoint(BigInteger X, BigInteger Y, BigInteger Z);

/// <summary>Reduced Jacobian updates, windows and zero-aware decoding.</summary>
/// <remarks>Group semantics require valid curve points over an odd prime field.
/// Coordinate decoding alone requires canonical denominators.</remarks>
internal static class JacobianBatch
{
    public static JacobianPoint Double(JacobianPoint point, BigInteger prime, BigInteger a)
    {
        BigInteger Mod(BigInteger value) => NumberTheory.Mod(value, prime);
        if (point.Z.IsZero || point.Y.IsZero) return default;
        BigInteger xx = Mod(point.X * point.X);
        BigInteger yy = Mod(point.Y * point.Y);
        BigInteger yyyy = Mod(yy * yy);
        BigInteger s = Mod(4 * point.X * yy);
        BigInteger zz = Mod(point.Z * point.Z);
        BigInteger m = Mod(3 * xx + a * Mod(zz * zz));
        BigInteger x = Mod(m * m - 2 * s);
        return new(x, Mod(m * (s - x) - 8 * yyyy), Mod(2 * point.Y * point.Z));
    }

    public static JacobianPoint AddFixed(JacobianPoint left, EcPoint? right,
        BigInteger prime, BigInteger a)
    {
        BigInteger Mod(BigInteger value) => NumberTheory.Mod(value, prime);
        if (right is null) return left;
        EcPoint point = right.Value;
        if (left.Z.IsZero) return new(point.X, point.Y, BigInteger.One);
        BigInteger zz = Mod(left.Z * left.Z);
        BigInteger u = Mod(point.X * zz);
        BigInteger s = Mod(point.Y * left.Z * zz);
        BigInteger h = Mod(u - left.X), r = Mod(s - left.Y);
        if (h.IsZero) return r.IsZero ? Double(left, prime, a) : default;
        BigInteger hh = Mod(h * h);
        BigInteger hhh = Mod(h * hh);
        BigInteger v = Mod(left.X * hh);
        BigInteger x = Mod(r * r - hhh - 2 * v);
        return new(x, Mod(r * (v - x) - left.Y * hhh), Mod(left.Z * h));
    }

    public static (JacobianPoint[] Points, JacobianPoint Next) Walk(JacobianPoint start,
        EcPoint? step, int count, BigInteger prime, BigInteger a)
    {
        if (count < 0) throw new ArgumentOutOfRangeException(nameof(count));
        JacobianPoint[] points = new JacobianPoint[count];
        JacobianPoint current = start;
        for (int index = 0; index < count; index++)
        {
            points[index] = current;
            current = AddFixed(current, step, prime, a);
        }
        return (points, current);
    }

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
