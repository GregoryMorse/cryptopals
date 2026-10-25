using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>Binary prefixes with complete reduced Jacobian formulas.</summary>
/// <remarks>Group semantics require an odd prime and valid curve points.</remarks>
internal static class JacobianScalar
{
    public static JacobianPoint BinaryPrefix(EcPoint? basis, BigInteger scalar, int width,
        BigInteger prime, BigInteger a, JacobianPoint? start = null)
    {
        if (prime <= 2 || width < 0 || scalar < 0 || scalar >= (BigInteger.One << width))
            throw new ArgumentOutOfRangeException(nameof(scalar));
        JacobianPoint current = start ?? new(0, 1, 0);
        bool Canonical(BigInteger value) => value >= 0 && value < prime;
        if (!Canonical(current.X) || !Canonical(current.Y) || !Canonical(current.Z))
            throw new ArgumentException("Start coordinates must be canonical.");
        if (basis is EcPoint point && (!Canonical(point.X) || !Canonical(point.Y)))
            throw new ArgumentException("Base coordinates must be canonical.");
        for (int position = width - 1; position >= 0; position--)
        {
            current = JacobianBatch.Double(current, prime, a);
            if (current.Z.IsZero) current = new(0, 1, 0);
            if (!((scalar >> position) & BigInteger.One).IsZero)
            {
                current = JacobianBatch.AddFixed(current, basis, prime, a);
                if (current.Z.IsZero) current = new(0, 1, 0);
            }
        }
        return current;
    }
}
