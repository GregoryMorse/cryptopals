using System.Numerics;

namespace Cryptopals.Set8;

internal readonly record struct EcLogKey(bool Infinity, BigInteger X, BigInteger Y);

// Deterministic affine baby-step/giant-step completion for a bounded EC log.
// The optimized projective route in Solution8_60 remains available separately.
internal static class EcBoundedLog
{
    internal static BigInteger Find(EcPoint @base, EcPoint? target, BigInteger upper)
    {
        if (upper < 0 || !Curves.Weierstrass.Contains(@base) ||
            !Curves.Weierstrass.Contains(target))
            throw new ArgumentException("Bounded log needs valid curve points and a nonnegative bound.");
        if (target is null) return BigInteger.Zero;
        int width = checked((int)(OrderCertificates.IntegerSqrt(upper) + 1));
        Dictionary<EcLogKey, int> babies = new(width);
        EcPoint? point = null;
        for (int baby = 0; baby < width; baby++)
        {
            babies.TryAdd(LogKey(point), baby);
            point = Curves.Weierstrass.Add(point, @base, false);
        }
        EcPoint? stride = Curves.Weierstrass.Negate(point);
        point = target;
        for (int giant = 0; giant < width; giant++)
        {
            if (babies.TryGetValue(LogKey(point), out int baby))
            {
                BigInteger candidate = (BigInteger)giant * width + baby;
                if (candidate <= upper &&
                    Curves.Weierstrass.Scale(@base, candidate, false) == target)
                    return candidate;
            }
            point = Curves.Weierstrass.Add(point, stride, false);
        }
        throw new InvalidOperationException("Target has no discrete logarithm in the stated interval.");
    }

    private static EcLogKey LogKey(EcPoint? point) => point is null
        ? new(true, 0, 0)
        : new(false, point.Value.X, point.Value.Y);
}
