using System.Numerics;

namespace Cryptopals.Set8;

internal readonly record struct EcPoint(BigInteger X, BigInteger Y);

internal sealed class WeierstrassCurve(BigInteger prime, BigInteger a, BigInteger b)
{
    public BigInteger Prime { get; } = prime;
    public BigInteger A { get; } = a;
    public BigInteger B { get; } = b;

    public bool Contains(EcPoint? point) => point is null ||
        point.Value.X >= 0 && point.Value.X < Prime && point.Value.Y >= 0 && point.Value.Y < Prime &&
        NumberTheory.Mod(point.Value.Y * point.Value.Y -
            (point.Value.X * point.Value.X * point.Value.X + A * point.Value.X + B), Prime) == 0;

    public EcPoint? Negate(EcPoint? point) =>
        point is null ? null : new(point.Value.X, NumberTheory.Mod(-point.Value.Y, Prime));

    public EcPoint? Add(EcPoint? left, EcPoint? right, bool validate = true)
    {
        if (validate && (!Contains(left) || !Contains(right))) throw new ArgumentException("Point is off curve.");
        if (left is null) return right;
        if (right is null) return left;
        (BigInteger x1, BigInteger y1) = left.Value;
        (BigInteger x2, BigInteger y2) = right.Value;
        if (x1 == x2 && NumberTheory.Mod(y1 + y2, Prime) == 0) return null;
        BigInteger slope = left == right
            ? (3 * x1 * x1 + A) * NumberTheory.Inverse(2 * y1, Prime)
            : (y2 - y1) * NumberTheory.Inverse(x2 - x1, Prime);
        slope = NumberTheory.Mod(slope, Prime);
        BigInteger x3 = NumberTheory.Mod(slope * slope - x1 - x2, Prime);
        EcPoint result = new(x3, NumberTheory.Mod(slope * (x1 - x3) - y1, Prime));
        if (validate && !Contains(result)) throw new InvalidOperationException("Addition left curve.");
        return result;
    }

    public EcPoint? Scale(EcPoint? point, BigInteger scalar, bool validate = true)
    {
        if (validate && !Contains(point)) throw new ArgumentException("Point is off curve.");
        if (scalar.Sign < 0) return Scale(Negate(point), -scalar, validate);
        EcPoint? result = null, addend = point;
        while (scalar > 0)
        {
            if (!scalar.IsEven) result = Add(result, addend, false);
            addend = Add(addend, addend, false);
            scalar >>= 1;
        }
        return result;
    }

    public EcPoint? PointFromX(BigInteger x) => PointFromXCore(x, manual: false);

    public EcPoint? PointFromXManual(BigInteger x) => PointFromXCore(x, manual: true);

    private EcPoint? PointFromXCore(BigInteger x, bool manual)
    {
        x = NumberTheory.Mod(x, Prime);
        BigInteger value = x * x * x + A * x + B;
        BigInteger? root = manual ? PrimeField.SquareRootManual(value, Prime) : Curves.TonelliShanks(value, Prime);
        return root is null ? null : new EcPoint(x, root.Value);
    }
}

internal sealed class MontgomeryCurve(BigInteger prime, BigInteger a)
{
    public BigInteger Prime { get; } = prime;
    public BigInteger A { get; } = a;

    public BigInteger Rhs(BigInteger u) => NumberTheory.Mod(u * u * u + A * u * u + u, Prime);

    public bool IsCurveCoordinate(BigInteger u, bool manual = false) =>
        (manual ? PrimeField.LegendreManual(Rhs(u), Prime) : Curves.Legendre(Rhs(u), Prime)) >= 0;

    public BigInteger Ladder(BigInteger u, BigInteger scalar, bool manual = false)
    {
        if (scalar.Sign < 0) throw new ArgumentException("Scalar must be nonnegative.");
        BigInteger p = Prime;
        int bits = checked((int)p.GetBitLength());
        if (scalar.GetBitLength() > bits)
            throw new ArgumentOutOfRangeException(nameof(scalar), "Scalar exceeds the fixed ladder width.");
        Func<BigInteger, BigInteger, BigInteger, BigInteger> power =
            manual ? NumberTheory.PowModManual : BigInteger.ModPow;
        u = NumberTheory.Mod(u, p);
        BigInteger u2 = 1, w2 = 0, u3 = u, w3 = 1;
        for (int index = bits - 1; index >= 0; index--)
        {
            bool bit = !((scalar >> index) & 1).IsZero;
            if (bit) { (u2, u3) = (u3, u2); (w2, w3) = (w3, w2); }
            (u3, w3) = (power(u2 * u3 - w2 * w3, 2, p),
                NumberTheory.Mod(u * power(u2 * w3 - w2 * u3, 2, p), p));
            BigInteger us = u2 * u2 % p, ws = w2 * w2 % p;
            (u2, w2) = (power(us - ws, 2, p),
                NumberTheory.Mod(4 * u2 * w2 * (us + A * u2 * w2 + ws), p));
            if (bit) { (u2, u3) = (u3, u2); (w2, w3) = (w3, w2); }
        }
        return u2 * power(w2, p - 2, p) % p;
    }
}

internal static class Curves
{
    public static readonly BigInteger Field = BigInteger.Parse("233970423115425145524320034830162017933");
    public static readonly BigInteger CurveOrder = BigInteger.Parse("233970423115425145498902418297807005944");
    public static readonly BigInteger BaseOrder = BigInteger.Parse("29246302889428143187362802287225875743");
    public static readonly EcPoint BasePoint = new(182, BigInteger.Parse("85518893674295321206118380980485522083"));
    public static readonly WeierstrassCurve Weierstrass = new(Field, -95051, 11279326);
    public static readonly MontgomeryCurve Montgomery = new(Field, 534);

    public static int Legendre(BigInteger value, BigInteger prime)
    {
        if (prime < 3 || prime.IsEven) throw new ArgumentException("Expected an odd prime.");
        BigInteger symbol = BigInteger.ModPow(NumberTheory.Mod(value, prime), (prime - 1) / 2, prime);
        return symbol == prime - 1 ? -1 : (int)symbol;
    }

    public static BigInteger? TonelliShanks(BigInteger value, BigInteger prime)
    {
        if (prime < 2) throw new ArgumentException("Expected a prime.");
        value = NumberTheory.Mod(value, prime);
        if (prime == 2 || value == 0) return value;
        if (Legendre(value, prime) != 1) return null;
        if (prime % 4 == 3)
        {
            BigInteger root = BigInteger.ModPow(value, (prime + 1) / 4, prime);
            return BigInteger.Min(root, prime - root);
        }
        BigInteger odd = prime - 1;
        int power = 0;
        while (odd.IsEven) { odd >>= 1; power++; }
        BigInteger nonresidue = 2;
        while (Legendre(nonresidue, prime) != -1) nonresidue++;
        BigInteger rootValue = BigInteger.ModPow(value, (odd + 1) / 2, prime);
        BigInteger residue = BigInteger.ModPow(value, odd, prime);
        BigInteger factor = BigInteger.ModPow(nonresidue, odd, prime);
        int exponent = power;
        while (residue != 1)
        {
            int index = 0;
            BigInteger square = residue;
            while (square != 1) { square = square * square % prime; index++; }
            BigInteger adjustment = BigInteger.ModPow(factor, BigInteger.One << (exponent - index - 1), prime);
            rootValue = rootValue * adjustment % prime;
            residue = residue * adjustment * adjustment % prime;
            factor = adjustment * adjustment % prime;
            exponent = index;
        }
        return BigInteger.Min(rootValue, prime - rootValue);
    }

    public static BigInteger Ladder(BigInteger u, BigInteger scalar) =>
        Montgomery.Ladder(u, scalar);

    public static BigInteger LadderManual(BigInteger u, BigInteger scalar) =>
        Montgomery.Ladder(u, scalar, manual: true);

    public static bool IsCurveCoordinate(BigInteger u) =>
        Montgomery.IsCurveCoordinate(u);

    public static bool IsCurveCoordinateManual(BigInteger u) =>
        Montgomery.IsCurveCoordinate(u, manual: true);
}
