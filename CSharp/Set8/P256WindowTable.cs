using System.Numerics;

namespace Cryptopals.Set8;

internal readonly record struct P256RawPoint(BigInteger X, BigInteger Y, BigInteger Z);

/// <summary>Exact historical raw arithmetic and sixteen-point precomputation.</summary>
internal static class P256WindowTable
{
    internal static readonly BigInteger Modulus = BigInteger.One << 256;
    internal static readonly BigInteger Prime = Modulus - (BigInteger.One << 224) +
        (BigInteger.One << 192) + (BigInteger.One << 96) - 1;
    private static readonly BigInteger WordMask = (BigInteger.One << 64) - 1;
    private static readonly BigInteger Gap = Modulus - Prime;

    private static void Check(P256RawPoint p)
    {
        if (p.X < 0 || p.X >= Modulus || p.Y < 0 || p.Y >= Modulus ||
            p.Z < 0 || p.Z >= Modulus)
            throw new ArgumentOutOfRangeException(nameof(p), "Coordinates must fit four words.");
    }

    internal static BigInteger Multiply(BigInteger left, BigInteger right, bool manual = true)
    {
        if (left < 0 || left >= Modulus || right < 0 || right >= Modulus)
            throw new ArgumentOutOfRangeException(nameof(left));
        BigInteger value;
        if (manual)
        {
            ulong[] product = new ulong[8];
            for (int row = 0; row < 4; row++)
            {
                ulong carry = 0, a = (ulong)((left >> (64 * row)) & WordMask);
                for (int column = 0; column < 4; column++)
                {
                    ulong b = (ulong)((right >> (64 * column)) & WordMask);
                    UInt128 total = (UInt128)a * b + product[row + column] + carry;
                    product[row + column] = unchecked((ulong)total);
                    carry = (ulong)(total >> 64);
                }
                product[row + 4] = carry;
            }
            value = 0;
            for (int i = 7; i >= 0; i--) value = (value << 64) + product[i];
        }
        else value = left * right;
        for (int i = 0; i < 4; i++) value = (value + (value & WordMask) * Prime) >> 64;
        return (value >= Prime ? value - Prime : value) & (Modulus - 1);
    }

    private static BigInteger AddRaw(BigInteger a, BigInteger b) =>
        a + b < Prime ? a + b : (a + b - Prime) & (Modulus - 1);

    private static BigInteger Subtract(BigInteger a, BigInteger b)
    {
        if (b > a) return b <= a + Prime ? a + Prime - b : Modulus + a - b;
        BigInteger difference = a - b;
        return difference < Gap ? difference + Prime : difference;
    }

    internal static P256RawPoint Double(P256RawPoint p, bool manual = true)
    {
        Check(p);
        BigInteger M(BigInteger a, BigInteger b) => Multiply(a, b, manual);
        BigInteger z2 = M(p.Z, p.Z), mplus = AddRaw(z2, p.X), zy = M(p.Z, p.Y);
        BigInteger zout = AddRaw(zy, zy), mminus = Subtract(p.X, z2), m0 = M(mminus, mplus);
        BigInteger m2 = AddRaw(m0, m0), slope = AddRaw(m0, m2), y2 = AddRaw(p.Y, p.Y);
        BigInteger s0 = M(y2, y2), yfour = M(s0, s0);
        BigInteger yhalf = (yfour + (yfour.IsEven ? BigInteger.Zero : Prime)) >> 1;
        BigInteger s = M(p.X, s0), s2 = AddRaw(s, s), msq = M(slope, slope);
        BigInteger xout = Subtract(msq, s2), delta = Subtract(s, xout), ytmp = M(delta, slope);
        return new(xout, Subtract(ytmp, yhalf), zout);
    }

    internal static P256RawPoint Add(P256RawPoint left, P256RawPoint right, bool manual = true)
    {
        Check(left);
        Check(right);
        BigInteger M(BigInteger a, BigInteger b) => Multiply(a, b, manual);
        BigInteger z2sqr = M(right.Z, right.Z), z2cub = M(z2sqr, right.Z), s1 = M(z2cub, left.Y);
        BigInteger z1sqr = M(left.Z, left.Z), z1cub = M(z1sqr, left.Z), s2 = M(z1cub, right.Y);
        BigInteger r = Subtract(s2, s1), u1 = M(z2sqr, left.X), u2 = M(z1sqr, right.X);
        BigInteger h = Subtract(u2, u1), rsqr = M(r, r), hsqr = M(h, h), hcub = M(hsqr, h);
        BigInteger s1hcub = M(hcub, s1), z12 = M(left.Z, right.Z), zout = M(z12, h);
        BigInteger v = M(hsqr, u1), v2 = AddRaw(v, v), xpartial = Subtract(rsqr, v2);
        BigInteger xout = Subtract(xpartial, hcub), delta = Subtract(v, xout), rtmp = M(delta, r);
        return new(xout, Subtract(rtmp, s1hcub), zout);
    }

    internal static void StorePoint(ulong[] memory, int slot, P256RawPoint point)
    {
        Check(point);
        if (memory.Length != 192 || slot is < 0 or >= 16)
            throw new ArgumentOutOfRangeException(nameof(slot));
        BigInteger[] coordinates = [point.X, point.Y, point.Z];
        for (int coordinate = 0; coordinate < 3; coordinate++)
            for (int limb = 0; limb < 4; limb++)
                memory[12 * slot + 4 * coordinate + limb] =
                    (ulong)((coordinates[coordinate] >> (64 * limb)) & WordMask);
    }

    internal static P256RawPoint ReadPoint(ulong[] memory, int slot)
    {
        if (memory.Length != 192 || slot is < 0 or >= 16)
            throw new ArgumentOutOfRangeException(nameof(slot));
        BigInteger[] coordinates = new BigInteger[3];
        for (int coordinate = 0; coordinate < 3; coordinate++)
            for (int limb = 3; limb >= 0; limb--)
                coordinates[coordinate] = (coordinates[coordinate] << 64) + memory[12 * slot + 4 * coordinate + limb];
        return new(coordinates[0], coordinates[1], coordinates[2]);
    }

    internal static ulong[] BuildWords(P256RawPoint point, bool manual = true)
    {
        Check(point);
        ulong[] memory = new ulong[192];
        P256RawPoint D(P256RawPoint p) => Double(p, manual);
        P256RawPoint A(P256RawPoint p, P256RawPoint q) => Add(p, q, manual);
        void Store(int slot, P256RawPoint p) => StorePoint(memory, slot, p);

        Store(0, point);
        P256RawPoint t0 = D(point), t1 = D(t0), t2 = D(t1), t3 = D(t2);
        Store(1, t0); Store(3, t1); Store(7, t2); Store(15, t3);
        (t0, t1, t2) = (A(t0, point), A(t1, point), A(t2, point));
        Store(2, t0); Store(4, t1); Store(8, t2);
        (t0, t1) = (D(t0), D(t1));
        Store(5, t0); Store(9, t1);
        (t2, t1) = (A(t0, point), A(t1, point));
        Store(6, t2); Store(10, t1);
        (t0, t2) = (D(t0), D(t2));
        Store(11, t0); Store(13, t2);
        (t0, t2) = (A(t0, point), A(t2, point));
        Store(12, t0); Store(14, t2);
        return memory;
    }

    internal static P256RawPoint[] Build(P256RawPoint point, bool manual = true)
    {
        ulong[] memory = BuildWords(point, manual);
        P256RawPoint[] table = new P256RawPoint[16];
        for (int slot = 0; slot < table.Length; slot++) table[slot] = ReadPoint(memory, slot);
        return table;
    }
}
