using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>Manual big-endian reduction, proved separately from the raw caller.</summary>
internal static class P256ScalarReduction
{
    internal static BigInteger ReduceBytes(ReadOnlySpan<byte> data, BigInteger order, bool manual = true)
    {
        if (order <= 0 || order > P256WindowTable.Modulus)
            throw new ArgumentOutOfRangeException(nameof(order));
        if (!manual)
        {
            BigInteger scalar = new(data, isUnsigned: true, isBigEndian: true);
            return scalar < order ? scalar : scalar % order;
        }
        BigInteger remainder = 0;
        foreach (byte value in data)
            for (int position = 7; position >= 0; position--)
            {
                remainder = 2 * remainder + ((value >> position) & 1);
                if (remainder >= order) remainder -= order;
            }
        return remainder;
    }
}
