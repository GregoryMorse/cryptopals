using System.Globalization;
using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>Arithmetic five-bit signed-window recoding of a P-256 scalar.</summary>
internal static class P256Booth
{
    internal const int WindowBits = 5;
    internal const int ScalarBits = 256;
    internal static readonly BigInteger Order = BigInteger.Parse(
        "115792089210356248762697446949407573529996955224135760342422259061068512044369");
    internal static readonly WeierstrassCurve Curve = new(P256CarryFault.Prime, -3,
        BigInteger.Parse("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            NumberStyles.HexNumber, CultureInfo.InvariantCulture));
    internal static readonly EcPoint Generator = new(
        BigInteger.Parse("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            NumberStyles.HexNumber, CultureInfo.InvariantCulture),
        BigInteger.Parse("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            NumberStyles.HexNumber, CultureInfo.InvariantCulture));

    internal static int SignedWindow(int window)
    {
        if (window is < 0 or > 63)
            throw new ArgumentOutOfRangeException(nameof(window));
        return window < 32 ? (window + 1) / 2 : -((64 - window) / 2);
    }

    internal static int SignedWindowSource(int window)
    {
        if (window is < 0 or > 63)
            throw new ArgumentOutOfRangeException(nameof(window));
        ulong input = (ulong)window;
        ulong signMask = ~((input >> 5) - 1UL);
        ulong magnitude = 63UL - input;
        magnitude = (magnitude & signMask) | (input & ~signMask);
        magnitude = (magnitude >> 1) + (magnitude & 1UL);
        return (signMask & 1UL) != 0 ? -(int)magnitude : (int)magnitude;
    }

    internal static int[] SignedWindows(BigInteger scalar, int bits = ScalarBits)
    {
        if (bits <= 0 || scalar < 0 || scalar >= (BigInteger.One << bits))
            throw new ArgumentOutOfRangeException(nameof(scalar));
        BigInteger shifted = scalar << 1;
        int[] digits = new int[bits / WindowBits + 1];
        for (int index = 0; index < digits.Length; index++)
            digits[index] = SignedWindow((int)((shifted >> (WindowBits * index)) & 63));
        return digits;
    }

    /// <summary>Go 1.8.1 amd64 p256ScalarMult window extraction, high to low.</summary>
    internal static int[] Go181Windows(BigInteger scalar)
    {
        if (scalar < 0 || scalar >= (BigInteger.One << ScalarBits))
            throw new ArgumentOutOfRangeException(nameof(scalar));
        ulong[] words = new ulong[4];
        for (int index = 0; index < words.Length; index++)
            words[index] = (ulong)((scalar >> (64 * index)) & ulong.MaxValue);
        int[] digits = new int[52];
        int position = 0;
        int bit = 254;
        digits[position++] = SignedWindow((int)((words[bit / 64] >> (bit % 64)) & 63UL));
        while (bit > 4)
        {
            bit -= WindowBits;
            int offset = bit % 64;
            ulong window = words[bit / 64] >> offset;
            // C# masks a ulong shift count modulo 64; Go yields zero at 64.
            if (bit < 192 && offset != 0)
                window += words[bit / 64 + 1] << (64 - offset);
            digits[position++] = SignedWindow((int)(window & 63UL));
        }
        digits[position++] = SignedWindow((int)((words[0] << 1) & 63UL));
        if (position != digits.Length)
            throw new InvalidOperationException("Unexpected P-256 window count.");
        return digits;
    }

    internal static BigInteger Reconstruct(ReadOnlySpan<int> digits)
    {
        BigInteger scalar = BigInteger.Zero;
        for (int index = 0; index < digits.Length; index++)
        {
            if (digits[index] is < -16 or > 16)
                throw new ArgumentOutOfRangeException(nameof(digits));
            scalar += (BigInteger)digits[index] << (WindowBits * index);
        }
        return scalar;
    }

    /// <summary>Variable-time reference schedule, separate from the vulnerable formulas.</summary>
    internal static EcPoint? MultiplySigned(EcPoint point, BigInteger scalar)
    {
        if (!Curve.Contains(point))
            throw new ArgumentException("Point must be on P-256.", nameof(point));
        int[] digits = Go181Windows(scalar);
        EcPoint?[] multiples = new EcPoint?[17];
        for (int index = 1; index < multiples.Length; index++)
            multiples[index] = Curve.Add(multiples[index - 1], point, false);
        EcPoint? result = null;
        for (int index = 0; index < digits.Length; index++)
        {
            for (int step = 0; step < WindowBits; step++)
                result = Curve.Add(result, result, false);
            int digit = digits[index];
            if (digit == 0) continue;
            EcPoint? term = multiples[Math.Abs(digit)];
            if (digit < 0) term = Curve.Negate(term);
            result = Curve.Add(result, term, false);
        }
        return result;
    }
}
