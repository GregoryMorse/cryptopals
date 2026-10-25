using System.Numerics;

namespace Cryptopals.Set8;

internal sealed record P256ScalarStep(int Position, int Window, int Magnitude, int Sign,
    int ZeroBefore, int ZeroAfter, P256RawPoint[] Values);

internal sealed record P256ScalarRun(ulong[] Table, P256RawPoint Initial,
    int InitialMagnitude, P256ScalarStep[] Steps)
{
    internal P256RawPoint Point => Steps[^1].Values[^1];
}

/// <summary>Complete historical raw caller; retains the source's actual exceptions.</summary>
internal static class P256RawScalar
{
    private static readonly BigInteger WordMask = (BigInteger.One << 64) - 1;

    private static void Check(P256RawPoint point)
    {
        if (point.X < 0 || point.X >= P256WindowTable.Modulus ||
            point.Y < 0 || point.Y >= P256WindowTable.Modulus ||
            point.Z < 0 || point.Z >= P256WindowTable.Modulus)
            throw new ArgumentOutOfRangeException(nameof(point), "Coordinates must fit four words.");
    }

    private static ulong[] Words(P256RawPoint point)
    {
        BigInteger[] coordinates = [point.X, point.Y, point.Z];
        ulong[] words = new ulong[12];
        for (int c = 0; c < 3; c++)
            for (int i = 0; i < 4; i++) words[4 * c + i] = (ulong)((coordinates[c] >> (64 * i)) & WordMask);
        return words;
    }

    private static P256RawPoint Point(ulong[] words)
    {
        BigInteger[] coordinates = new BigInteger[3];
        for (int c = 0; c < 3; c++)
            for (int i = 3; i >= 0; i--) coordinates[c] = (coordinates[c] << 64) + words[4 * c + i];
        return new(coordinates[0], coordinates[1], coordinates[2]);
    }

    internal static P256RawPoint Negate(P256RawPoint point, ulong sign, bool manual = true)
    {
        Check(point);
        if (!manual)
        {
            BigInteger ordinate = sign == 0 ? point.Y :
                (P256WindowTable.Prime - point.Y + P256WindowTable.Modulus) % P256WindowTable.Modulus;
            return new(point.X, ordinate, point.Z);
        }
        ulong borrow = 0, retain = sign == 0 ? ulong.MaxValue : 0;
        BigInteger result = 0;
        for (int i = 0; i < 4; i++)
        {
            ulong original = (ulong)((point.Y >> (64 * i)) & WordMask);
            ulong primeWord = (ulong)((P256WindowTable.Prime >> (64 * i)) & WordMask);
            UInt128 right = (UInt128)original + borrow;
            UInt128 difference = (UInt128)primeWord + ((UInt128)1 << 64) - right;
            borrow = (UInt128)primeWord < right ? 1UL : 0;
            ulong candidate = unchecked((ulong)difference);
            ulong word = (original & retain) | (candidate & ~retain);
            result += (BigInteger)word << (64 * i);
        }
        return new(point.X, result, point.Z);
    }

    internal static P256RawPoint Move(P256RawPoint left, P256RawPoint right,
        ulong condition, bool manual = true)
    {
        Check(left); Check(right);
        bool zero = unchecked((uint)condition) == 0;
        if (!manual) return zero ? right : left;
        UInt128 mask = zero ? UInt128.MaxValue : 0;
        ulong[] a = Words(left), b = Words(right), output = new ulong[12];
        for (int offset = 0; offset < 12; offset += 2)
        {
            UInt128 x = a[offset] | (UInt128)a[offset + 1] << 64;
            UInt128 y = b[offset] | (UInt128)b[offset + 1] << 64;
            UInt128 vector = (x & ~mask) ^ (y & mask);
            output[offset] = unchecked((ulong)vector);
            output[offset + 1] = (ulong)(vector >> 64);
        }
        return Point(output);
    }

    internal static P256ScalarRun Calculate(P256RawPoint point, BigInteger scalar, bool manual = true)
    {
        Check(point);
        if (scalar < 0 || scalar >= P256WindowTable.Modulus)
            throw new ArgumentOutOfRangeException(nameof(scalar));
        ulong[] table = P256WindowTable.BuildWords(point, manual);
        ulong[] scalarWords = new ulong[4];
        for (int i = 0; i < 4; i++) scalarWords[i] = (ulong)((scalar >> (64 * i)) & WordMask);
        int index = 254;
        (int magnitude, _) = P256WindowSelect.Booth(P256WindowSelect.ExtractWindow(scalarWords, index, manual), manual);
        P256RawPoint current = Point(P256WindowSelect.SelectWords(table, (ulong)magnitude, manual));
        P256RawPoint initial = current;
        int initialMagnitude = magnitude, zeroFlag = magnitude;
        List<P256ScalarStep> steps = [];

        void Step(int position, int window, bool updateZero)
        {
            P256RawPoint[] values = new P256RawPoint[10];
            P256RawPoint doubled = current;
            for (int i = 0; i < 5; i++) values[i] = doubled = P256WindowTable.Double(doubled, manual);
            (int magnitude, int sign) = P256WindowSelect.Booth(window, manual);
            P256RawPoint selected = Point(P256WindowSelect.SelectWords(table, (ulong)magnitude, manual));
            P256RawPoint signed = Negate(selected, (ulong)sign, manual);
            P256RawPoint added = P256WindowTable.Add(doubled, signed, manual);
            P256RawPoint kept = Move(added, doubled, (ulong)magnitude, manual);
            current = Move(kept, signed, (ulong)zeroFlag, manual);
            values[5] = selected; values[6] = signed; values[7] = added;
            values[8] = kept; values[9] = current;
            int after = updateZero ? zeroFlag | magnitude : zeroFlag;
            steps.Add(new(position, window, magnitude, sign, zeroFlag, after, values));
            zeroFlag = after;
        }

        while (index > 4)
        {
            index -= 5;
            Step(index, P256WindowSelect.ExtractWindow(scalarWords, index, manual), true);
        }
        Step(-1, (int)((scalarWords[0] << 1) & 63), false);
        return new(table, initial, initialMagnitude, steps.ToArray());
    }

    internal static P256RawPoint Multiply(P256RawPoint point, BigInteger scalar, bool manual = true) =>
        Calculate(point, scalar, manual).Point;
}
