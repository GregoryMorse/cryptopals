using System.Numerics;

namespace Cryptopals.Set8;

internal readonly record struct P256Digit(int Position, int Window, int Magnitude, int Sign);

/// <summary>Manual sixteen-row lookup and literal five-bit word recoding.</summary>
internal static class P256WindowSelect
{
    private static void Check(ReadOnlySpan<ulong> words, int count)
    {
        if (words.Length != count)
            throw new ArgumentException($"Expected exactly {count} words.", nameof(words));
    }

    private static UInt128 Broadcast(ulong value)
    {
        UInt128 low = unchecked((uint)value), result = 0;
        for (int offset = 0; offset < 128; offset += 32) result |= low << offset;
        return result;
    }

    private static UInt128 Lanes(UInt128 left, UInt128 right, int operation)
    {
        UInt128 result = 0;
        for (int offset = 0; offset < 128; offset += 32)
        {
            uint a = unchecked((uint)(left >> offset)), b = unchecked((uint)(right >> offset));
            uint value = operation switch
            {
                0 => unchecked(a + b),
                1 => unchecked(a - b),
                _ => a == b ? uint.MaxValue : 0
            };
            result |= (UInt128)value << offset;
        }
        return result;
    }

    internal static ulong[] SelectWords(ReadOnlySpan<ulong> table, ulong index, bool manual = true)
    {
        Check(table, 192);
        uint wanted = unchecked((uint)index);
        ulong[] result = new ulong[12];
        if (!manual)
        {
            if (wanted is >= 1 and <= 16) table.Slice(12 * ((int)wanted - 1), 12).CopyTo(result);
            return result;
        }
        UInt128 one = Lanes(0, UInt128.MaxValue, 1), counter = one, broadcast = Broadcast(wanted);
        UInt128[] accumulators = new UInt128[6];
        int cursor = 0;
        for (int row = 0; row < 16; row++)
        {
            UInt128 mask = Lanes(counter, broadcast, 2);
            counter = Lanes(counter, one, 0);
            for (int half = 0; half < 6; half++)
            {
                int address = cursor + 2 * half;
                UInt128 vector = table[address] | (UInt128)table[address + 1] << 64;
                accumulators[half] ^= vector & mask;
            }
            cursor += 12;
        }
        for (int half = 0; half < 6; half++)
        {
            result[2 * half] = unchecked((ulong)accumulators[half]);
            result[2 * half + 1] = (ulong)(accumulators[half] >> 64);
        }
        return result;
    }

    internal static int ExtractWindow(ReadOnlySpan<ulong> words, int position, bool manual = true)
    {
        Check(words, 4);
        if (position is < 0 or >= 256) throw new ArgumentOutOfRangeException(nameof(position));
        if (!manual)
        {
            BigInteger scalar = 0;
            for (int i = 3; i >= 0; i--) scalar = (scalar << 64) + words[i];
            return (int)((scalar >> position) & 63);
        }
        int index = position / 64, offset = position % 64;
        ulong value = words[index] >> offset;
        // C# masks shift counts; explicitly implement Go's shift-by-64 zero.
        if (position < 192 && offset != 0) value = unchecked(value + (words[index + 1] << (64 - offset)));
        return (int)(value & 63);
    }

    internal static (int Magnitude, int Sign) Booth(int window, bool manual = true)
    {
        if (window is < 0 or >= 64) throw new ArgumentOutOfRangeException(nameof(window));
        if (!manual) return window < 32 ? ((window + 1) / 2, 0) : ((64 - window) / 2, 1);
        ulong input = (ulong)window, sign = ~unchecked((input >> 5) - 1);
        ulong difference = unchecked(63UL - input);
        ulong selected = (difference & sign) | (input & ~sign);
        return ((int)((selected >> 1) + (selected & 1)), (int)(sign & 1));
    }

    internal static P256Digit[] Plan(ReadOnlySpan<ulong> words, bool manual = true)
    {
        Check(words, 4);
        P256Digit[] digits = new P256Digit[52];
        int cursor = 0;
        for (int position = 254; position >= 4; position -= 5)
        {
            int window = ExtractWindow(words, position, manual);
            (int magnitude, int sign) = Booth(window, manual);
            digits[cursor++] = new(position, window, magnitude, sign);
        }
        int low = (int)((words[0] << 1) & 63);
        (int lastMagnitude, int lastSign) = Booth(low, manual);
        digits[cursor] = new(-1, low, lastMagnitude, lastSign);
        return digits;
    }
}
