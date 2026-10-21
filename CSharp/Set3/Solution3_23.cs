namespace Cryptopals.Set3;

public static class Solution3_23
{
    public static uint UndoRight(uint value, int shift)
    {
        if (shift is < 1 or > 31)
            throw new ArgumentException("Use a shift between 1 and 31.");
        uint answer = value;
        for (int index = 0; index < (32 + shift - 1) / shift; index++)
            answer = value ^ (answer >> shift);
        return answer;
    }

    public static uint UndoLeft(uint value, int shift, uint mask)
    {
        if (shift is < 1 or > 31)
            throw new ArgumentException("Use a shift between 1 and 31.");
        uint answer = value;
        for (int index = 0; index < (32 + shift - 1) / shift; index++)
            answer = value ^ ((answer << shift) & mask);
        return answer;
    }

    public static uint Untemper(uint value)
    {
        value = UndoRight(value, 18);
        value = UndoLeft(value, 15, 0xEFC60000u);
        value = UndoLeft(value, 7, 0x9D2C5680u);
        return UndoRight(value, 11);
    }

    public static MT19937 Clone(IEnumerable<uint> outputs)
    {
        uint[] observed = outputs.ToArray();
        if (observed.Length != MT19937.N)
            throw new ArgumentException("Observe exactly 624 consecutive full 32-bit outputs.");
        return MT19937.FromState(observed.Select(Untemper));
    }

    public static MT19937 CloneManual(IEnumerable<uint> outputs)
    {
        uint[] observed = outputs.ToArray();
        if (observed.Length != MT19937.N)
            throw new ArgumentException("Observe exactly 624 consecutive full 32-bit outputs.");
        uint[] state = new uint[MT19937.N];
        for (int index = 0; index < MT19937.N; index++)
            state[index] = Untemper(observed[index]);
        return MT19937.FromState(state);
    }

    public static uint[] Solve()
    {
        var original = new MT19937(0x12345678);
        var copy = Clone(Enumerable.Range(0, MT19937.N).Select(_ => original.NextUInt32()));
        uint[] predicted = Enumerable.Range(0, 10).Select(_ => copy.NextUInt32()).ToArray();
        if (!predicted.SequenceEqual(predicted.Select(_ => original.NextUInt32())))
            throw new InvalidOperationException("Clone failed to predict the source's continuation.");
        return predicted;
    }

    public static bool Challenge23()
    {
        var original = new MT19937(0x12345678);
        uint[] observed = Enumerable.Range(0, MT19937.N)
            .Select(_ => original.NextUInt32()).ToArray();
        var copy = Clone(observed);
        var manual = CloneManual(observed);
        for (int index = 0; index < 3 * MT19937.N; index++)
        {
            uint expected = original.NextUInt32();
            if (copy.NextUInt32() != expected || manual.NextUInt32() != expected)
                return false;
        }
        return true;
    }
}
