namespace Cryptopals.Set3;

/// <summary>MT19937 with 2002 initialization and one in-place recurrence update per draw.</summary>
public sealed class MT19937
{
    public const int N = 624, M = 397;
    private readonly uint[] _state;
    private int _index;

    public MT19937(uint seed)
    {
        _state = new uint[N];
        _state[0] = seed;
        for (int index = 1; index < N; index++)
        {
            uint previous = _state[index - 1];
            _state[index] = unchecked(1812433253u * (previous ^ (previous >> 30)) + (uint)index);
        }
    }

    private MT19937(uint[] state) => _state = state;

    public static MT19937 FromState(IEnumerable<uint> words)
    {
        uint[] state = words.ToArray();
        if (state.Length != N)
            throw new ArgumentException("Supply exactly 624 unsigned 32-bit state words.");
        return new MT19937(state);
    }

    public static uint Temper(uint word)
    {
        word ^= word >> 11;
        word ^= (word << 7) & 0x9D2C5680u;
        word ^= (word << 15) & 0xEFC60000u;
        return word ^ (word >> 18);
    }

    public uint NextUInt32()
    {
        uint combined = (_state[_index] & 0x80000000u)
            | (_state[(_index + 1) % N] & 0x7FFFFFFFu);
        uint word = _state[(_index + M) % N] ^ (combined >> 1);
        if ((combined & 1) != 0)
            word ^= 0x9908B0DFu;
        _state[_index] = word;
        _index = (_index + 1) % N;
        return Temper(word);
    }

    // Each call consumes whole words, even when its final word is truncated.
    public byte[] Bytes(int count)
    {
        if (count < 0)
            throw new ArgumentException("Count must be nonnegative.");
        byte[] output = new byte[count];
        for (int start = 0; start < count; start += 4)
        {
            uint word = NextUInt32();
            for (int index = 0; index < Math.Min(4, count - start); index++)
                output[start + index] = (byte)(word >> (index * 8));
        }
        return output;
    }
}

public static class Solution3_21
{
    public const uint ReferenceSeed = 5489;
    public static readonly uint[] ReferenceFirst =
    [
        3499211612, 581869302, 3890346734, 3586334585, 545404204,
        4161255391, 3922919429, 949333985, 2715962298, 1323567403
    ];

    public static uint[] Solve()
    {
        var generator = new MT19937(ReferenceSeed);
        return ReferenceFirst.Select(_ => generator.NextUInt32()).ToArray();
    }

    public static bool Challenge21() => Solve().SequenceEqual(ReferenceFirst);
}
