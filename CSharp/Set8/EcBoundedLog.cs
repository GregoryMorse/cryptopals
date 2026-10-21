using System.Numerics;

namespace Cryptopals.Set8;

internal readonly record struct EcLogKey(bool Infinity, BigInteger X, BigInteger Y);

// Deterministic affine baby-step/giant-step completion for a bounded EC log.
// The optimized projective route in Solution8_60 remains available separately.
internal static class EcBoundedLog
{
    private sealed class FirstBabyTable
    {
        private readonly EcLogKey?[] _keys;
        private readonly int[] _indices;
        private readonly int _mask;

        internal FirstBabyTable(int width)
        {
            if (width < 1) throw new ArgumentOutOfRangeException(nameof(width));
            int capacity = 1;
            while (capacity < checked(2 * width)) capacity = checked(capacity * 2);
            _keys = new EcLogKey?[capacity];
            _indices = new int[capacity];
            _mask = capacity - 1;
        }

        private int Slot(EcLogKey key)
        {
            if (key.Infinity) return 0;
            BigInteger hash = key.X ^ (key.X >> 61) ^ key.Y ^ (key.Y >> 59);
            return (int)(hash & _mask);
        }

        internal void InsertFirst(EcLogKey key, int index)
        {
            int slot = Slot(key);
            for (int probes = 0; probes < _keys.Length; probes++)
            {
                if (_keys[slot] is not EcLogKey existing)
                {
                    _keys[slot] = key;
                    _indices[slot] = index;
                    return;
                }
                if (existing == key) return;
                slot = (slot + 1) & _mask;
            }
            throw new InvalidOperationException("Baby table is full.");
        }

        internal bool TryGetValue(EcLogKey key, out int index)
        {
            int slot = Slot(key);
            for (int probes = 0; probes < _keys.Length; probes++)
            {
                if (_keys[slot] is not EcLogKey existing) break;
                if (existing == key)
                {
                    index = _indices[slot];
                    return true;
                }
                slot = (slot + 1) & _mask;
            }
            index = 0;
            return false;
        }
    }

    internal static BigInteger Find(EcPoint @base, EcPoint? target, BigInteger upper,
        bool manualTable = false)
    {
        if (upper < 0 || !Curves.Weierstrass.Contains(@base) ||
            !Curves.Weierstrass.Contains(target))
            throw new ArgumentException("Bounded log needs valid curve points and a nonnegative bound.");
        if (target is null) return BigInteger.Zero;
        int width = checked((int)(OrderCertificates.IntegerSqrt(upper) + 1));
        Dictionary<EcLogKey, int>? babies = manualTable ? null : new(width);
        FirstBabyTable? manualBabies = manualTable ? new(width) : null;
        EcPoint? point = null;
        for (int baby = 0; baby < width; baby++)
        {
            if (manualTable) manualBabies!.InsertFirst(LogKey(point), baby);
            else babies!.TryAdd(LogKey(point), baby);
            point = Curves.Weierstrass.Add(point, @base, false);
        }
        EcPoint? stride = Curves.Weierstrass.Negate(point);
        point = target;
        for (int giant = 0; giant < width; giant++)
        {
            EcLogKey key = LogKey(point);
            int baby;
            bool found = manualTable
                ? manualBabies!.TryGetValue(key, out baby)
                : babies!.TryGetValue(key, out baby);
            if (found)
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

    internal static bool ManualTableCollisionFixture()
    {
        FirstBabyTable table = new(4);
        EcLogKey infinity = new(true, 0, 0);
        EcLogKey first = new(false, 0, 0), second = new(false, 8, 0);
        table.InsertFirst(infinity, 0);
        table.InsertFirst(first, 1);
        table.InsertFirst(second, 2);
        table.InsertFirst(first, 9);
        FirstBabyTable full = new(1);
        full.InsertFirst(infinity, 0);
        full.InsertFirst(first, 1);
        bool rejectsOverflow = false;
        try { full.InsertFirst(second, 2); }
        catch (InvalidOperationException) { rejectsOverflow = true; }
        return table.TryGetValue(infinity, out int zero) && zero == 0 &&
            table.TryGetValue(first, out int one) && one == 1 &&
            table.TryGetValue(second, out int two) && two == 2 &&
            !table.TryGetValue(new(false, 16, 0), out _) &&
            !full.TryGetValue(second, out _) && rejectsOverflow;
    }
}
