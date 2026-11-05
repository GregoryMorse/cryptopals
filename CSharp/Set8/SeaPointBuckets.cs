using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>All colliding representatives, using reference or explicit manual lookup.</summary>
internal sealed class SeaPointBuckets(bool manual = false)
{
    private readonly List<((bool Infinity, BigInteger X, BigInteger Y) Key, List<BigInteger> Values)> bindings = [];
    private readonly Dictionary<(bool Infinity, BigInteger X, BigInteger Y), List<BigInteger>> lookup = [];

    internal void Add((bool Infinity, BigInteger X, BigInteger Y) key, BigInteger value)
    {
        if (manual)
        {
            foreach (var entry in bindings)
                if (entry.Key == key)
                {
                    entry.Values.Add(value);
                    return;
                }
            bindings.Add((key, [value]));
        }
        else
        {
            if (!lookup.TryGetValue(key, out var values)) lookup[key] = values = [];
            values.Add(value);
        }
    }

    internal IReadOnlyList<BigInteger> Get((bool Infinity, BigInteger X, BigInteger Y) key)
    {
        if (manual)
        {
            foreach (var entry in bindings)
                if (entry.Key == key) return entry.Values;
            return Array.Empty<BigInteger>();
        }
        return lookup.TryGetValue(key, out var values) ? values : Array.Empty<BigInteger>();
    }
}
