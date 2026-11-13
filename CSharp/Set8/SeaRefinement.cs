namespace Cryptopals.Set8;

/// <summary>Explicit refinement primitives alongside the optimized host routes.</summary>
internal static class SeaRefinement
{
    internal static int[] PendingIndices(
        IReadOnlyList<SeaPrimeObservation> observations, bool verified, bool manual = false)
    {
        var pending = new List<int>();
        for (int index = 0; index < observations.Count; ++index)
            if (observations[index].Candidates.Length > 1) pending.Add(index);
        if (verified) return [.. pending];
        if (!manual) return pending.OrderByDescending(index => observations[index].Candidates.Length).ToArray();

        var ordered = new List<int>(pending.Count);
        for (int source = pending.Count - 1; source >= 0; --source)
        {
            int index = pending[source], position = 0;
            while (position < ordered.Count &&
                observations[ordered[position]].Candidates.Length > observations[index].Candidates.Length)
                ++position;
            ordered.Insert(position, index);
        }
        return [.. ordered];
    }

    /// <summary>Manual ordered map; overwrites retain the original key position.</summary>
    internal sealed class ExactResidueCache
    {
        private readonly Dictionary<int, int>? reference;
        private readonly List<(int Key, int Value)> entries = [];

        internal ExactResidueCache(bool manual = false) => reference = manual ? null : [];

        internal void Put(int key, int value)
        {
            if (reference is not null) { reference[key] = value; return; }
            for (int index = 0; index < entries.Count; ++index)
                if (entries[index].Key == key) { entries[index] = (key, value); return; }
            entries.Add((key, value));
        }

        internal int Get(int key)
        {
            if (reference is not null) return reference[key];
            foreach (var entry in entries)
                if (entry.Key == key) return entry.Value;
            throw new KeyNotFoundException($"No exact residue is stored for auxiliary {key}.");
        }
    }
}
