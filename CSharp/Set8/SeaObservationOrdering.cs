namespace Cryptopals.Set8;

/// <summary>Stable manual ordering alongside the optimized host reference.</summary>
internal static class SeaObservationOrdering
{
    internal static List<SeaPrimeObservation> Order(
        IReadOnlyList<SeaPrimeObservation> observations, bool manual = false)
    {
        if (!manual) return observations.OrderByDescending(item => item.Candidates.Length).ToList();

        // Right-to-left insertion before equal keys preserves the source order.
        var ordered = new List<SeaPrimeObservation>(observations.Count);
        for (int source = observations.Count - 1; source >= 0; --source)
        {
            var item = observations[source];
            int index = 0;
            while (index < ordered.Count && ordered[index].Candidates.Length > item.Candidates.Length)
                ++index;
            ordered.Insert(index, item);
        }
        return ordered;
    }
}
