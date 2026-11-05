using System.Numerics;

namespace Cryptopals.Set8;

/// <summary>Reference hash set or explicit stable integer deduplication.</summary>
internal sealed class SeaCandidateSet(bool manual = false)
{
    private List<BigInteger> ordered = [];
    private readonly HashSet<BigInteger> reference = [];

    internal int Count => manual ? ordered.Count : reference.Count;
    internal IReadOnlyCollection<BigInteger> Values => manual ? ordered : reference;

    internal void Add(BigInteger value)
    {
        if (manual)
        {
            foreach (BigInteger previous in ordered)
                if (previous == value) return;
            ordered.Add(value);
        }
        else reference.Add(value);
    }

    internal void RemoveWhere(Predicate<BigInteger> predicate)
    {
        if (manual)
        {
            var kept = new List<BigInteger>();
            foreach (BigInteger value in ordered)
                if (!predicate(value)) kept.Add(value);
            ordered = kept;
        }
        else reference.RemoveWhere(predicate);
    }

    internal BigInteger Single()
    {
        if (Count != 1) throw new InvalidOperationException("Expected exactly one candidate.");
        return manual ? ordered[0] : reference.Single();
    }
}
