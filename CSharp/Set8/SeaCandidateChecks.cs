using System.Numerics;

namespace Cryptopals.Set8;

internal static class SeaCandidateChecks
{
    internal static bool Accept(BigInteger candidate, IReadOnlyList<SeaPrimeObservation> restrictions, bool manual = false)
    {
        if (!manual)
            return !restrictions.Any(item => !item.Candidates.Contains((int)NumberTheory.Mod(candidate, item.Ell)));
        foreach (var item in restrictions)
        {
            BigInteger residue = NumberTheory.Mod(candidate, item.Ell);
            bool found = false;
            foreach (int value in item.Candidates)
                if (value == residue)
                {
                    found = true;
                    break;
                }
            if (!found) return false;
        }
        return true;
    }
}
