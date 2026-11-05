using System.Numerics;

namespace Cryptopals.Set8;

internal sealed record SeaPrimeObservation(int Ell, string Method, int[] Candidates,
    int? ProjectiveOrder = null, string? Diagnostic = null);
internal sealed record SeaCountResult(BigInteger Field, BigInteger A, BigInteger B,
    BigInteger Order, BigInteger Trace, BigInteger Modulus, SeaPrimeObservation[] Observations,
    (int Ell, int Residue)? OrdinaryWitness, int SchoofRefinements, int SchoofCrossChecks,
    long MatchingWork, int PointAttempts);

/// <summary>
/// Both general SEA branches, signed two-list matching and bounded deterministic
/// completion. Incomplete or ambiguous match sets never certify uniqueness.
/// Prime characteristic is a precondition. Remaining mathematical formalization
/// is tracked in RESEARCH_PAPERS.md; this is not a claim that it is complete.
/// The default observation check uses independent Schoof residues and
/// deterministic CRT completion without the point-matching shortcut.
/// Pass verifyObservations: false explicitly to study the faster SEA route.
/// </summary>
internal static class SeaPointCount
{
    internal static (SeaPrimeObservation Item, bool UsedSchoof) ObservePrime(
        int ell, bool verifyObservations, Func<SeaElkies.Residue?> elkiesSource,
        Func<SeaAtkin.Restriction?> atkinSource, Func<int> schoofSource)
    {
        string? diagnostic = null;
        SeaElkies.Residue? elkies;
        SeaAtkin.Restriction? atkin;
        try
        {
            elkies = elkiesSource();
            atkin = elkies is null ? atkinSource() : null;
        }
        catch (Exception error) when (verifyObservations &&
            (error is ArithmeticException or ArgumentException or InvalidOperationException))
        {
            elkies = null;
            atkin = null;
            diagnostic = $"{error.GetType().Name}: {error.Message}";
        }
        if (elkies is not null) return (new(ell, "elkies", [elkies.Trace]), false);
        if (atkin is not null)
            return (new(ell, "atkin", atkin.Candidates, atkin.ProjectiveOrder), false);
        return (new(ell, diagnostic is null ? "schoof" : "schoof-after-sea-error",
            [schoofSource()], Diagnostic: diagnostic), true);
    }

    internal static SeaPrimeObservation CertifyObservation(SeaPrimeObservation item, int residue) =>
        item.Candidates.Any(candidate => NumberTheory.Mod(candidate, item.Ell) == NumberTheory.Mod(residue, item.Ell))
            ? item with { Method = item.Method + "+schoof-checked",
                Candidates = item.Candidates.Select(candidate => (int)NumberTheory.Mod(candidate, item.Ell))
                    .Distinct().ToArray() }
            : item with { Method = item.Method + "+schoof-corrected", Candidates = [residue] };

    internal static (BigInteger Trace, BigInteger Modulus) Combine(
        BigInteger trace, BigInteger modulus, int residue, int ell)
    {
        BigInteger period = modulus * ell;
        return (NumberTheory.Mod(trace + modulus * NumberTheory.Mod(
            (residue - trace) * NumberTheory.Inverse(modulus, ell), ell), period), period);
    }

    internal static (BigInteger Trace, BigInteger Modulus, List<SeaPrimeObservation> Atkin)
        SingleAndAtkin(IEnumerable<SeaPrimeObservation> observations)
    {
        BigInteger trace = 0, modulus = 1;
        var atkin = new List<SeaPrimeObservation>();
        foreach (var item in observations)
            if (item.Candidates.Length == 1)
                (trace, modulus) = Combine(trace, modulus, item.Candidates[0], item.Ell);
            else atkin.Add(item);
        return (trace, modulus, atkin);
    }

    internal static (BigInteger Modulus, BigInteger[] Values) Combinations(IEnumerable<SeaPrimeObservation> group)
    {
        BigInteger[] values = [0];
        BigInteger modulus = 1;
        foreach (var item in group)
        {
            int ell = item.Ell;
            BigInteger inverse = NumberTheory.Inverse(modulus, ell);
            values = values.SelectMany(x => item.Candidates.Select(r =>
                NumberTheory.Mod(x + modulus * NumberTheory.Mod((r - x) * inverse, ell), modulus * ell))).ToArray();
            modulus *= ell;
        }
        return (modulus, values);
    }

    private static (bool Infinity, BigInteger X, BigInteger Y) PointKey(EcPoint? point) =>
        point is null ? (true, 0, 0) : (false, point.Value.X, point.Value.Y);

    private static (HashSet<BigInteger>? Matches, long Work) TwoListMatches(
        WeierstrassCurve curve, EcPoint point, BigInteger trace, BigInteger modulus,
        List<SeaPrimeObservation> restrictions, BigInteger bound, int budget, bool manualOrdering = false)
    {
        List<SeaPrimeObservation>[] groups = [[], []];
        BigInteger[] counts = [1, 1];
        foreach (var item in SeaObservationOrdering.Order(restrictions, manualOrdering))
        {
            int side = counts[0] <= counts[1] ? 0 : 1;
            groups[side].Add(item);
            counts[side] *= item.Candidates.Length;
        }
        if (counts[0] + 2 * counts[1] > budget) return (null, 0);
        var (m1, c1) = Combinations(groups[0]);
        var (m2, c2) = Combinations(groups[1]);
        var r1 = new List<BigInteger>();
        foreach (BigInteger value in c1)
        {
            BigInteger r = m1 > 1 ? NumberTheory.Mod((value - trace)
                * NumberTheory.Inverse(modulus * m2, m1), m1) : 0;
            r1.Add(2 * r > m1 ? r - m1 : r);
        }
        var r2 = new List<BigInteger>();
        foreach (BigInteger value in c2)
        {
            BigInteger r = m2 > 1 ? NumberTheory.Mod((value - trace)
                * NumberTheory.Inverse(modulus * m1, m2), m2) : 0;
            r2.Add(r);
            r2.Add(r - m2);
        }
        EcPoint? q = curve.Scale(point, curve.Prime + 1 - trace);
        EcPoint? g1 = curve.Scale(point, modulus * m2), g2 = curve.Scale(point, modulus * m1);
        var buckets = new Dictionary<(bool Infinity, BigInteger X, BigInteger Y), List<BigInteger>>();
        long work = 0;
        foreach (BigInteger r in r1)
        {
            var key = PointKey(curve.Add(q, curve.Negate(curve.Scale(g1, r))));
            if (!buckets.TryGetValue(key, out var bucket)) buckets[key] = bucket = [];
            bucket.Add(r);
            ++work;
        }
        var matches = new HashSet<BigInteger>();
        foreach (BigInteger right in r2)
        {
            if (work == budget) return (null, work);
            ++work;
            var key = PointKey(curve.Scale(g2, right));
            if (!buckets.TryGetValue(key, out var bucket)) continue;
            foreach (BigInteger left in bucket)
            {
                if (work == budget) return (null, work);
                ++work;
                BigInteger candidate = trace + modulus * (m2 * left + m1 * right);
                if (candidate < -bound || candidate > bound) continue;
                if (restrictions.Any(item => !item.Candidates.Contains((int)NumberTheory.Mod(candidate, item.Ell))))
                    throw new ArithmeticException("Signed CRT match violates its source restriction.");
                matches.Add(candidate);
            }
        }
        return (matches, work);
    }

    internal static SeaCountResult Count(BigInteger a, BigInteger b, BigInteger field,
        bool integerRelation = false, int? matchingBudget = null, Action<SeaPrimeObservation>? progress = null,
        bool verifyObservations = true, bool manualOrdering = false)
    {
        if (field < 5 || NumberTheory.Mod(4 * a * a * a + 27 * b * b, field).IsZero)
            throw new ArgumentException("Expected a smooth curve over a prime field of at least five.");
        if (!Set5.Arithmetic.IsProbablePrime(field, manual: true))
            throw new ArgumentException("SEA requires a prime field characteristic.");
        int bits = checked((int)field.GetBitLength());
        int budget = matchingBudget ?? checked(bits * bits);
        if (budget < 0) throw new ArgumentOutOfRangeException(nameof(matchingBudget));
        BigInteger root = OrderCertificates.IntegerSqrt(field), bound = 2 * root + 2;
        int[] prefix = SchoofPrimes.SelectOdd(field, bound);
        var curve = new WeierstrassCurve(field, a, b);
        var observations = new List<SeaPrimeObservation>();
        var crossCheckResidues = new Dictionary<int, int>();
        (int Ell, int Residue)? ordinary = null;
        int refinements = 0, crossChecks = 0, attempted = 0;
        long work = 0;
        var points = new List<EcPoint>();
        if (budget != 0 && !verifyObservations)
            for (int x = 0; x < bits && x < field; ++x)
            {
                ++attempted;
                BigInteger? y;
                try { y = PrimeField.SquareRootManual((BigInteger)x * x * x + a * x + b, field, bits); }
                catch (SquareRootSearchExhausted) { break; }
                if (y is not null) points.Add(new EcPoint(x, y.Value));
            }

        BigInteger? Resolve(bool certifiedComplete = false)
        {
            if (verifyObservations && !certifiedComplete) return null;
            var (trace, modulus, restrictions) = SingleAndAtkin(observations);
            BigInteger fullModulus = modulus;
            foreach (var item in restrictions) fullModulus *= item.Ell;
            if (modulus > 2 * bound) return trace <= bound ? trace : trace - modulus;
            if (fullModulus <= 2 * bound || points.Count == 0 || verifyObservations) return null;
            var (matches, spent) = TwoListMatches(curve, points[0], trace, modulus, restrictions, bound, budget, manualOrdering);
            work += spent;
            if (matches is null) return null;
            foreach (EcPoint point in points.Skip(1))
            {
                if (matches.Count <= 1) break;
                work += matches.Count;
                matches.RemoveWhere(t => curve.Scale(point, field + 1 - t) is not null);
            }
            return matches.Count == 1 ? matches.Single() : null;
        }

        SeaCountResult Finish(BigInteger trace)
        {
            if (BigInteger.Abs(trace) > 2 * root + 1) throw new ArithmeticException("SEA trace violates Hasse.");
            if (observations.Any(item => !item.Candidates.Contains((int)NumberTheory.Mod(trace, item.Ell))))
                throw new ArithmeticException("Recovered trace violates a retained restriction.");
            BigInteger modulus = 1;
            foreach (var item in observations) modulus *= item.Ell;
            return new(field, a, b, field + 1 - trace, trace, modulus,
                observations.ToArray(), ordinary, refinements, crossChecks, work, attempted);
        }

        foreach (int ell in prefix)
        {
            var (item, usedSchoof) = ObservePrime(ell, verifyObservations,
                () => SeaElkies.TraceResidue(a, b, field, ell, integerRelation),
                () => ordinary is not null && field > 7 && field > ell
                    ? SeaAtkin.TraceRestriction(a, b, field, ell, integerRelation) : null,
                () => Schoof.TraceModPrime(a, b, field, ell));
            if (verifyObservations)
            {
                int residue = usedSchoof ? item.Candidates[0]
                    : Schoof.TraceModPrime(a, b, field, ell);
                crossCheckResidues[ell] = residue;
                ++crossChecks;
                item = CertifyObservation(item, residue);
            }
            observations.Add(item);
            if (ordinary is null && item.Candidates.Length == 1 && item.Candidates[0] != 0)
                ordinary = (ell, item.Candidates[0]);
            progress?.Invoke(item);
            BigInteger? result = Resolve();
            if (result is not null) return Finish(result.Value);
        }
        int[] pending = Enumerable.Range(0, observations.Count)
            .Where(i => observations[i].Candidates.Length > 1).ToArray();
        if (!verifyObservations)
            pending = pending.OrderByDescending(i => observations[i].Candidates.Length).ToArray();
        foreach (int index in pending)
        {
            var previous = observations[index];
            int residue = verifyObservations ? crossCheckResidues[previous.Ell]
                : Schoof.TraceModPrime(a, b, field, previous.Ell);
            observations[index] = new(previous.Ell, "atkin+schoof", [residue],
                previous.ProjectiveOrder, previous.Diagnostic);
            ++refinements;
            progress?.Invoke(observations[index]);
            BigInteger? result = Resolve();
            if (result is not null) return Finish(result.Value);
        }
        if (verifyObservations)
        {
            BigInteger? result = Resolve(certifiedComplete: true);
            if (result is not null) return Finish(result.Value);
        }
        throw new ArithmeticException("Complete SEA/Schoof prefix failed to determine a trace.");
    }

    /// <summary>
    /// Check a completed certified transcript independently of its SEA branches.
    /// Every selected residue is recomputed by the manual Schoof implementation.
    /// </summary>
    internal static bool VerifyCertifiedCount(SeaCountResult result)
    {
        BigInteger field = result.Field, a = result.A, b = result.B;
        if (field < 5 || NumberTheory.Mod(4 * a * a * a + 27 * b * b, field).IsZero ||
            !Set5.Arithmetic.IsProbablePrime(field, manual: true))
            return false;
        BigInteger root = OrderCertificates.IntegerSqrt(field);
        BigInteger bound = 2 * root + 2;
        int[] prefix = SchoofPrimes.SelectOdd(field, bound);
        if (!result.Observations.Select(item => item.Ell).SequenceEqual(prefix) ||
            result.SchoofCrossChecks != prefix.Length ||
            BigInteger.Abs(result.Trace) > 2 * root + 1 ||
            result.Order != field + 1 - result.Trace)
            return false;
        BigInteger modulus = 1;
        foreach (SeaPrimeObservation item in result.Observations)
        {
            modulus *= item.Ell;
            int residue = Schoof.TraceModPrime(a, b, field, item.Ell);
            if (NumberTheory.Mod(result.Trace, item.Ell) != residue ||
                !item.Candidates.Contains(residue) ||
                item.Candidates.Any(candidate => candidate < 0 || candidate >= item.Ell))
                return false;
        }
        return result.Modulus == modulus && modulus > 2 * bound;
    }
}
