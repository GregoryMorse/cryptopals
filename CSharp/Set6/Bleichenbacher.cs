using System.Numerics;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

public sealed class Pkcs1PrefixOracle(RsaKeyPair key, bool manual = false)
{
    public RsaPublicKey Public => key.Public;
    public int Queries { get; private set; }
    public bool IsConforming(BigInteger ciphertext)
    {
        if (ciphertext < 0 || ciphertext >= Public.Modulus) throw new ArgumentException("Ciphertext must be a canonical RSA representative.");
        Queries++;
        byte[] block = manual
            ? key.EncodeBlockManual(key.PrivateTransformManual(ciphertext))
            : key.EncodeBlock(key.PrivateTransform(ciphertext));
        return block.Length >= 2 && block[0] == 0 && block[1] == 2;
    }
}
public sealed record Interval(BigInteger Lower, BigInteger Upper);
public sealed record BleichenbacherResult(BigInteger Plaintext, int Queries, int Rounds, int MaximumIntervals, BigInteger BlindingFactor);

/// <summary>The complete 1998 algorithm: blinding, interval unions, and bounded single-interval search.</summary>
public static class Bleichenbacher
{
    public static Interval[] MergeIntervals(IEnumerable<Interval> intervals)
    {
        List<Interval> merged = [];
        foreach (var next in intervals.OrderBy(interval => interval.Lower).ThenBy(interval => interval.Upper))
        {
            if (next.Lower > next.Upper) throw new ArgumentException("Interval endpoints are reversed.");
            if (merged.Count > 0 && next.Lower <= merged[^1].Upper + 1)
                merged[^1] = new(merged[^1].Lower, BigInteger.Max(merged[^1].Upper, next.Upper));
            else merged.Add(next);
        }
        return merged.ToArray();
    }
    public static Interval[] MergeIntervalsManual(IEnumerable<Interval> intervals)
    {
        List<Interval> ordered = [];
        foreach (var interval in intervals)
        {
            if (interval.Lower > interval.Upper) throw new ArgumentException("Interval endpoints are reversed.");
            int position = ordered.Count;
            while (position > 0 && (ordered[position - 1].Lower > interval.Lower
                || (ordered[position - 1].Lower == interval.Lower
                    && ordered[position - 1].Upper > interval.Upper))) position--;
            ordered.Insert(position, interval);
        }
        List<Interval> merged = [];
        foreach (var next in ordered)
        {
            if (merged.Count > 0 && next.Lower <= merged[^1].Upper + 1)
                merged[^1] = new(merged[^1].Lower, BigInteger.Max(merged[^1].Upper, next.Upper));
            else merged.Add(next);
        }
        return merged.ToArray();
    }
    public static Interval[] Refine(Interval[] intervals, BigInteger multiplier, BigInteger modulus, BigInteger b, bool manual = false)
    {
        List<Interval> narrowed = [];
        foreach (var interval in intervals)
        {
            BigInteger firstR = RsaEncoding.CeilDivide(interval.Lower * multiplier - (3 * b - 1), modulus);
            BigInteger lastR = RsaEncoding.FloorDivide(interval.Upper * multiplier - 2 * b, modulus);
            for (BigInteger r = BigInteger.Max(0, firstR); r <= lastR; r++)
            {
                BigInteger lower = BigInteger.Max(interval.Lower, RsaEncoding.CeilDivide(2 * b + r * modulus, multiplier));
                BigInteger upper = BigInteger.Min(interval.Upper, RsaEncoding.FloorDivide(3 * b - 1 + r * modulus, multiplier));
                if (lower <= upper) narrowed.Add(new(lower, upper));
            }
        }
        return manual ? MergeIntervalsManual(narrowed) : MergeIntervals(narrowed);
    }
    private static BigInteger Search(RsaPublicKey publicKey, BigInteger ciphertext, Func<BigInteger, bool> oracle,
        BigInteger first, BleichenbacherTrace? trace, string phase = "first")
    {
        for (BigInteger s = first; ; s++)
            if (oracle(ciphertext * Arithmetic.ModExp(s, publicKey.Exponent, publicKey.Modulus) % publicKey.Modulus))
            {
                trace?.Bands.Add(new(phase, first, s, s));
                return s;
            }
    }

    internal static BigInteger FloorSumEuclid(BigInteger count, BigInteger modulus, BigInteger slope, BigInteger offset)
    {
        BigInteger total = 0;
        while (modulus != 0)
        {
            BigInteger slopeQuotient = BigInteger.DivRem(slope, modulus, out BigInteger reducedSlope);
            BigInteger offsetQuotient = BigInteger.DivRem(offset, modulus, out BigInteger reducedOffset);
            total += slopeQuotient * (count * (count - 1) / 2) + offsetQuotient * count;
            if (reducedSlope == 0) return total;
            BigInteger numerator = reducedSlope * count + reducedOffset;
            count = BigInteger.DivRem(numerator, modulus, out offset);
            slope = modulus;
            modulus = reducedSlope;
        }
        return total;
    }

    private static BigInteger QuotientPairPrefix(BigInteger stop, BigInteger lower, BigInteger upper,
        BigInteger modulus, BigInteger b) =>
        FloorSumEuclid(stop, lower, modulus, 3 * b - 1) + stop
        - FloorSumEuclid(stop, upper, modulus, 2 * b + upper - 1);

    internal static BigInteger FirstNonemptyQuotient(BigInteger lower, BigInteger upper, BigInteger modulus,
        BigInteger b, BigInteger first)
    {
        for (BigInteger quotient = first; quotient < first + 8; quotient++)
        {
            BigInteger low = (2 * b + quotient * modulus + upper - 1) / upper;
            BigInteger high = (3 * b - 1 + quotient * modulus) / lower;
            if (low <= high) return quotient;
        }
        first += 8;
        BigInteger left = first, right = first + 3 * b;
        BigInteger prefix = QuotientPairPrefix(left, lower, upper, modulus, b);
        while (left + 1 < right)
        {
            BigInteger middle = left + (right - left) / 2;
            if (QuotientPairPrefix(middle, lower, upper, modulus, b) == prefix) left = middle;
            else right = middle;
        }
        return left;
    }

    public static BleichenbacherResult RecoverPlaintext(RsaPublicKey publicKey, BigInteger ciphertext, Func<BigInteger, bool> isConforming,
        bool assumeConforming, int maxQueries = 2_000_000, bool manual = false, BleichenbacherTrace? trace = null)
    {
        BigInteger n = publicKey.Modulus;
        if (ciphertext <= 0 || ciphertext >= n) throw new ArgumentException("Ciphertext must be a nonzero canonical RSA representative.");
        if (maxQueries < 1) throw new ArgumentException("Positive oracle query budget required.");
        if (trace is not null && (trace.InitialQueries != 0 || trace.Bands.Count != 0 || trace.Rounds.Count != 0))
            throw new ArgumentException("A fresh attack trace is required.");
        int width = checked((int)(n.GetBitLength() + 7) / 8);
        if (manual)
        {
            int bits = 0; BigInteger value = n;
            while (value > 0) { bits++; value >>= 1; }
            width = (bits + 7) / 8;
        }
        if (width < 11) throw new ArgumentException("RSA modulus is too short for PKCS#1 v1.5 encryption.");
        BigInteger b = BigInteger.One << (8 * (width - 2));

        // A nonunit ciphertext publicly reveals one RSA factor. No oracle
        // call or interval search is needed on this branch.
        BigInteger factor = manual ? Arithmetic.ExtendedGcd(ciphertext, n).Gcd
            : BigInteger.GreatestCommonDivisor(ciphertext, n);
        if (factor != 1)
        {
            BigInteger period = (factor - 1) * (n / factor - 1);
            BigInteger plaintext = Arithmetic.ModExp(ciphertext,
                Arithmetic.InvMod(publicKey.Exponent, period), n);
            if (publicKey.EncryptInt(plaintext) != ciphertext)
                throw new ArgumentException("The public RSA key is not a two-prime key.");
            if (trace is not null) trace.BlindingFactor = 1;
            return new(plaintext, 0, 0, 0, 1);
        }

        int queries = 0;
        bool Ask(BigInteger candidate)
        {
            if (queries >= maxQueries) throw new ArgumentException("Padding-oracle query budget exhausted.");
            queries++;
            return isConforming(candidate);
        }
        BigInteger s0, blinded;
        if (assumeConforming)
        {
            if (!Ask(ciphertext)) throw new ArgumentException("The starting ciphertext is not PKCS-conforming.");
            (s0, blinded) = (1, ciphertext);
        }
        else
        {
            s0 = 2;
            while (true)
            {
                blinded = ciphertext * Arithmetic.ModExp(s0, publicKey.Exponent, n) % n;
                BigInteger divisor = manual ? Arithmetic.ExtendedGcd(s0, n).Gcd
                    : BigInteger.GreatestCommonDivisor(s0, n);
                if (divisor == 1 && Ask(blinded)) break;
                s0++;
            }
        }
        Interval[] intervals = [new(2 * b, 3 * b - 1)];
        int maximumIntervals = 1, rounds = 0;
        if (trace is not null) { trace.InitialQueries = queries; trace.BlindingFactor = s0; }
        BigInteger multiplier = Search(publicKey, blinded, Ask, RsaEncoding.CeilDivide(n, 3 * b), trace);
        while (true)
        {
            rounds++;
            Interval[] before = trace is null ? [] : intervals.ToArray();
            intervals = Refine(intervals, multiplier, n, b, manual);
            trace?.Rounds.Add(new(multiplier, before, intervals.ToArray(), queries));
            if (intervals.Length == 0) throw new ArgumentException("A conforming response eliminated every interval.");
            maximumIntervals = Math.Max(maximumIntervals, intervals.Length);
            // Resolve up to three remaining representatives with public RSA
            // arithmetic, without another query to the private-key service.
            BigInteger remaining = 0;
            foreach (var interval in intervals)
            {
                remaining += interval.Upper - interval.Lower + 1;
                if (remaining > 3) break;
            }
            if (remaining <= 3)
            {
                foreach (var interval in intervals)
                    for (BigInteger candidate = interval.Lower; candidate <= interval.Upper; candidate++)
                    {
                        if (publicKey.EncryptInt(candidate) != blinded) continue;
                        BigInteger unblinded = candidate * Arithmetic.InvMod(s0, n) % n;
                        if (publicKey.EncryptInt(unblinded) != ciphertext)
                            throw new ArgumentException("Recovered representative does not re-encrypt correctly.");
                        return new(unblinded, queries, rounds, maximumIntervals, s0);
                    }
                throw new ArgumentException("No represented plaintext re-encrypts to the ciphertext.");
            }
            if (intervals.Length > 1)
            {
                multiplier = Search(publicKey, blinded, Ask, multiplier + 1, trace, "multiple");
                continue;
            }
            BigInteger lower = intervals[0].Lower, upper = intervals[0].Upper;
            BigInteger r = RsaEncoding.CeilDivide(2 * (upper * multiplier - 2 * b), n);
            bool found = false;
            while (!found)
            {
                BigInteger nextR = FirstNonemptyQuotient(lower, upper, n, b, r);
                if (trace is not null)
                    for (BigInteger skipped = r; skipped < nextR; skipped++)
                    {
                        BigInteger emptyFirst = RsaEncoding.CeilDivide(2 * b + skipped * n, upper);
                        BigInteger emptyLast = RsaEncoding.FloorDivide(3 * b - 1 + skipped * n, lower);
                        if (emptyFirst <= emptyLast)
                            throw new ArithmeticException("Quotient bisection skipped a feasible band.");
                        trace.Bands.Add(new("single", emptyFirst, emptyLast, null, skipped));
                    }
                r = nextR;
                BigInteger first = RsaEncoding.CeilDivide(2 * b + r * n, upper);
                BigInteger last = RsaEncoding.FloorDivide(3 * b - 1 + r * n, lower);
                for (BigInteger candidate = first; candidate <= last; candidate++)
                    if (Ask(blinded * Arithmetic.ModExp(candidate, publicKey.Exponent, n) % n))
                    {
                        trace?.Bands.Add(new("single", first, last, candidate, r));
                        multiplier = candidate; found = true; break;
                    }
                if (!found)
                {
                    trace?.Bands.Add(new("single", first, last, null, r));
                    r++;
                }
            }
        }
    }
    public static BleichenbacherResult RecoverPlaintextManual(
        RsaPublicKey publicKey, BigInteger ciphertext, Func<BigInteger, bool> isConforming,
        bool assumeConforming, int maxQueries = 2_000_000, BleichenbacherTrace? trace = null) =>
        RecoverPlaintext(publicKey, ciphertext, isConforming, assumeConforming, maxQueries, manual: true, trace: trace);
}
