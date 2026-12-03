using System.Numerics;
using System.Security.Cryptography;

namespace Cryptopals.Set8;

internal sealed record TruncatedRecoveryResult(UInt128 Recovered, UInt128 Actual, int Rounds,
    long OracleQueries, int FinalRank, GcmPacket SourcePacket, GcmPacket ForgedPacket);

internal sealed class TruncatedTagOracle
{
    private readonly byte[] key;
    private readonly UInt128[] effects;
    private readonly Dictionary<BigInteger, UInt128> deltaEffects = new();
    private readonly List<(BigInteger Delta, UInt128 Effect)> linearDeltaEffects = [];
    private readonly bool manualCache;
    private BigInteger previousTweak;
    private UInt128 previousDifference;
    public long Queries { get; private set; }

    internal TruncatedTagOracle(byte[] key, GcmPacket baseline, bool manualCache = false)
    {
        if (baseline.Ciphertext.Length != 16 * Solution8_64.MessageBlocks ||
            baseline.Tag.Length * 8 != Solution8_64.TagBits)
            throw new ArgumentException("Baseline needs 2^17 full blocks and a 32-bit tag.");
        if (!ManualGcm.Authenticate(key, baseline))
            throw new ArgumentException("Baseline packet must authenticate.");
        this.key = key.ToArray();
        this.manualCache = manualCache;
        UInt128 h = ManualGcm.AuthenticationKey(key);
        effects = Solution8_64.VariableMaps().Select(map => BinaryMatrix.Apply(map, h)).ToArray();
    }

    internal bool Accepts(BigInteger tweak)
    {
        if (tweak <= 0 || tweak >= BigInteger.One << Solution8_64.Variables)
            throw new ArgumentException("Tweak must be a nonzero editable-bit vector.");
        Queries++;
        // The secret effect is linear: E(t) = E(previous) ^ E(t ^ previous).
        // Gray-code queries reuse a small set of deltas.
        BigInteger delta = tweak ^ previousTweak;
        UInt128 deltaEffect = 0;
        bool hit = false;
        if (manualCache)
        {
            foreach ((BigInteger cachedDelta, UInt128 cachedEffect) in linearDeltaEffects)
                if (cachedDelta == delta)
                {
                    deltaEffect = cachedEffect;
                    hit = true;
                    break;
                }
        }
        else
        {
            hit = deltaEffects.TryGetValue(delta, out deltaEffect);
        }
        if (!hit)
        {
            BigInteger remaining = delta;
            for (int index = 0; remaining > 0; index++, remaining >>= 1)
                if (!remaining.IsEven)
                    deltaEffect ^= effects[index];
            if (manualCache)
            {
                if (linearDeltaEffects.Count >= 256)
                    linearDeltaEffects.Clear();
                linearDeltaEffects.Add((delta, deltaEffect));
            }
            else
            {
                if (deltaEffects.Count >= 256)
                    deltaEffects.Clear();
                deltaEffects.Add(delta, deltaEffect);
            }
        }
        UInt128 difference = previousDifference ^ deltaEffect;
        previousTweak = tweak;
        previousDifference = difference;
        return (uint)difference == 0;
    }

    internal bool Authenticate(GcmPacket packet) => ManualGcm.Authenticate(key, packet);
}

internal static class Solution8_64
{
    internal const int MessageBlocks = 1 << 17, Variables = 17 * 128, TagBits = 32;
    private static readonly int[] PowerIndices = Enumerable.Range(1, 17).ToArray();
    private static UInt128[][]? mapsCache;
    private static TruncatedRecoveryResult? resultCache;

    private static UInt128[] ColumnsToRows(UInt128[] columns)
    {
        UInt128[] rows = new UInt128[128];
        for (int column = 0; column < 128; column++)
        {
            for (int row = 0; row < 128; row++)
            {
                if (((columns[column] >> row) & 1) != 0)
                    rows[row] |= (UInt128)1 << column;
            }
        }
        return rows;
    }

    internal static UInt128[][] VariableMaps()
    {
        if (mapsCache is not null) return mapsCache;
        UInt128[] frobenius = Enumerable.Range(0, 128).Select(bit => (UInt128)1 << bit).ToArray();
        List<UInt128[]> maps = [];
        foreach (int _ in PowerIndices)
        {
            frobenius = frobenius.Select(value => Gf128.Multiply(value, value)).ToArray();
            for (int bit = 0; bit < 128; bit++)
            {
                UInt128 delta = (UInt128)1 << bit;
                maps.Add(ColumnsToRows(frobenius.Select(value => Gf128.Multiply(delta, value)).ToArray()));
            }
        }
        return mapsCache = [.. maps];
    }

    internal static string ForcedMatrixSha256(int forcedRows = 17)
    {
        if (forcedRows < 0 || forcedRows > 128) throw new ArgumentOutOfRangeException(nameof(forcedRows));
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> encoded = stackalloc byte[16];
        foreach (UInt128[] map in VariableMaps())
            for (int row = 0; row < forcedRows; row++)
            {
                UInt128 value = map[row];
                for (int index = 0; index < encoded.Length; index++)
                    encoded[index] = (byte)(value >> (8 * index));
                hash.AppendData(encoded);
            }
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    internal static UInt128[] MapForTweak(UInt128[][] maps, BigInteger tweak)
    {
        UInt128[] rows = new UInt128[128];
        for (int variable = 0; tweak > 0; variable++, tweak >>= 1)
        {
            if (tweak.IsEven)
                continue;
            for (int row = 0; row < 128; row++)
                rows[row] ^= maps[variable][row];
        }
        return rows;
    }

    internal static BigInteger[] Dependency(UInt128[][] maps, UInt128[] candidates, int forced)
    {
        BigInteger[] equations = new BigInteger[forced * candidates.Length];
        int position = 0;
        for (int output = 0; output < forced; output++)
            foreach (UInt128 candidate in candidates)
            {
                BigInteger equation = 0;
                for (int variable = 0; variable < maps.Length; variable++)
                    if (BinaryMatrix.Dot(maps[variable][output], candidate) != 0)
                        equation |= BigInteger.One << variable;
                equations[position++] = equation;
            }
        return equations;
    }

    internal static BigInteger[] ProgressWindow(BigInteger[] basis, UInt128[][] maps,
        UInt128[] candidates, int forced)
    {
        int remaining = TagBits - forced, width = remaining + 1;
        if (basis.Length < width)
            throw new InvalidOperationException("Dependency space is too small for progress.");
        BigInteger[] variableEffects = new BigInteger[maps.Length];
        for (int variable = 0; variable < maps.Length; variable++)
        {
            BigInteger signature = 0;
            for (int row = forced; row < TagBits; row++)
                for (int candidate = 0; candidate < candidates.Length; candidate++)
                    if (BinaryMatrix.Dot(maps[variable][row], candidates[candidate]) != 0)
                        signature |= BigInteger.One << ((row - forced) * candidates.Length + candidate);
            variableEffects[variable] = signature;
        }
        Dictionary<int, BigInteger> pivots = [];
        List<BigInteger> selected = [];
        foreach (BigInteger tweak in basis)
        {
            BigInteger signature = 0;
            BigInteger word = tweak;
            for (int variable = 0; word > 0; variable++, word >>= 1)
                if (!word.IsEven)
                    signature ^= variableEffects[variable];
            while (signature > 0)
            {
                int pivot = checked((int)signature.GetBitLength() - 1);
                if (!pivots.TryGetValue(pivot, out BigInteger reduced))
                {
                    pivots.Add(pivot, signature);
                    selected.Add(tweak);
                    break;
                }
                signature ^= reduced;
            }
            if (selected.Count == width) return [.. selected];
        }
        return SourceRowSpanWindow(basis, maps, candidates, forced, width);
    }

    internal static BigInteger[] SourceRowSpanWindow(BigInteger[] basis,
        UInt128[][] maps, UInt128[] candidates, int forced, int width)
    {
        BigInteger[] residualRows = Dependency(maps, candidates, TagBits)
            .Skip(forced * candidates.Length).ToArray();
        BigInteger[] signatures = new BigInteger[basis.Length];
        for (int index = 0; index < basis.Length; index++)
            for (int position = 0; position < residualRows.Length; position++)
                if (BinaryMatrix.Dot(residualRows[position], basis[index]) != 0)
                    signatures[index] |= BigInteger.One << position;
        return ExplicitSpanWindow(basis, signatures, width);
    }

    internal static BigInteger[] ExplicitSpanWindow(BigInteger[] basis,
        BigInteger[] signatures, int width)
    {
        if (basis.Length != signatures.Length)
            throw new ArgumentException("Every basis tweak needs one residual-row signature.");
        HashSet<BigInteger> span = [BigInteger.Zero];
        List<BigInteger> selected = [];
        for (int index = 0; index < basis.Length; index++)
        {
            BigInteger tweak = basis[index], signature = signatures[index];
            if (span.Contains(signature)) continue;
            selected.Add(tweak);
            if (selected.Count == width) return [.. selected];
            foreach (BigInteger previous in span.ToArray())
                span.Add(previous ^ signature);
        }
        throw new InvalidOperationException("Remaining tag bits exceed independent rank effects.");
    }

    internal static BigInteger[] ExplicitSpanWindowManual(BigInteger[] basis,
        BigInteger[] signatures, int width)
    {
        if (basis.Length != signatures.Length)
            throw new ArgumentException("Every basis tweak needs one residual-row signature.");
        List<BigInteger> span = [BigInteger.Zero];
        List<BigInteger> selected = [];
        for (int index = 0; index < basis.Length; index++)
        {
            BigInteger signature = signatures[index];
            if (span.Contains(signature)) continue;
            selected.Add(basis[index]);
            if (selected.Count == width) return [.. selected];
            BigInteger[] previous = [.. span];
            foreach (BigInteger value in previous) span.Add(value ^ signature);
        }
        throw new InvalidOperationException("Remaining tag bits exceed independent rank effects.");
    }

    internal static void CertifyProgressWindow(BigInteger[] window, BigInteger[] equations,
        UInt128[][] maps, UInt128[] candidates, int forced)
    {
        int remaining = TagBits - forced, width = remaining + 1;
        BigInteger upper = BigInteger.One << Variables;
        if (window.Length != width || window.Any(tweak => tweak <= 0 || tweak >= upper))
            throw new InvalidOperationException("Progress window has invalid size or tweak.");
        foreach (BigInteger tweak in window)
            foreach (BigInteger equation in equations)
                if (BinaryMatrix.Dot(equation, tweak) != 0)
                    throw new InvalidOperationException("Progress window violates a forced tag equation.");
        BigInteger[] signatures = new BigInteger[width];
        for (int choice = 0; choice < width; choice++)
        {
            UInt128[] effect = MapForTweak(maps, window[choice]);
            BigInteger signature = 0;
            for (int row = forced; row < TagBits; row++)
                for (int candidate = 0; candidate < candidates.Length; candidate++)
                    if (BinaryMatrix.Dot(effect[row], candidates[candidate]) != 0)
                        signature |= BigInteger.One <<
                            ((row - forced) * candidates.Length + candidate);
            signatures[choice] = signature;
        }
        BigInteger[] residualRows = Dependency(maps, candidates, TagBits)
            .Skip(forced * candidates.Length).ToArray();
        for (int choice = 0; choice < width; choice++)
        {
            BigInteger rowSignature = 0;
            for (int position = 0; position < residualRows.Length; position++)
                if (BinaryMatrix.Dot(residualRows[position], window[choice]) != 0)
                    rowSignature |= BigInteger.One << position;
            if (rowSignature != signatures[choice])
                throw new InvalidOperationException(
                    "Progress signature disagrees with source rows.");
        }
        if (BinaryMatrix.Solve(signatures, new int[width], remaining * candidates.Length).Rank != width)
            throw new InvalidOperationException("Progress window lacks independent public effects.");
    }

    internal static (int Forced, BigInteger[] Window) SelectProgressWindow(
        UInt128[][] maps, UInt128[] candidates, int preferredForced)
    {
        foreach (int forced in new[] { preferredForced, 16 }.Distinct())
        {
            BigInteger[] equations = Dependency(maps, candidates, forced);
            BinarySolution space = BinaryMatrix.Solve(
                equations, new int[equations.Length], Variables, certifyRows: true);
            BinaryMatrix.CertifyHomogeneousBasis(
                equations, space.Nullspace, Variables, space.Rank, space.FreeColumns,
                space.PivotColumns, space.PivotRows, space.RowProvenance);
            try
            {
                BigInteger[] window = ProgressWindow(space.Nullspace, maps, candidates, forced);
                CertifyProgressWindow(window, equations, maps, candidates, forced);
                return (forced, window);
            }
            catch (InvalidOperationException) when (forced != 16)
            {
                // Retry with the fixed-width proof route.
            }
        }
        throw new InvalidOperationException("The fallback window was not attempted.");
    }

    internal static bool FallbackWindowFixture()
    {
        BigInteger[] independent = Enumerable.Range(0, 17)
            .Select(bit => BigInteger.One << bit).ToArray();
        if (!ExplicitSpanWindow(independent, independent, 17).SequenceEqual(independent) ||
            !ExplicitSpanWindowManual(independent, independent, 17).SequenceEqual(independent) ||
            !ExplicitSpanWindowManual([1, 2, 4], [1, 1, 2], 2)
                .SequenceEqual(ExplicitSpanWindow([1, 2, 4], [1, 1, 2], 2)))
            return false;
        UInt128[][] maps = Enumerable.Range(0, Variables)
            .Select(_ => new UInt128[128]).ToArray();
        for (int index = 0; index < 17; index++)
            maps[index][16 + index / 2] = (UInt128)1 << (index % 2);
        if (!SourceRowSpanWindow(independent, maps, [(UInt128)1, (UInt128)2], 16, 17)
            .SequenceEqual(independent)) return false;
        (int forced, BigInteger[] window) = SelectProgressWindow(
            maps, [(UInt128)1, (UInt128)2], 31);
        return forced == 16 && window.Length == 17 &&
            window.Distinct().Count() == window.Length;
    }

    internal static bool BoundaryWindowFixture()
    {
        if (!BinaryMatrix.ExhaustiveSmallSystemsFixture()) return false;
        if (!FullGrayScanFixture()) return false;
        BigInteger denseRow = (BigInteger.One << Variables) - 1;
        BigInteger sparseVector = (BigInteger.One << 0) |
            (BigInteger.One << 127) | (BigInteger.One << 2048);
        if (BinaryMatrix.Dot(denseRow, sparseVector) !=
            BinaryMatrix.DotManual(denseRow, sparseVector, Variables)) return false;
        UInt128[][] maps = VariableMaps();
        BigInteger probed = 0;
        var (rank127Key, rank127Queries) = DisambiguateZeroKey(
            tweak => { probed = tweak; return false; }, maps, (UInt128)1 << 127);
        if (rank127Key != (UInt128)1 << 127 || rank127Queries != 1 ||
            probed <= 0 || probed >= (BigInteger.One << 128)) return false;
        var (zeroKey, zeroQueries) = ResolveFinalKey(
            _ => throw new InvalidOperationException("A full-rank key needs no probe."),
            maps, []);
        if (zeroKey != 0 || zeroQueries != 0) return false;
        if (!DependencyPackingFixture(maps)) return false;
        foreach (int dimension in new[] { 2, 17, 18, 64, 127, 128 })
        {
            UInt128[] candidates = Enumerable.Range(0, dimension)
                .Select(bit => (UInt128)1 << bit).ToArray();
            (int forced, BigInteger[] window) = SelectProgressWindow(maps, candidates, 16);
            if (forced != 16 || window.Length != 17) return false;
            BigInteger[] signatures = new BigInteger[window.Length];
            for (int choice = 0; choice < window.Length; choice++)
            {
                UInt128[] difference = MapForTweak(maps, window[choice]);
                BigInteger signature = 0;
                for (int row = 0; row < TagBits; row++)
                    for (int candidate = 0; candidate < dimension; candidate++)
                    {
                        int bit = BinaryMatrix.Dot(difference[row], candidates[candidate]);
                        if (row < forced && bit != 0) return false;
                        if (row >= forced && bit != 0)
                            signature |= BigInteger.One << ((row - forced) * dimension + candidate);
                    }
                signatures[choice] = signature;
            }
            if (BinaryMatrix.Solve(signatures, new int[signatures.Length],
                (TagBits - forced) * dimension).Rank != 17) return false;
        }
        return true;
    }

    private static bool DependencyPackingFixture(UInt128[][] maps)
    {
        foreach (int power in new[] { 1, 9, 17 })
        foreach (int deltaBit in new[] { 0, 37, 127 })
        foreach (int inputBit in new[] { 0, 61, 127 })
        {
            UInt128 input = (UInt128)1 << inputBit;
            for (int step = 0; step < power; step++)
                input = Gf128.Multiply(input, input);
            UInt128 column = Gf128.Multiply((UInt128)1 << deltaBit, input);
            foreach (int output in new[] { 0, 16, 31 })
                if (((maps[(power - 1) * 128 + deltaBit][output] >> inputBit) & 1) !=
                    ((column >> output) & 1))
                    return false;
        }
        UInt128[] candidates = [0, 1, ((UInt128)1 << 127) | ((UInt128)1 << 61) | 1];
        BigInteger[] equations = Dependency(maps, candidates, TagBits);
        foreach (int output in new[] { 0, 16, 31 })
        for (int candidate = 0; candidate < candidates.Length; candidate++)
        foreach (int variable in new[] { 0, 127, 128, Variables - 1 })
            if ((int)((equations[output * candidates.Length + candidate] >> variable) & 1) !=
                BinaryMatrix.DotManual(maps[variable][output], candidates[candidate]))
                return false;
        UInt128 denseCandidate = ((UInt128)0x61651FEA6B5832B9UL << 64) |
            0x44E598A795A299F6UL;
        UInt128[] expectedEffects = new UInt128[Variables];
        UInt128 frobenius = denseCandidate;
        int position = 0;
        foreach (int _ in PowerIndices)
        {
            frobenius = Gf128.Multiply(frobenius, frobenius);
            for (int deltaBit = 0; deltaBit < 128; deltaBit++)
            {
                UInt128 expected = Gf128.Multiply((UInt128)1 << deltaBit, frobenius);
                if (BinaryMatrix.Apply(maps[position], denseCandidate) != expected)
                    return false;
                expectedEffects[position++] = expected;
            }
        }
        if (position != Variables) return false;
        BigInteger[] fullEquations = Dependency(maps, [denseCandidate], TagBits);
        for (int output = 0; output < TagBits; output++)
        {
            BigInteger expectedRow = 0;
            for (int variable = 0; variable < Variables; variable++)
                if (((expectedEffects[variable] >> output) & 1) != 0)
                    expectedRow |= BigInteger.One << variable;
            if (fullEquations[output] != expectedRow) return false;
        }
        return true;
    }

    internal static (BigInteger Tweak, long Queries) Accepted(
        BigInteger[] basis, Func<BigInteger, bool> accepts, int remainingTagBits,
        Func<BigInteger, bool>? improvesRank = null)
    {
        int width = remainingTagBits + 1;
        if (basis.Length < width)
            throw new InvalidOperationException("Dependency space is too small for guaranteed search.");
        int step = Math.Max(1, basis.Length / width);
        long queries = 0;
        int starts = basis.Length == width ? 1 : basis.Length;
        for (int start = 0; start < starts; start++)
        {
            BigInteger tweak = 0;
            for (int selection = 1; selection < 1 << width; selection++)
            {
                int bit = BitOperations.TrailingZeroCount((uint)selection);
                tweak ^= basis[(start + bit * step) % basis.Length];
                queries++;
                if (accepts(tweak) && (improvesRank is null || improvesRank(tweak)))
                    return (tweak, queries);
            }
        }
        throw new InvalidOperationException("Accepted tweaks did not advance key rank.");
    }

    internal static int TrailingZeroIndexManual(uint positive)
    {
        if (positive == 0) throw new ArgumentOutOfRangeException(nameof(positive));
        int index = 0;
        while ((positive & 1) == 0)
        {
            positive >>= 1;
            index++;
        }
        return index;
    }

    private static bool FullGrayScanFixture()
    {
        BigInteger[] basis = Enumerable.Range(0, 17)
            .Select(index => BigInteger.One << (128 * index + (7 * index) % 128))
            .ToArray();
        int queries = 0;
        bool valid = true;
        try
        {
            Accepted(basis, tweak =>
            {
                queries++;
                int gray = queries ^ (queries >> 1);
                BigInteger expected = 0;
                for (int index = 0; index < basis.Length; index++)
                    if (((gray >> index) & 1) != 0) expected ^= basis[index];
                if (tweak != expected ||
                    BitOperations.TrailingZeroCount((uint)queries) !=
                        TrailingZeroIndexManual((uint)queries))
                    valid = false;
                return false;
            }, 16);
            return false;
        }
        catch (InvalidOperationException)
        {
            return valid && queries == (1 << 17) - 1;
        }
    }

    internal static byte[] ApplyTweak(byte[] ciphertext, BigInteger tweak)
    {
        byte[] output = ciphertext.ToArray();
        for (int group = 0; group < PowerIndices.Length; group++)
        {
            UInt128 delta = (UInt128)(tweak & ((BigInteger.One << 128) - 1));
            tweak >>= 128;
            if (delta == 0)
                continue;
            int block = MessageBlocks + 1 - (1 << PowerIndices[group]);
            byte[] encoded = Gf128.ToBlock(delta);
            for (int index = 0; index < 16; index++)
                output[block * 16 + index] ^= encoded[index];
        }
        return output;
    }

    internal static (UInt128 Key, int Queries) DisambiguateZeroKey(
        Func<BigInteger, bool> accepts, UInt128[][] maps, UInt128 candidate)
    {
        if (candidate == 0)
            throw new ArgumentException("The remaining nullspace direction must be nonzero.", nameof(candidate));
        // GCM64ProbeExistence proves the first 128 source columns suffice.
        for (int variable = 0; variable < Math.Min(128, maps.Length); variable++)
        {
            if (!maps[variable].Take(TagBits).Any(row => BinaryMatrix.Dot(row, candidate) != 0))
                continue;
            return (accepts(BigInteger.One << variable) ? (UInt128)0 : candidate, 1);
        }
        throw new InvalidOperationException("No editable bit distinguishes zero from the candidate.");
    }

    internal static (UInt128 Key, int Queries) ResolveFinalKey(
        Func<BigInteger, bool> accepts, UInt128[][] maps, UInt128[] finalBasis)
    {
        if (finalBasis.Length == 0) return ((UInt128)0, 0);
        if (finalBasis.Length == 1)
            return DisambiguateZeroKey(accepts, maps, finalBasis[0]);
        throw new InvalidOperationException("Fewer than 127 independent key equations.");
    }

    internal static (UInt128 Recovered, int Rounds, long Queries, BigInteger LastTweak, int Rank)
        Recover(Func<BigInteger, bool> accepts)
    {
        UInt128[][] maps = VariableMaps();
        List<UInt128> knowledge = [];
        long queries = 0;
        int rounds = 0;
        BigInteger lastTweak = 0;
        while (BinaryMatrix.Independent(knowledge).Length < 127)
        {
            knowledge = [.. BinaryMatrix.Independent(knowledge)];
            int oldRank = knowledge.Count;
            UInt128[] candidateBasis = BinaryMatrix.Nullspace128(knowledge);
            int preferredForced = Math.Min(TagBits - 1, Variables / candidateBasis.Length - 1);
            (int forced, BigInteger[] progressWindow) =
                SelectProgressWindow(maps, candidateBasis, preferredForced);
            bool ImprovesRank(BigInteger tweak)
            {
                UInt128[] difference = MapForTweak(maps, tweak);
                return BinaryMatrix.Independent(knowledge.Concat(
                    difference[forced..TagBits])).Length > oldRank;
            }
            (lastTweak, long used) = Accepted(progressWindow, accepts,
                TagBits - forced, ImprovesRank);
            if (used > (1 << 17) - 1)
                throw new InvalidOperationException("Progress window exceeded its certified query cap.");
            queries += used;
            UInt128[] difference = MapForTweak(maps, lastTweak);
            if (difference.Take(forced).Any(row => candidateBasis.Any(candidate => BinaryMatrix.Dot(row, candidate) != 0)))
                throw new InvalidOperationException("Dependency postcondition failed.");
            knowledge.AddRange(difference[forced..TagBits]);
            rounds++;
            int rank = BinaryMatrix.Independent(knowledge).Length;
            if (rank <= oldRank)
                throw new InvalidOperationException("Accepted tweak did not advance key rank.");
        }
        UInt128[] finalBasis = BinaryMatrix.Nullspace128(BinaryMatrix.Independent(knowledge));
        (UInt128 recovered, int probeQueries) = ResolveFinalKey(accepts, maps, finalBasis);
        queries += probeQueries;
        if (queries > 16_646_018)
            throw new InvalidOperationException("Recovery exceeded its certified query cap.");
        return (recovered, rounds, queries, lastTweak, BinaryMatrix.Independent(knowledge).Length);
    }

    public static TruncatedRecoveryResult Solve()
    {
        if (resultCache is not null) return resultCache;
        GcmPacket baseline = ManualGcm.Encrypt(Solution8_63.Key, Solution8_63.Nonce,
            new byte[16 * MessageBlocks], tagBits: TagBits);
        TruncatedTagOracle oracle = new(Solution8_63.Key, baseline);
        var (recovered, rounds, queries, lastTweak, rank) = Recover(oracle.Accepts);
        GcmPacket forged = new(Solution8_63.Nonce, ApplyTweak(baseline.Ciphertext, lastTweak), [], baseline.Tag);
        if (!oracle.Authenticate(forged) || oracle.Queries != queries ||
            forged.Ciphertext.SequenceEqual(baseline.Ciphertext))
            throw new InvalidOperationException("Oracle transcript did not yield a real forgery.");
        return resultCache = new(recovered, ManualGcm.AuthenticationKey(Solution8_63.Key), rounds, queries,
            rank, baseline, forged);
    }

    public static bool Challenge64()
    {
        TruncatedRecoveryResult result = Solve();
        return result.Recovered == result.Actual && (result.FinalRank is 127 or 128) &&
            result.ForgedPacket.Ciphertext.Length == 16 * MessageBlocks &&
            !result.SourcePacket.Ciphertext.SequenceEqual(result.ForgedPacket.Ciphertext) &&
            ManualGcm.Authenticate(Solution8_63.Key, result.ForgedPacket);
    }
}
