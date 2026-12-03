using System.Numerics;

namespace Cryptopals.Set8;

internal sealed record LengthExtensionAttempt(BigInteger Tweak, int HomogeneousRank, int AffineRank,
    int ForcedRows, bool Accepted, GcmPacket Packet);
internal sealed record ImprovedRecoveryResult(LengthExtensionAttempt Attempt, UInt128 Recovered,
    bool UsedFallback, GcmPacket AcceptedPacket, long FallbackQueries);

internal interface ILengthExtensionOracle
{
    GcmPacket Baseline { get; }
    GcmPacket FullBaseline { get; }
    bool Accepts(GcmPacket packet);
    bool AcceptsTweak(BigInteger tweak);
}

internal sealed class LengthExtensionVictim : ILengthExtensionOracle
{
    private readonly byte[] key;
    private readonly TruncatedTagOracle fullOracle;
    public GcmPacket Baseline { get; }
    public GcmPacket FullBaseline { get; }
    internal int Queries { get; private set; }

    internal LengthExtensionVictim(byte[] key, bool manualCache = false)
    {
        this.key = (byte[])key.Clone();
        Baseline = ManualGcm.Encrypt(this.key, Solution8_63.Nonce,
            new byte[16 * Solution8_64.MessageBlocks - 8], tagBits: Solution8_64.TagBits);
        FullBaseline = ManualGcm.Encrypt(this.key, Solution8_63.Nonce,
            new byte[16 * Solution8_64.MessageBlocks], tagBits: Solution8_64.TagBits);
        fullOracle = new TruncatedTagOracle(this.key, FullBaseline, manualCache);
    }

    public bool Accepts(GcmPacket packet)
    {
        ++Queries;
        return ManualGcm.Authenticate(key, packet);
    }

    public bool AcceptsTweak(BigInteger tweak)
    {
        ++Queries;
        return fullOracle.Accepts(tweak);
    }
}

internal static class Solution8_65
{
    private static UInt128[] MultiplicationMap(UInt128 coefficient)
    {
        UInt128[] rows = new UInt128[128];
        for (int column = 0; column < 128; column++)
        {
            UInt128 value = Gf128.Multiply(coefficient, (UInt128)1 << column);
            for (int row = 0; row < 128; row++) if (((value >> row) & 1) != 0) rows[row] |= (UInt128)1 << column;
        }
        return rows;
    }

    internal static LengthExtensionAttempt Attempt(ILengthExtensionOracle? victim = null)
    {
        ILengthExtensionOracle oracle = victim ?? new LengthExtensionVictim(Solution8_63.Key);
        int originalBytes = 16 * Solution8_64.MessageBlocks - 8, extendedBytes = 16 * Solution8_64.MessageBlocks;
        byte[] oldLength = ManualGcm.LengthBlockManual(0, originalBytes);
        byte[] newLength = ManualGcm.LengthBlockManual(0, extendedBytes);
        UInt128[] fixedMap = MultiplicationMap(Gf128.FromBlock(oldLength) ^ Gf128.FromBlock(newLength));
        UInt128[][] maps = Solution8_64.VariableMaps();
        UInt128[] candidates = Enumerable.Range(0, 128).Select(bit => (UInt128)1 << bit).ToArray();
        int forced = maps.Length / candidates.Length;
        BigInteger[] equations = Solution8_64.Dependency(maps, candidates, forced);
        int[] targets = new int[equations.Length]; int position = 0;
        for (int row = 0; row < forced; row++) foreach (UInt128 candidate in candidates)
        {
            int target = BinaryMatrix.Dot(fixedMap[row], candidate);
            if (target != BinaryMatrix.DotManual(fixedMap[row], candidate))
                throw new InvalidOperationException("Bit-count and manual dot products disagreed.");
            targets[position++] = target;
        }
        BinarySolution homogeneous = BinaryMatrix.Solve(equations, new int[equations.Length],
            Solution8_64.Variables, certifyRows: true);
        BinaryMatrix.CertifyHomogeneousBasis(
            equations, homogeneous.Nullspace, Solution8_64.Variables,
            homogeneous.Rank, homogeneous.FreeColumns, homogeneous.PivotColumns,
            homogeneous.PivotRows, homogeneous.RowProvenance);
        if (homogeneous.Rank != Solution8_64.Variables)
            throw new InvalidOperationException("Length-extension equations are not uniquely solvable.");
        BinarySolution affine = BinaryMatrix.Solve(equations, targets, Solution8_64.Variables);
        if (affine.Rank != Solution8_64.Variables || affine.Nullspace.Length != 0)
            throw new InvalidOperationException("Affine length-extension solution is not unique.");
        for (int row = 0; row < equations.Length; row++)
            if (BinaryMatrix.DotManual(equations[row], affine.Particular, Solution8_64.Variables) != targets[row])
                throw new InvalidOperationException("Affine solution failed its packed equations.");
        UInt128[] difference = Solution8_64.MapForTweak(maps, affine.Particular)
            .Zip(fixedMap, (left, right) => left ^ right).ToArray();
        if (difference.Take(forced).Any(value => value != 0)) throw new InvalidOperationException("Affine cancellation failed.");
        GcmPacket baseline = oracle.Baseline;
        if (baseline.Ciphertext.Length != originalBytes || baseline.Aad.Length != 0)
            throw new ArgumentException("Victim packet has the wrong length or associated data.");
        GcmPacket packet = new(baseline.Nonce,
            Solution8_64.ApplyTweak([.. baseline.Ciphertext, .. new byte[8]], affine.Particular),
            baseline.Aad, baseline.Tag);
        bool accepted = oracle.Accepts(packet);
        return new(affine.Particular, homogeneous.Rank, affine.Rank, forced, accepted, packet);
    }

    private static bool AuditAttempt(LengthExtensionAttempt attempt, byte[] key)
    {
        int originalBytes = 16 * Solution8_64.MessageBlocks - 8;
        byte[] oldLength = ManualGcm.LengthBlockManual(0, originalBytes);
        byte[] newLength = ManualGcm.LengthBlockManual(0, originalBytes + 8);
        UInt128[] fixedMap = MultiplicationMap(Gf128.FromBlock(oldLength) ^ Gf128.FromBlock(newLength));
        UInt128 h = ManualGcm.AuthenticationKey(key);
        if (fixedMap.Take(attempt.ForcedRows).Any(row =>
            BinaryMatrix.Dot(row, h) != BinaryMatrix.DotManual(row, h)))
            return false;
        UInt128[] difference = Solution8_64.MapForTweak(Solution8_64.VariableMaps(), attempt.Tweak)
            .Zip(fixedMap, (left, right) => left ^ right).ToArray();
        return attempt.Accepted == ((uint)BinaryMatrix.Apply(difference[..32], h) == 0) &&
            attempt.Accepted == ManualGcm.Authenticate(key, attempt.Packet);
    }

    public static ImprovedRecoveryResult Solve(ILengthExtensionOracle? victim = null)
    {
        ILengthExtensionOracle oracle = victim ?? new LengthExtensionVictim(Solution8_63.Key);
        LengthExtensionAttempt attempt = Attempt(oracle);
        // The affine forgery does not determine H. Recover it against this
        // same victim's public full-length packet and authentication oracle.
        var (recovered, _, fallbackQueries, lastTweak, _) =
            Solution8_64.Recover(oracle.AcceptsTweak);
        GcmPacket baseline = oracle.FullBaseline;
        GcmPacket forged = new(baseline.Nonce,
            Solution8_64.ApplyTweak(baseline.Ciphertext, lastTweak),
            baseline.Aad, baseline.Tag);
        if (forged.Ciphertext.SequenceEqual(baseline.Ciphertext) || !oracle.Accepts(forged))
            throw new InvalidOperationException("Fallback did not forge a packet for this victim.");
        return attempt.Accepted
            ? new(attempt, recovered, false, attempt.Packet, fallbackQueries)
            : new(attempt, recovered, true, forged, fallbackQueries);
    }
    public static bool Challenge65()
    {
        var victim = new LengthExtensionVictim(Solution8_63.Key);
        ImprovedRecoveryResult result = Solve(victim);
        return result.Attempt.ForcedRows == 17 && result.Attempt.HomogeneousRank == Solution8_64.Variables &&
            result.Attempt.AffineRank == Solution8_64.Variables && result.Attempt.Tweak != 0 &&
            (result.UsedFallback == !result.Attempt.Accepted) &&
            result.Attempt.Packet.Ciphertext.Length == 16 * Solution8_64.MessageBlocks &&
            result.Recovered == ManualGcm.AuthenticationKey(Solution8_63.Key) &&
            victim.Queries == result.FallbackQueries + 2 &&
            AuditAttempt(result.Attempt, Solution8_63.Key) &&
            ManualGcm.Authenticate(Solution8_63.Key, result.AcceptedPacket);
    }

    internal static bool CustomVictimFixture()
    {
        byte[] alternative = Convert.FromHexString("1056c84d9e37a2055fb3e148dc96702a");
        var victim = new LengthExtensionVictim(alternative);
        ImprovedRecoveryResult result = Solve(victim);
        return result.Recovered == ManualGcm.AuthenticationKey(alternative) &&
            victim.Queries == result.FallbackQueries + 2 &&
            ManualGcm.Authenticate(alternative, result.AcceptedPacket);
    }
}
