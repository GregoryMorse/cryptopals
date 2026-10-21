namespace Cryptopals.Set7;

public sealed record ExpandableStage(byte[] Short, byte[] Long, byte[] State);
public sealed record SecondPreimage(byte[] Original, byte[] Forged, byte[] Digest,
    int BridgeIndex, int ExpandableBlocks, int CompressionCalls);

public static class Solution7_53
{
    private static readonly Lazy<SecondPreimage> Cached = new(() => Compute(8, manual: false));
    private static readonly Lazy<SecondPreimage> CachedManual = new(() => Compute(8, manual: true));

    public static (List<ExpandableStage> Stages, byte[] State, int Calls)
        BuildExpandable(ToyHash toy, int levels, bool manual = false)
    {
        if (levels is < 1 or > 12) throw new ArgumentException("Use 1..12 expandable-message levels.");
        byte[] state = toy.Initial;
        List<ExpandableStage> stages = [];
        int calls = 0;
        for (int level = 0; level < levels; level++)
        {
            int dummyCount = 1 << (levels - level - 1);
            var dummyBytes = new List<byte>(dummyCount * ToyHash.BlockSize);
            for (int index = 0; index < dummyCount; index++)
                dummyBytes.AddRange(manual ? ToyHash.CounterBlockManual(index, (byte)(0x40 + level))
                    : ToyHash.CounterBlock(index, (byte)(0x40 + level)));
            byte[] dummy = dummyBytes.ToArray();
            byte[] longState = manual ? toy.StateManual(dummy, state) : toy.State(dummy, state);
            CollisionStep collision = manual
                ? toy.CrossStateCollisionManual(state, longState, (byte)(0x10 + level))
                : toy.CrossStateCollision(state, longState, (byte)(0x10 + level));
            state = collision.State;
            stages.Add(new(collision.Left, [.. dummy, .. collision.Right], state));
            calls += collision.Calls + dummyCount;
        }
        return (stages, state, calls);
    }

    public static byte[] ExpandTo(IReadOnlyList<ExpandableStage> stages, int blockCount)
    {
        int minimum = stages.Count;
        int maximum = minimum + (1 << minimum) - 1;
        if (blockCount < minimum || blockCount > maximum)
            throw new ArgumentException("Requested length is outside the expandable range.");
        int extra = blockCount - minimum;
        var result = new List<byte>();
        for (int index = 0; index < stages.Count; index++)
        {
            int bit = 1 << (minimum - index - 1);
            result.AddRange((extra & bit) == 0 ? stages[index].Short : stages[index].Long);
        }
        if (result.Count / ToyHash.BlockSize != blockCount)
            throw new InvalidOperationException("Expandable-message length accounting failed.");
        return result.ToArray();
    }

    public static SecondPreimage Solve(int levels = 8) => levels == 8 ? Cached.Value : Compute(levels, manual: false);
    public static SecondPreimage SolveManual(int levels = 8) => levels == 8 ? CachedManual.Value : Compute(levels, manual: true);

    private static SecondPreimage Compute(int levels, bool manual)
    {
        var toy = new ToyHash(2);
        int targetBlocks = 1 << levels;
        var originalBytes = new List<byte>(targetBlocks * ToyHash.BlockSize);
        for (int index = 0; index < targetBlocks; index++)
            originalBytes.AddRange(manual ? ToyHash.CounterBlockManual(index, 0x60)
                : ToyHash.CounterBlock(index, 0x60));
        byte[] original = originalBytes.ToArray();
        var expandable = BuildExpandable(toy, levels, manual);
        byte[] state = toy.Initial;
        var targets = new Dictionary<string, int>(StringComparer.Ordinal);
        int[] targetsManual = new int[1 << 16];
        Array.Fill(targetsManual, -1);
        for (int index = 1; index < targetBlocks; index++)
        {
            state = manual
                ? toy.CompressManual(state, original.AsSpan((index - 1) * ToyHash.BlockSize, ToyHash.BlockSize))
                : toy.Compress(state, original.AsSpan((index - 1) * ToyHash.BlockSize, ToyHash.BlockSize));
            if (index > levels)
            {
                if (manual) targetsManual[state[0] * 256 + state[1]] = index;
                else targets[Convert.ToHexString(state)] = index;
            }
        }

        byte[]? bridge = null;
        int bridgeIndex = -1;
        int calls = expandable.Calls;
        for (int value = 0; value <= 1 << (8 * toy.StateBytes); value++)
        {
            byte[] candidate = manual ? ToyHash.CounterBlockManual(value, 0x70)
                : ToyHash.CounterBlock(value, 0x70);
            byte[] output = manual ? toy.CompressManual(expandable.State, candidate)
                : toy.Compress(expandable.State, candidate);
            calls++;
            int found = manual ? targetsManual[output[0] * 256 + output[1]]
                : targets.GetValueOrDefault(Convert.ToHexString(output), -1);
            if (found >= 0)
            {
                bridge = candidate;
                bridgeIndex = found;
                break;
            }
        }
        if (bridge is null) throw new InvalidOperationException("Deterministic bridge search did not meet the target chain.");
        int expandableBlocks = bridgeIndex - 1;
        byte[] forged = [.. ExpandTo(expandable.Stages, expandableBlocks), .. bridge,
            .. original[(bridgeIndex * ToyHash.BlockSize)..]];
        byte[] digest = manual ? toy.DigestManual(original) : toy.Digest(original);
        byte[] forgedDigest = manual ? toy.DigestManual(forged) : toy.Digest(forged);
        if (forged.SequenceEqual(original) || forged.Length != original.Length || !forgedDigest.SequenceEqual(digest))
            throw new InvalidOperationException("Second preimage failed final verification.");
        return new(original, forged, digest, bridgeIndex, expandableBlocks, calls);
    }

    public static bool Challenge53()
    {
        SecondPreimage result = Solve();
        SecondPreimage manual = SolveManual();
        var toy = new ToyHash(2);
        return result.Original.SequenceEqual(manual.Original)
            && result.Forged.SequenceEqual(manual.Forged)
            && result.Digest.SequenceEqual(manual.Digest)
            && result.BridgeIndex == manual.BridgeIndex
            && result.ExpandableBlocks == manual.ExpandableBlocks
            && result.CompressionCalls == manual.CompressionCalls
            && !result.Original.SequenceEqual(result.Forged)
            && result.Original.Length == result.Forged.Length
            && toy.Digest(result.Original).SequenceEqual(result.Digest)
            && toy.Digest(result.Forged).SequenceEqual(result.Digest);
    }
}
