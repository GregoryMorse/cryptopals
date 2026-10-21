using System.Text;

namespace Cryptopals.Set7;

public sealed record Diamond(byte[][] Leaves, byte[] Root,
    IReadOnlyList<Dictionary<string, (byte[] Block, byte[] Parent)>> Levels, int CompressionCalls);
public sealed record ManualEdge(byte[] Block, byte[] Parent);
public sealed record ManualDiamond(byte[][] Leaves, byte[] Root,
    IReadOnlyList<ManualEdge?[]> Levels, int CompressionCalls);
public sealed record Prediction(byte[] Commitment, byte[] Revealed, byte[] Bridge,
    byte[] Leaf, int TotalBlocks, int CompressionCalls);

public static class Solution7_54
{
    private static readonly Lazy<Prediction> Cached = new(() => Compute(8, 32));
    private static readonly Lazy<Prediction> CachedManual = new(() => ComputeManual(8, 32));

    public static Diamond BuildDiamond(ToyHash toy, int depth)
    {
        if (depth is < 1 or > 10 || (1 << depth) > (1 << (8 * toy.StateBytes)))
            throw new ArgumentException("Diamond depth is out of range.");
        byte[][] leaves = Enumerable.Range(0, 1 << depth)
            .Select(index => Enumerable.Range(0, toy.StateBytes)
                .Select(offset => (byte)(index >> (8 * (toy.StateBytes - offset - 1)))).ToArray()).ToArray();
        List<byte[]> current = leaves.Select(value => (byte[])value.Clone()).ToList();
        var levels = new List<Dictionary<string, (byte[] Block, byte[] Parent)>>();
        int calls = 0;
        for (int level = 0; level < depth; level++)
        {
            var edges = new Dictionary<string, (byte[] Block, byte[] Parent)>(StringComparer.Ordinal);
            List<byte[]> parents = [];
            for (int pair = 0; pair < current.Count; pair += 2)
            {
                CollisionStep collision = toy.CrossStateCollision(current[pair], current[pair + 1], (byte)(0x20 + level));
                string parentKey = Convert.ToHexString(collision.State);
                if (parents.Any(parent => Convert.ToHexString(parent) == parentKey))
                    throw new InvalidOperationException("Diamond construction produced a duplicate parent.");
                edges[Convert.ToHexString(current[pair])] = (collision.Left, collision.State);
                edges[Convert.ToHexString(current[pair + 1])] = (collision.Right, collision.State);
                parents.Add(collision.State);
                calls += collision.Calls;
            }
            levels.Add(edges);
            current = parents;
        }
        return new(leaves, current[0], levels, calls);
    }

    public static ManualDiamond BuildDiamondManual(ToyHash toy, int depth)
    {
        if (depth is < 1 or > 10 || (1 << depth) > (1 << (8 * toy.StateBytes)) || toy.StateBytes > 2)
            throw new ArgumentException("Manual diamond depth or state width is out of range.");
        byte[][] leaves = new byte[1 << depth][];
        for (int index = 0; index < leaves.Length; index++)
        {
            byte[] state = new byte[toy.StateBytes];
            int value = index;
            for (int offset = state.Length - 1; offset >= 0; offset--)
            {
                state[offset] = (byte)value;
                value >>= 8;
            }
            leaves[index] = state;
        }
        List<byte[]> current = new(leaves);
        var levels = new List<ManualEdge?[]>();
        int calls = 0;
        int width = 1 << (8 * toy.StateBytes);
        for (int level = 0; level < depth; level++)
        {
            var edges = new ManualEdge?[width];
            var seenParent = new bool[width];
            List<byte[]> parents = [];
            for (int pair = 0; pair < current.Count; pair += 2)
            {
                CollisionStep collision = toy.CrossStateCollisionManual(
                    current[pair], current[pair + 1], (byte)(0x20 + level));
                int parentIndex = StateIndex(collision.State);
                if (seenParent[parentIndex])
                    throw new InvalidOperationException("Diamond construction produced a duplicate parent.");
                seenParent[parentIndex] = true;
                edges[StateIndex(current[pair])] = new(collision.Left, collision.State);
                edges[StateIndex(current[pair + 1])] = new(collision.Right, collision.State);
                parents.Add(collision.State);
                calls += collision.Calls;
            }
            levels.Add(edges);
            current = parents;
        }
        return new(leaves, current[0], levels, calls);
    }

    private static int StateIndex(ReadOnlySpan<byte> state)
    {
        int value = 0;
        foreach (byte item in state) value = checked(value * 256 + item);
        return value;
    }

    private static byte[] FixedPrefix(int blockCount)
    {
        var text = new StringBuilder();
        for (int index = 0; index < 10_000 && text.Length < blockCount * ToyHash.BlockSize; index++)
            text.Append(System.Globalization.CultureInfo.InvariantCulture,
                $"game {index:0000}: {index % 9}-{(index + 1) % 9}\n");
        byte[] body = Encoding.ASCII.GetBytes(text.ToString());
        Array.Resize(ref body, blockCount * ToyHash.BlockSize);
        for (int i = 0; i < body.Length; i++) if (body[i] == 0) body[i] = (byte)' ';
        return body;
    }

    private static byte[] FixedPrefixManual(int blockCount)
    {
        int length = checked(blockCount * ToyHash.BlockSize);
        var body = new List<byte>(length);
        for (int index = 0; index < 10_000 && body.Count < length; index++)
        {
            string line = FormattableString.Invariant($"game {index:0000}: {index % 9}-{(index + 1) % 9}\n");
            foreach (char character in line)
            {
                if (body.Count == length) break;
                if (character > 127) throw new InvalidOperationException("Prefix is not ASCII.");
                body.Add((byte)character);
            }
        }
        while (body.Count < length) body.Add((byte)' ');
        return body.ToArray();
    }

    public static Prediction Solve(int depth = 8, int prefixBlocks = 32) =>
        depth == 8 && prefixBlocks == 32 ? Cached.Value : Compute(depth, prefixBlocks);
    public static Prediction SolveManual(int depth = 8, int prefixBlocks = 32) =>
        depth == 8 && prefixBlocks == 32 ? CachedManual.Value : ComputeManual(depth, prefixBlocks);

    private static Prediction Compute(int depth, int prefixBlocks)
    {
        var toy = new ToyHash(2);
        Diamond diamond = BuildDiamond(toy, depth);
        int totalBlocks = prefixBlocks + 1 + depth;
        byte[] commitment = toy.State(ToyHash.Padding(totalBlocks * ToyHash.BlockSize), diamond.Root);
        byte[] prefix = FixedPrefix(prefixBlocks);
        byte[] prefixState = toy.State(prefix);
        var leaves = diamond.Leaves.ToDictionary(Convert.ToHexString, value => value, StringComparer.Ordinal);
        byte[]? bridge = null; byte[]? leaf = null;
        int calls = diamond.CompressionCalls;
        for (int value = 0; value <= 1 << (8 * toy.StateBytes); value++)
        {
            byte[] candidate = ToyHash.CounterBlock(value, 0x50);
            byte[] output = toy.Compress(prefixState, candidate);
            calls++;
            if (leaves.TryGetValue(Convert.ToHexString(output), out leaf))
            {
                bridge = candidate;
                break;
            }
        }
        if (bridge is null || leaf is null)
            throw new InvalidOperationException("Deterministic herding bridge did not reach the diamond.");
        List<byte> path = [];
        byte[] state = leaf;
        foreach (var edges in diamond.Levels)
        {
            (byte[] block, byte[] parent) = edges[Convert.ToHexString(state)];
            path.AddRange(block);
            state = parent;
        }
        if (!state.SequenceEqual(diamond.Root)) throw new InvalidOperationException("Diamond path did not reach its root.");
        byte[] revealed = [.. prefix, .. bridge, .. path];
        if (revealed.Length != totalBlocks * ToyHash.BlockSize || !toy.Digest(revealed).SequenceEqual(commitment))
            throw new InvalidOperationException("Revealed prediction does not match the commitment.");
        return new(commitment, revealed, bridge, leaf, totalBlocks, calls);
    }

    private static Prediction ComputeManual(int depth, int prefixBlocks)
    {
        var toy = new ToyHash(2);
        ManualDiamond diamond = BuildDiamondManual(toy, depth);
        int totalBlocks = prefixBlocks + 1 + depth;
        byte[] commitment = toy.StateManual(ToyHash.PaddingManual(totalBlocks * ToyHash.BlockSize), diamond.Root);
        byte[] prefix = FixedPrefixManual(prefixBlocks);
        byte[] prefixState = toy.StateManual(prefix);
        byte[]?[] leaves = new byte[]?[1 << 16];
        foreach (byte[] candidateLeaf in diamond.Leaves)
            leaves[StateIndex(candidateLeaf)] = candidateLeaf;
        byte[]? bridge = null; byte[]? leaf = null;
        int calls = diamond.CompressionCalls;
        for (int value = 0; value <= 1 << (8 * toy.StateBytes); value++)
        {
            byte[] candidate = ToyHash.CounterBlockManual(value, 0x50);
            byte[] output = toy.CompressManual(prefixState, candidate);
            calls++;
            leaf = leaves[StateIndex(output)];
            if (leaf is not null)
            {
                bridge = candidate;
                break;
            }
        }
        if (bridge is null || leaf is null)
            throw new InvalidOperationException("Deterministic herding bridge did not reach the diamond.");
        List<byte> path = [];
        byte[] state = leaf;
        foreach (ManualEdge?[] edges in diamond.Levels)
        {
            ManualEdge edge = edges[StateIndex(state)] ??
                throw new InvalidOperationException("Diamond edge is missing.");
            path.AddRange(edge.Block);
            state = edge.Parent;
        }
        if (!state.SequenceEqual(diamond.Root))
            throw new InvalidOperationException("Diamond path did not reach its root.");
        byte[] revealed = [.. prefix, .. bridge, .. path];
        if (revealed.Length != totalBlocks * ToyHash.BlockSize ||
            !toy.DigestManual(revealed).SequenceEqual(commitment))
            throw new InvalidOperationException("Revealed prediction does not match the commitment.");
        return new(commitment, revealed, bridge, leaf, totalBlocks, calls);
    }

    public static bool Challenge54()
    {
        Prediction result = Solve();
        Prediction manual = SolveManual();
        return result.Commitment.SequenceEqual(manual.Commitment)
            && result.Revealed.SequenceEqual(manual.Revealed)
            && result.Bridge.SequenceEqual(manual.Bridge)
            && result.Leaf.SequenceEqual(manual.Leaf)
            && result.TotalBlocks == manual.TotalBlocks
            && result.CompressionCalls == manual.CompressionCalls
            && new ToyHash(2).Digest(result.Revealed).SequenceEqual(result.Commitment);
    }
}
