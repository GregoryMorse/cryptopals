namespace Cryptopals.Set7;

public sealed record MulticollisionResult(int Count, byte[] CommonF, byte[] CombinedLeft,
    byte[] CombinedRight, int Levels, int CompressionCalls);

public static class Solution7_52
{
    private static readonly Lazy<MulticollisionResult> Cached = new(Compute);

    public static (List<(byte[] Left, byte[] Right)> Pairs, byte[] State, int Calls)
        BuildMulticollision(ToyHash toy, int levels, bool manual = false)
    {
        if (levels is < 1 or > 20) throw new ArgumentException("Use 1..20 collision levels.");
        byte[] state = (byte[])toy.Initial.Clone();
        List<(byte[] Left, byte[] Right)> pairs = [];
        int calls = 0;
        for (int level = 0; level < levels; level++)
        {
            CollisionStep collision = manual ? toy.SameStateCollisionManual(state, (byte)level)
                : toy.SameStateCollision(state, (byte)level);
            pairs.Add((collision.Left, collision.Right));
            state = collision.State;
            calls += collision.Calls;
        }
        return (pairs, state, calls);
    }

    private static readonly Lazy<MulticollisionResult> CachedManual = new(() => Compute(manual: true));
    public static MulticollisionResult Solve() => Cached.Value;
    public static MulticollisionResult SolveManual() => CachedManual.Value;

    private static MulticollisionResult Compute() => Compute(manual: false);
    private static MulticollisionResult Compute(bool manual)
    {
        var f = new ToyHash(1);
        var g = new ToyHash(2);
        List<(byte[] Left, byte[] Right)> pairs = [];
        byte[] state = f.Initial;
        int calls = 0;
        (byte[] Left, byte[] Right)? combined = null;
        for (int level = 0; level < 17; level++)
        {
            CollisionStep collision = manual ? f.SameStateCollisionManual(state, (byte)level)
                : f.SameStateCollision(state, (byte)level);
            pairs.Add((collision.Left, collision.Right));
            state = collision.State;
            calls += collision.Calls;
            List<byte[]> messages = manual ? ToyHash.MaterializeManual(pairs)
                : ToyHash.Materialize(pairs);
            if (manual)
            {
                byte[]?[] seen = new byte[1 << 16][];
                foreach (byte[] message in messages)
                {
                    byte[] digest = g.DigestManual(message);
                    int index = digest[0] * 256 + digest[1];
                    byte[]? prior = seen[index];
                    if (prior is not null && !prior.SequenceEqual(message))
                    {
                        combined = (prior, message);
                        break;
                    }
                    seen[index] = message;
                }
            }
            else
            {
                var seen = new Dictionary<string, byte[]>(StringComparer.Ordinal);
                foreach (byte[] message in messages)
                {
                    string digest = Convert.ToHexString(g.Digest(message));
                    if (seen.TryGetValue(digest, out byte[]? prior) && !prior.SequenceEqual(message))
                    {
                        combined = (prior, message);
                        break;
                    }
                    seen[digest] = message;
                }
            }
            if (combined is not null) break;
        }
        if (combined is null)
            throw new InvalidOperationException("Pigeonhole bound for the cascaded collision failed.");
        List<byte[]> all = manual ? ToyHash.MaterializeManual(pairs) : ToyHash.Materialize(pairs);
        byte[] DigestF(byte[] message) => manual ? f.DigestManual(message) : f.Digest(message);
        byte[] DigestG(byte[] message) => manual ? g.DigestManual(message) : g.Digest(message);
        byte[] common = DigestF(all[0]);
        if (all.Any(message => !DigestF(message).SequenceEqual(common)))
            throw new InvalidOperationException("Constructed multicollision failed verification.");
        (byte[] left, byte[] right) = combined.Value;
        if (!DigestF(left).SequenceEqual(DigestF(right)) || !DigestG(left).SequenceEqual(DigestG(right)))
            throw new InvalidOperationException("Constructed cascade collision failed verification.");
        return new(all.Count, common, left, right, pairs.Count, calls);
    }

    public static bool Challenge52()
    {
        MulticollisionResult result = Solve();
        MulticollisionResult manual = SolveManual();
        var f = new ToyHash(1); var g = new ToyHash(2);
        return result.Count == manual.Count && result.Levels == manual.Levels
            && result.CompressionCalls == manual.CompressionCalls
            && result.CommonF.SequenceEqual(manual.CommonF)
            && result.CombinedLeft.SequenceEqual(manual.CombinedLeft)
            && result.CombinedRight.SequenceEqual(manual.CombinedRight)
            && result.Count == 1 << result.Levels
            && !result.CombinedLeft.SequenceEqual(result.CombinedRight)
            && f.Digest(result.CombinedLeft).SequenceEqual(f.Digest(result.CombinedRight))
            && g.Digest(result.CombinedLeft).SequenceEqual(g.Digest(result.CombinedRight));
    }
}
