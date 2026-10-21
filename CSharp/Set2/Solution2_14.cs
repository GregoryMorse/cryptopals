namespace Cryptopals.Set2;

public readonly record struct PrefixAlignment(int PrefixLength, int Padding, int SkipBlocks);

public sealed class PrefixedSuffixOracle : SuffixOracle
{
    public PrefixedSuffixOracle(byte[]? secret = null, byte[]? key = null, byte[]? prefix = null)
        : base(secret, key, prefix ?? RandomPrefix()) { }

    private static byte[] RandomPrefix()
    {
        var entropy = new SecureEntropy();
        return entropy.Bytes(entropy.Below(256));
    }
}

public sealed class PrefixedByteAtATimeAttacker(Func<byte[], byte[]> encrypt, bool manual = false)
{
    public byte[] Recover()
    {
        int size = Solution2_12.DiscoverBlockSize(encrypt);
        PrefixAlignment alignment = Solution2_14.DiscoverPrefix(encrypt, size);
        byte[] Aligned(byte[] data) =>
            encrypt([.. Enumerable.Repeat((byte)'A', alignment.Padding), .. data])
                .AsSpan(alignment.SkipBlocks * size).ToArray();
        return new ByteAtATimeAttacker(Aligned, manual).Recover();
    }
}

public static class Solution2_14
{
    public static PrefixAlignment DiscoverPrefix(Func<byte[], byte[]> encrypt, int size)
    {
        if (size < 1)
            throw new ArgumentException("Block size must be positive.");
        for (int padding = 0; padding < size; padding++)
        {
            byte[] prefix = Enumerable.Repeat((byte)'A', padding).ToArray();
            byte[] left = encrypt([.. prefix, .. Enumerable.Repeat((byte)0x42, size * 3)]);
            byte[] right = encrypt([.. prefix, .. Enumerable.Repeat((byte)0x43, size * 3)]);
            int commonLength = Math.Min(left.Length, right.Length);
            for (int start = 0; start + size <= commonLength; start += size)
            {
                if (left.AsSpan(start, size).SequenceEqual(right.AsSpan(start, size)))
                    continue;

                // Only an aligned three-block marker leaves the fourth block unchanged.
                if (start + 4 * size <= commonLength
                    && left.AsSpan(start + 3 * size, size)
                        .SequenceEqual(right.AsSpan(start + 3 * size, size))
                    && start >= padding)
                    return new(start - padding, padding, start / size);
                break;
            }
        }
        throw new ArgumentException("No stable ECB prefix alignment found.");
    }

    public static byte[] Solve()
    {
        var service = new PrefixedSuffixOracle();
        return new PrefixedByteAtATimeAttacker(service.Encrypt).Recover();
    }

    public static byte[] SolveManual()
    {
        var service = new PrefixedSuffixOracle(Solution2_12.DefaultSecretManual);
        return new PrefixedByteAtATimeAttacker(service.EncryptManual, manual: true).Recover();
    }

    public static bool Challenge14() =>
        Solve().SequenceEqual(Solution2_12.DefaultSecret) &&
        SolveManual().SequenceEqual(Solution2_12.DefaultSecretManual);
}
