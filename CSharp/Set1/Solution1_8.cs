namespace Cryptopals.Set1;

public static class Solution1_8
{
    public const int ExpectedLineIndex = 132;
    public const string ExpectedHex =
        "d880619740a8a19b7840a8a31c810a3d08649af70dc06f4f" +
        "d5d2d69c744cd283e2dd052f6b641dbf9d11b0348542bb57" +
        "08649af70dc06f4fd5d2d69c744cd2839475c9dfdbc1d465" +
        "97949d9c7e82bf5a08649af70dc06f4fd5d2d69c744cd283" +
        "97a93eab8d6aecd566489154789a6b0308649af70dc06f4f" +
        "d5d2d69c744cd283d403180c98c8f6db1f2a3f9c4040deb0" +
        "ab51b29933f2c123c58386b06fba186a";

    public static long RepeatedBlockPairs(ReadOnlySpan<byte> ciphertext, int blockSize = 16)
    {
        if (blockSize <= 0 || ciphertext.Length % blockSize != 0)
            throw new ArgumentException("Use a positive size and complete aligned blocks.");
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        long pairs = 0;
        for (int start = 0; start < ciphertext.Length; start += blockSize)
        {
            string block = Convert.ToHexString(ciphertext.Slice(start, blockSize));
            int count = counts.GetValueOrDefault(block);
            pairs += count;
            counts[block] = count + 1;
        }
        return pairs;
    }

    public static long RepeatedBlockPairsManual(ReadOnlySpan<byte> ciphertext, int blockSize = 16)
    {
        if (blockSize <= 0 || ciphertext.Length % blockSize != 0)
            throw new ArgumentException("Use a positive size and complete aligned blocks.");
        long pairs = 0;
        for (int first = 0; first < ciphertext.Length; first += blockSize)
            for (int second = first + blockSize; second < ciphertext.Length; second += blockSize)
                if (ciphertext.Slice(first, blockSize)
                    .SequenceEqual(ciphertext.Slice(second, blockSize)))
                    pairs++;
        return pairs;
    }

    public sealed record Result(int LineIndex, byte[] Ciphertext, long CollisionPairs);

    public static Result[] DetectEcb(IEnumerable<string> lines) =>
        lines.Select((line, index) =>
        {
            byte[] data = Convert.FromHexString(line);
            return new Result(index, data, RepeatedBlockPairs(data));
        }).Where(result => result.CollisionPairs > 0)
            .OrderByDescending(result => result.CollisionPairs)
            .ThenBy(result => result.LineIndex).ToArray();

    public static Result[] DetectEcbManual(IEnumerable<string> lines)
    {
        var ranked = new List<Result>();
        int index = 0;
        foreach (string line in lines)
        {
            byte[] data = Solution1_1.DecodeHexManual(line);
            long pairs = RepeatedBlockPairsManual(data);
            if (pairs > 0)
            {
                int position = 0;
                while (position < ranked.Count && ranked[position].CollisionPairs >= pairs)
                    position++;
                ranked.Insert(position, new Result(index, data, pairs));
            }
            index++;
        }
        return ranked.ToArray();
    }

    public static Result[] Solve(string? path = null) =>
        DetectEcb(File.ReadLines(path ?? ChallengeData.PathTo("8.txt")));

    public static Result[] SolveManual(string? path = null) =>
        DetectEcbManual(File.ReadLines(path ?? ChallengeData.PathTo("8.txt")));

    public static bool Challenge8()
    {
        Result[] detected = Solve();
        Result[] manual = SolveManual();
        return detected.Length == 1 && detected[0].LineIndex == ExpectedLineIndex
            && detected[0].CollisionPairs == 6
            && Convert.ToHexStringLower(detected[0].Ciphertext) == ExpectedHex
            && Solution1_2.EncodeHexManual(detected[0].Ciphertext) == ExpectedHex
            && manual.Length == detected.Length
            && manual[0].LineIndex == detected[0].LineIndex
            && manual[0].CollisionPairs == detected[0].CollisionPairs
            && manual[0].Ciphertext.SequenceEqual(detected[0].Ciphertext);
    }
}
