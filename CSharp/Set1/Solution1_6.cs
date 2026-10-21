using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Cryptopals.Set1;

public static class Solution1_6
{
    public const string ExpectedKey = "Terminator X: Bring the noise";
    public const string ExpectedPlaintextSha256 =
        "24df84533fc2778495577c844bcf3fe1d4d17c68d8c5cbc5a308286db58c69b6";

    public readonly record struct Distance(long Bits, long Bytes) : IComparable<Distance>
    {
        public int CompareTo(Distance other) =>
            ((BigInteger)Bits * other.Bytes).CompareTo((BigInteger)other.Bits * Bytes);
    }

    public static long HammingDistance(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length != right.Length)
            throw new ArgumentException("Hamming distance requires equal byte lengths.");
        long distance = 0;
        for (int i = 0; i < left.Length; i++)
            distance += BitOperations.PopCount((uint)(left[i] ^ right[i]));
        return distance;
    }

    public static long HammingDistanceManual(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length != right.Length)
            throw new ArgumentException("Hamming distance requires equal byte lengths.");
        long distance = 0;
        for (int i = 0; i < left.Length; i++)
        {
            int difference = left[i] ^ right[i];
            for (int bit = 0; bit < 8; bit++)
            {
                distance += difference & 1;
                difference >>= 1;
            }
        }
        return distance;
    }

    public static Distance NormalizedDistance(
        ReadOnlySpan<byte> data, int keySize, int sampleBlocks = 8)
    {
        if (keySize <= 0 || sampleBlocks is < 2 or > 256)
            throw new ArgumentException("Use a positive key size and 2..256 sample blocks.");
        int count = Math.Min(data.Length / keySize, sampleBlocks);
        if (count < 2)
            throw new ArgumentException("Need at least two complete blocks.");
        long distance = 0, pairs = 0;
        for (int a = 0; a < count; a++)
            for (int b = a + 1; b < count; b++)
            {
                distance += HammingDistance(
                    data.Slice(a * keySize, keySize), data.Slice(b * keySize, keySize));
                pairs++;
            }
        return new(distance, pairs * keySize);
    }

    public static Distance NormalizedDistanceManual(
        ReadOnlySpan<byte> data, int keySize, int sampleBlocks = 8)
    {
        if (keySize <= 0 || sampleBlocks is < 2 or > 256)
            throw new ArgumentException("Use a positive key size and 2..256 sample blocks.");
        int count = Math.Min(data.Length / keySize, sampleBlocks);
        if (count < 2)
            throw new ArgumentException("Need at least two complete blocks.");
        long bits = 0;
        for (int a = 0; a < count; a++)
            for (int b = a + 1; b < count; b++)
                bits += HammingDistanceManual(
                    data.Slice(a * keySize, keySize), data.Slice(b * keySize, keySize));
        return new(bits, (long)count * (count - 1) / 2 * keySize);
    }

    public static byte[] MinimalPeriod(ReadOnlySpan<byte> key)
    {
        for (int size = 1; size <= key.Length; size++)
        {
            if (key.Length % size != 0)
                continue;
            bool repeats = true;
            for (int i = size; i < key.Length && repeats; i++)
                repeats = key[i] == key[i % size];
            if (repeats)
                return key[..size].ToArray();
        }
        return key.ToArray();
    }

    public sealed record Result(byte[] Key, byte[] Plaintext, long Score, Distance Distance);

    public static Result BreakRepeatingKeyXor(
        ReadOnlySpan<byte> ciphertext, int minKeySize = 2, int maxKeySize = 40,
        int candidates = 8, int sampleBlocks = 8)
    {
        if (minKeySize < 1 || maxKeySize < minKeySize || candidates < 1
            || sampleBlocks is < 2 or > 256)
            throw new ArgumentException("Invalid key-size search parameters.");
        var sizes = new List<(Distance Distance, int Size)>();
        for (int size = minKeySize; size <= Math.Min(maxKeySize, ciphertext.Length / 2); size++)
            sizes.Add((NormalizedDistance(ciphertext, size, sampleBlocks), size));
        if (sizes.Count == 0)
            throw new ArgumentException("Ciphertext is too short for the search.");

        var answers = new List<Result>();
        foreach (var (distance, size) in sizes.OrderBy(item => item.Distance)
            .ThenBy(item => item.Size).Take(candidates))
        {
            byte[] key = new byte[size];
            for (int column = 0; column < size; column++)
            {
                byte[] transposed = new byte[(ciphertext.Length - 1 - column) / size + 1];
                for (int i = 0; i < transposed.Length; i++)
                    transposed[i] = ciphertext[column + i * size];
                key[column] = Solution1_3.BreakSingleByteXor(transposed).Key;
            }
            key = MinimalPeriod(key);
            byte[] plaintext = Solution1_5.RepeatingKeyXor(ciphertext, key);
            answers.Add(new(key, plaintext, Solution1_3.EnglishScore(plaintext), distance));
        }
        return answers.OrderByDescending(answer => answer.Score)
            .ThenBy(answer => answer.Key.Length).ThenBy(answer => answer.Distance).First();
    }

    public static Result BreakRepeatingKeyXorManual(
        ReadOnlySpan<byte> ciphertext, int minKeySize = 2, int maxKeySize = 40,
        int candidates = 8, int sampleBlocks = 8)
    {
        if (minKeySize < 1 || maxKeySize < minKeySize || candidates < 1
            || sampleBlocks is < 2 or > 256)
            throw new ArgumentException("Invalid key-size search parameters.");
        var ranked = new List<(Distance Distance, int Size)>();
        for (int size = minKeySize; size <= Math.Min(maxKeySize, ciphertext.Length / 2); size++)
        {
            Distance distance = NormalizedDistanceManual(ciphertext, size, sampleBlocks);
            int position = 0;
            while (position < ranked.Count && ranked[position].Distance.CompareTo(distance) <= 0)
                position++;
            ranked.Insert(position, (distance, size));
            if (ranked.Count > candidates)
                ranked.RemoveAt(ranked.Count - 1);
        }
        if (ranked.Count == 0)
            throw new ArgumentException("Ciphertext is too short for the search.");

        Result? best = null;
        foreach (var (distance, size) in ranked)
        {
            byte[] key = new byte[size];
            for (int column = 0; column < size; column++)
            {
                byte[] transposed = new byte[(ciphertext.Length - 1 - column) / size + 1];
                for (int i = 0; i < transposed.Length; i++)
                    transposed[i] = ciphertext[column + i * size];
                key[column] = Solution1_3.BreakSingleByteXorManual(transposed).Key;
            }
            key = MinimalPeriod(key);
            byte[] plaintext = Solution1_5.RepeatingKeyXor(ciphertext, key);
            Result candidate = new(key, plaintext, Solution1_3.EnglishScore(plaintext), distance);
            if (best is null || candidate.Score > best.Score
                || (candidate.Score == best.Score &&
                    (candidate.Key.Length < best.Key.Length
                        || (candidate.Key.Length == best.Key.Length &&
                            candidate.Distance.CompareTo(best.Distance) < 0))))
                best = candidate;
        }
        return best!;
    }

    public static Result Solve(string? path = null) =>
        BreakRepeatingKeyXor(path is null ? ChallengeData.ReadBase64("6.txt")
            : Convert.FromBase64String(File.ReadAllText(path)));

    public static Result SolveManual(string? path = null)
    {
        string encoded = File.ReadAllText(path ?? ChallengeData.PathTo("6.txt"))
            .Replace("\r", "").Replace("\n", "");
        return BreakRepeatingKeyXorManual(Solution1_1.DecodeBase64Manual(encoded));
    }

    public static bool Challenge6()
    {
        Result result = Solve();
        Result manual = SolveManual();
        return HammingDistance("this is a test"u8, "wokka wokka!!!"u8) == 37
            && HammingDistanceManual("this is a test"u8, "wokka wokka!!!"u8) == 37
            && result.Key.SequenceEqual(Encoding.ASCII.GetBytes(ExpectedKey))
            && Convert.ToHexStringLower(SHA256.HashData(result.Plaintext))
                == ExpectedPlaintextSha256
            && manual.Key.SequenceEqual(result.Key)
            && manual.Plaintext.SequenceEqual(result.Plaintext)
            && manual.Score == result.Score
            && manual.Distance.CompareTo(result.Distance) == 0;
    }
}
