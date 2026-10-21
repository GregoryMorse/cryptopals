namespace Cryptopals.Set1;

/// <summary>Exhaustive byte-key search using a reproducible English heuristic.</summary>
public static class Solution1_3
{
    public const string InputHex =
        "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736";
    public const byte ExpectedKey = 0x58;
    public const string ExpectedPlaintext = "Cooking MC's like a pound of bacon";

    private static readonly int[] LetterWeights =
    [
        -279, -449, -410, -345, -235, -409, -419, -309, -295, -677, -464, -350, -401,
        -298, -288, -424, -725, -310, -305, -266, -388, -492, -395, -679, -420, -746
    ];

    public static int ByteScore(byte value) => value switch
    {
        >= (byte)'A' and <= (byte)'Z' => LetterWeights[value - 'A'],
        >= (byte)'a' and <= (byte)'z' => LetterWeights[value - 'a'],
        (byte)' ' => -160,
        9 or 10 or 13 => -500,
        (byte)'.' or (byte)',' or (byte)';' or (byte)':' or (byte)'!'
            or (byte)'?' or (byte)'\'' or (byte)'"' or (byte)'-' => -550,
        >= (byte)'0' and <= (byte)'9' => -650,
        >= 32 and <= 126 => -1000,
        _ => -2000
    };

    public static long EnglishScore(ReadOnlySpan<byte> data)
    {
        long score = 0;
        foreach (byte value in data)
            score += ByteScore(value);
        return score;
    }

    public static byte[] SingleByteXor(ReadOnlySpan<byte> data, byte key)
    {
        byte[] result = new byte[data.Length];
        for (int i = 0; i < result.Length; i++)
            result[i] = (byte)(data[i] ^ key);
        return result;
    }

    public sealed record Result(byte Key, byte[] Plaintext, long Score);

    public static Result[] RankSingleByteXor(ReadOnlySpan<byte> ciphertext)
    {
        if (ciphertext.IsEmpty)
            throw new ArgumentException("Cannot infer a key from empty ciphertext.");

        Result[] candidates = new Result[256];
        for (int key = 0; key < candidates.Length; key++)
        {
            byte[] plaintext = SingleByteXor(ciphertext, (byte)key);
            candidates[key] = new((byte)key, plaintext, EnglishScore(plaintext));
        }
        return candidates.OrderByDescending(result => result.Score)
            .ThenBy(result => result.Key).ToArray();
    }

    public static Result BreakSingleByteXor(ReadOnlySpan<byte> ciphertext) =>
        RankSingleByteXor(ciphertext)[0];

    public static Result BreakSingleByteXorManual(ReadOnlySpan<byte> ciphertext)
    {
        if (ciphertext.IsEmpty)
            throw new ArgumentException("Cannot infer a key from empty ciphertext.");
        byte[] initial = SingleByteXor(ciphertext, 0);
        Result best = new(0, initial, EnglishScore(initial));
        for (int key = 1; key < 256; key++)
        {
            byte[] plaintext = SingleByteXor(ciphertext, (byte)key);
            Result candidate = new((byte)key, plaintext, EnglishScore(plaintext));
            if (candidate.Score > best.Score)
                best = candidate;
        }
        return best;
    }

    public static bool Challenge3()
    {
        Result result = BreakSingleByteXor(Convert.FromHexString(InputHex));
        Result manual = BreakSingleByteXorManual(Solution1_1.DecodeHexManual(InputHex));
        return result.Key == ExpectedKey
            && result.Plaintext.SequenceEqual(
                System.Text.Encoding.ASCII.GetBytes(ExpectedPlaintext))
            && manual.Key == result.Key
            && manual.Score == result.Score
            && manual.Plaintext.SequenceEqual(result.Plaintext);
    }
}
