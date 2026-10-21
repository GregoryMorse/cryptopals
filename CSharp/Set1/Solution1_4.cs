using System.Numerics;
using System.Text;

namespace Cryptopals.Set1;

public static class Solution1_4
{
    public const int ExpectedLineIndex = 170; // Zero-based; editor line 171.
    public const byte ExpectedKey = 0x35;
    public const string ExpectedPlaintext = "Now that the party is jumping\n";

    public sealed record Result(int LineIndex, Solution1_3.Result Decryption);

    public static Result DetectSingleByteXor(IEnumerable<string> lines)
    {
        Result? best = null;
        int index = 0;
        foreach (string line in lines)
        {
            var candidate = new Result(index++,
                Solution1_3.BreakSingleByteXor(Convert.FromHexString(line)));
            // Exact normalized comparison; equal scores keep the earlier line.
            if (best is null
                || (BigInteger)candidate.Decryption.Score * best.Decryption.Plaintext.Length
                    > (BigInteger)best.Decryption.Score * candidate.Decryption.Plaintext.Length)
                best = candidate;
        }
        return best ?? throw new ArgumentException("Provide nonempty ciphertext lines.");
    }

    public static Result DetectSingleByteXorManual(IEnumerable<string> lines)
    {
        Result? best = null;
        int index = 0;
        foreach (string line in lines)
        {
            var candidate = new Result(index++, Solution1_3.BreakSingleByteXorManual(
                Solution1_1.DecodeHexManual(line)));
            if (best is null
                || (BigInteger)candidate.Decryption.Score * best.Decryption.Plaintext.Length
                    > (BigInteger)best.Decryption.Score * candidate.Decryption.Plaintext.Length)
                best = candidate;
        }
        return best ?? throw new ArgumentException("Provide nonempty ciphertext lines.");
    }

    public static Result Solve(string? path = null) =>
        DetectSingleByteXor(File.ReadLines(path ?? ChallengeData.PathTo("4.txt")));

    public static Result SolveManual(string? path = null) =>
        DetectSingleByteXorManual(File.ReadLines(path ?? ChallengeData.PathTo("4.txt")));

    public static bool Challenge4()
    {
        Result result = Solve();
        Result manual = SolveManual();
        return result.LineIndex == ExpectedLineIndex
            && result.Decryption.Key == ExpectedKey
            && result.Decryption.Plaintext.SequenceEqual(
                Encoding.ASCII.GetBytes(ExpectedPlaintext))
            && manual.LineIndex == result.LineIndex
            && manual.Decryption.Key == result.Decryption.Key
            && manual.Decryption.Score == result.Decryption.Score
            && manual.Decryption.Plaintext.SequenceEqual(result.Decryption.Plaintext);
    }
}
