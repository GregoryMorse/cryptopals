using System.Text;

namespace Cryptopals.Set1;

internal static class Set1Runner
{
    private static readonly Challenge[] Challenges =
    [
        new("1.1", Solution1_1.Challenge1, Run1_1),
        new("1.2", Solution1_2.Challenge2, Run1_2),
        new("1.3", Solution1_3.Challenge3, Run1_3),
        new("1.4", Solution1_4.Challenge4, Run1_4),
        new("1.5", Solution1_5.Challenge5, Run1_5),
        new("1.6", Solution1_6.Challenge6, Run1_6),
        new("1.7", Solution1_7.Challenge7, Run1_7),
        new("1.8", Solution1_8.Challenge8, Run1_8)
    ];

    internal static readonly ChallengeSet Definition = new(1, Challenges, Set1Checks.Run, GetReport);

    // video:challenge1-entry:start
    private static void Run1_1() =>
        Console.WriteLine(Solution1_1.HexToBase64(
            Solution1_1.InputHex));
    // video:challenge1-entry:end

    // video:challenge2-entry:start
    private static void Run1_2() =>
        Console.WriteLine(Solution1_2.XorHex(
            Solution1_2.LeftHex, Solution1_2.RightHex));
    // video:challenge2-entry:end

    // video:challenge3-entry:start
    private static void Run1_3()
    {
        var result = Solution1_3.BreakSingleByteXor(
            Convert.FromHexString(Solution1_3.InputHex));
        Console.WriteLine($"Key: 0x{result.Key:x2}");
        Console.WriteLine(Encoding.ASCII.GetString(result.Plaintext));
    }
    // video:challenge3-entry:end

    // video:challenge4-entry:start
    private static void Run1_4()
    {
        var result = Solution1_4.Solve();
        Console.WriteLine($"Line: {result.LineIndex + 1} (index {result.LineIndex})");
        Console.WriteLine($"Key: 0x{result.Decryption.Key:x2}");
        Console.Write(Encoding.ASCII.GetString(result.Decryption.Plaintext));
    }
    // video:challenge4-entry:end

    // video:challenge5-entry:start
    private static void Run1_5() =>
        Console.WriteLine(Convert.ToHexStringLower(Solution1_5.RepeatingKeyXor(
            Encoding.ASCII.GetBytes(Solution1_5.Plaintext),
            Encoding.ASCII.GetBytes(Solution1_5.Key))));
    // video:challenge5-entry:end

    // video:challenge6-entry:start
    private static void Run1_6()
    {
        var result = Solution1_6.Solve();
        Console.WriteLine("Key: " + Encoding.ASCII.GetString(result.Key));
        Console.Write(Encoding.ASCII.GetString(result.Plaintext));
    }
    // video:challenge6-entry:end

    // video:challenge7-entry:start
    private static void Run1_7() =>
        Console.Write(Encoding.ASCII.GetString(Solution1_7.Solve()));
    // video:challenge7-entry:end

    // video:challenge8-entry:start
    private static void Run1_8()
    {
        foreach (var result in Solution1_8.Solve())
        {
            Console.WriteLine($"Line: {result.LineIndex + 1} (index {result.LineIndex})");
            Console.WriteLine($"Equal block pairs: {result.CollisionPairs}");
            Console.WriteLine(Convert.ToHexStringLower(result.Ciphertext));
        }
    }
    // video:challenge8-entry:end

    private static object GetReport()
    {
        var single = Solution1_3.BreakSingleByteXor(
            Convert.FromHexString(Solution1_3.InputHex));
        var detected = Solution1_4.Solve();
        var repeating = Solution1_6.Solve();
        return new
        {
            byte_scores = Enumerable.Range(0, 256)
                .Select(value => Solution1_3.ByteScore((byte)value)),
            challenge1 = new
            {
                base64 = Solution1_1.HexToBase64(Solution1_1.InputHex)
            },
            challenge2 = new
            {
                plaintext_hex = Solution1_2.XorHex(Solution1_2.LeftHex, Solution1_2.RightHex)
            },
            challenge3 = new
            {
                key = single.Key,
                plaintext_hex = Convert.ToHexStringLower(single.Plaintext)
            },
            challenge4 = new
            {
                line_index = detected.LineIndex,
                key = detected.Decryption.Key,
                plaintext_hex = Convert.ToHexStringLower(detected.Decryption.Plaintext)
            },
            challenge5 = new
            {
                ciphertext_hex = Convert.ToHexStringLower(Solution1_5.RepeatingKeyXor(
                    Encoding.ASCII.GetBytes(Solution1_5.Plaintext),
                    Encoding.ASCII.GetBytes(Solution1_5.Key)))
            },
            challenge6 = new
            {
                key_hex = Convert.ToHexStringLower(repeating.Key),
                plaintext_hex = Convert.ToHexStringLower(repeating.Plaintext)
            },
            challenge7 = new
            {
                plaintext_hex = Convert.ToHexStringLower(Solution1_7.Solve())
            },
            challenge8 = new
            {
                candidates = Solution1_8.Solve().Select(result => new
                {
                    line_index = result.LineIndex,
                    ciphertext_hex = Convert.ToHexStringLower(result.Ciphertext),
                    collision_pairs = result.CollisionPairs
                })
            }
        };
    }
}
