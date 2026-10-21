using System.Security.Cryptography;
using System.Text;

namespace Cryptopals.Set4;

internal static class Set4Runner
{
    private static readonly Challenge[] Challenges =
    [
        new("4.25", Solution4_25.Challenge25, Run4_25),
        new("4.26", Solution4_26.Challenge26, Run4_26),
        new("4.27", Solution4_27.Challenge27, Run4_27),
        new("4.28", Solution4_28.Challenge28, Run4_28),
        new("4.29", Solution4_29.Challenge29, Run4_29),
        new("4.30", Solution4_30.Challenge30, Run4_30),
        new("4.31", Solution4_31.Challenge31, Run4_31),
        new("4.32", Solution4_32.Challenge32, Run4_32)
    ];
    internal static readonly ChallengeSet Definition = new(4, Challenges, Set4Checks.Run, GetReport);
    private static string Hex(byte[] data) => Convert.ToHexStringLower(data);
    private static void Run4_25() => Console.WriteLine(Encoding.ASCII.GetString(Solution4_25.Solve()));
    private static void Run4_26()
    {
        var (direct, forged) = Solution4_26.Solve();
        Console.WriteLine($"Direct admin: {direct.ToString().ToLowerInvariant()}");
        Console.WriteLine($"Forged admin: {forged.ToString().ToLowerInvariant()}");
    }
    private static void Run4_27() => Console.WriteLine($"Recovered AES key: {Hex(Solution4_27.Solve())}");
    private static void Run4_28() => Console.WriteLine($"SHA-1 prefix MAC: {Hex(Solution4_28.Solve())}");
    private static void Run4_29() => PrintForgery(Solution4_29.Solve(), "SHA-1");
    private static void Run4_30() => PrintForgery(Solution4_30.Solve(), "MD4");
    private static void PrintForgery(Forgery result, string name)
    {
        Console.WriteLine($"Guessed key length: {result.GuessedKeyLength}");
        Console.WriteLine($"Forged {name} MAC: {Hex(result.Signature)}");
    }
    private static void Run4_31() => Console.WriteLine($"Recovered HMAC (50 ms model): {Hex(Solution4_31.Solve())}");
    private static void Run4_32() => Console.WriteLine($"Recovered HMAC (5 ms noisy model): {Hex(Solution4_32.Solve())}");
    private static object GetReport()
    {
        byte[] key = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        var edits = new CtrEditService(key);
        byte[] captured = edits.Encrypt(Solution4_25.OriginalPlaintext());
        var comments = new CtrCommentService(key);
        byte[] forged = Solution4_26.ForgeAdmin(comments.Encrypt);
        var sha1 = Solution4_29.Solve();
        var md4 = Solution4_30.Solve();
        return new
        {
            challenge25 = new
            {
                ciphertext_hex = Hex(captured),
                plaintext_sha256 = Hex(SHA256.HashData(Solution4_25.RecoverPlaintext(captured, edits.Edit)))
            },
            challenge26 = new
            {
                direct_admin = comments.IsAdmin(comments.Encrypt(Solution4_26.Admin)),
                forged_admin = comments.IsAdmin(forged), ciphertext_hex = Hex(forged)
            },
            challenge27 = new { key_hex = Hex(Solution4_27.Solve()) },
            challenge28 = new { signature_hex = Hex(Solution4_28.Solve()) },
            challenge29 = new
            {
                message_hex = Hex(sha1.Message), signature_hex = Hex(sha1.Signature), key_length = sha1.GuessedKeyLength
            },
            challenge30 = new
            {
                message_hex = Hex(md4.Message), signature_hex = Hex(md4.Signature), key_length = md4.GuessedKeyLength
            },
            challenge31 = new { signature_hex = Hex(Solution4_31.Solve()) },
            challenge32 = new { signature_hex = Hex(Solution4_32.Solve()) }
        };
    }
}
