using System.Security.Cryptography;
using System.Text;

namespace Cryptopals.Set3;

internal static class Set3Runner
{
    private static readonly Challenge[] Challenges =
    [
        new("3.17", Solution3_17.Challenge17, Run3_17),
        new("3.18", Solution3_18.Challenge18, Run3_18),
        new("3.19", Solution3_19.Challenge19, Run3_19),
        new("3.20", Solution3_20.Challenge20, Run3_20),
        new("3.21", Solution3_21.Challenge21, Run3_21),
        new("3.22", Solution3_22.Challenge22, Run3_22),
        new("3.23", Solution3_23.Challenge23, Run3_23),
        new("3.24", Solution3_24.Challenge24, Run3_24)
    ];

    internal static readonly ChallengeSet Definition = new(3, Challenges, Set3Checks.Run, GetReport);

    private static void Run3_17() => Console.WriteLine(Encoding.ASCII.GetString(Solution3_17.Solve()));
    private static void Run3_18() => Console.WriteLine(Encoding.ASCII.GetString(Solution3_18.Solve()));

    private static void Run3_19()
    {
        var result = Solution3_19.Solve();
        foreach (byte[] plaintext in result.Plaintexts)
            Console.WriteLine(Encoding.ASCII.GetString(plaintext));
        Console.WriteLine($"Explicit crib positions: {result.CribPositions.Length}");
    }

    private static void Run3_20()
    {
        var result = Solution3_20.Solve();
        foreach (byte[] plaintext in result.Plaintexts)
            Console.WriteLine(Encoding.ASCII.GetString(plaintext));
        Console.WriteLine($"Recovered common prefix: {result.Keystream.Length} bytes per record");
    }

    private static void Run3_21() => Console.WriteLine(string.Join(" ", Solution3_21.Solve()));
    private static void Run3_22() =>
        Console.WriteLine("Timestamp seed candidates: " + string.Join(" ", Solution3_22.Solve()));
    private static void Run3_23() =>
        Console.WriteLine("Predicted next outputs: " + string.Join(" ", Solution3_23.Solve()));

    private static void Run3_24()
    {
        var result = Solution3_24.Solve();
        Console.WriteLine($"16-bit seed: {result.Seed}");
        Console.WriteLine("Reset-token timestamp candidates: " + string.Join(" ", result.TokenSeeds));
    }

    private static string Hex(byte[] data) => Convert.ToHexStringLower(data);
    private static string Hash(byte[] data) => Hex(SHA256.HashData(data));

    private static object GetReport()
    {
        byte[] key = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        var padding = new PaddingOracleService(key: key, entropy: new FixtureEntropy("Packet"u8.ToArray()));
        var packet = padding.Issue();
        byte[] recovered = new PaddingOracleAttacker(padding.Valid).Recover(packet);
        var substitution = Solution3_19.Solve();
        var statistical = Solution3_20.Solve();
        var original = new MT19937(0x12345678);
        var copy = Solution3_23.Clone(Enumerable.Range(0, MT19937.N).Select(_ => original.NextUInt32()));
        var streamService = new MTStreamService(1337, new FixtureEntropy("MT stream"u8.ToArray()));
        byte[] ciphertext = streamService.Encrypt(Solution3_24.KnownSuffix);
        uint[] tokens = Solution3_24.TokenSeeds(Solution3_24.ResetToken(1_700_000_000), 1_700_000_137);
        return new
        {
            challenge17 = new { iv_hex = Hex(packet.IV), ciphertext_hex = Hex(packet.Ciphertext), plaintext_hex = Hex(recovered) },
            challenge18 = new { plaintext_hex = Hex(Solution3_18.Solve()) },
            challenge19 = new
            {
                keystream_hex = Hex(substitution.Keystream),
                plaintext_hex = substitution.Plaintexts.Select(Hex).ToArray(),
                samples = substitution.Columns.Select(column => column.Samples).ToArray(),
                margins = substitution.Columns.Select(column => column.Margin).ToArray(),
                crib_positions = substitution.CribPositions
            },
            challenge20 = new
            {
                keystream_hex = Hex(statistical.Keystream),
                plaintext_hex = statistical.Plaintexts.Select(Hex).ToArray(),
                common_length = statistical.Keystream.Length
            },
            challenge21 = new { first = Solution3_21.Solve(), sha256_10000 = Hash(new MT19937(5489).Bytes(40000)) },
            challenge22 = new { seeds = Solution3_22.Solve() },
            challenge23 = new { predicted = Solution3_23.Solve(), sha256_10000 = Hash(copy.Bytes(40000)) },
            challenge24 = new
            {
                ciphertext_hex = Hex(ciphertext),
                seed = Solution3_24.RecoverSeed(ciphertext),
                token_hex = Hex(Solution3_24.ResetToken(1_700_000_000)),
                token_seeds = tokens
            }
        };
    }
}
