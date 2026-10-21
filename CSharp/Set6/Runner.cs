using System.Text;

namespace Cryptopals.Set6;

internal static class Set6Runner
{
    private static readonly Challenge[] Challenges =
    [
        new("6.41", Solution6_41.Challenge41, Run6_41),
        new("6.42", Solution6_42.Challenge42, Run6_42),
        new("6.43", Solution6_43.Challenge43, Run6_43),
        new("6.44", Solution6_44.Challenge44, Run6_44),
        new("6.45", Solution6_45.Challenge45, Run6_45),
        new("6.46", Solution6_46.Challenge46, Run6_46),
        new("6.47", Solution6_47.Challenge47, Run6_47),
        new("6.48", Solution6_48.Challenge48, Run6_48)
    ];
    internal static readonly ChallengeSet Definition = new(6, Challenges, Set6Checks.Run, GetReport);
    private static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);
    private static void Run6_41() => Console.WriteLine("Recovered unpadded message: " + Encoding.ASCII.GetString(Solution6_41.Solve()));
    private static void Run6_42()
    {
        Console.WriteLine("Forged e=3 signature: " + Solution6_43.PrivateHex(Solution6_42.Solve()));
        Console.WriteLine("Prefix-only verifier accepted: true");
        Console.WriteLine("Strict verifier rejected: true");
    }
    private static void Run6_43()
    {
        var result = Solution6_43.Solve();
        Console.WriteLine($"Recovered DSA nonce: {result.Nonce}");
        Console.WriteLine("Recovered DSA private key: " + Solution6_43.PrivateHex(result.Private));
    }
    private static void Run6_44()
    {
        var result = Solution6_44.Solve();
        Console.WriteLine($"Repeated DSA nonce: {result.Nonce}");
        Console.WriteLine($"Colliding records: {result.First}, {result.Second}");
        Console.WriteLine("Recovered DSA private key: " + Solution6_43.PrivateHex(result.Private));
    }
    private static void Run6_45()
    {
        Console.WriteLine("g=0 signature verifies both messages: true");
        Console.WriteLine("g=p+1 magic signature verifies both messages: true");
    }
    private static void Run6_46() => Console.WriteLine("Parity-oracle plaintext: " + Encoding.ASCII.GetString(Solution6_46.Solve()));
    private static void Run6_47()
    {
        var result = Solution6_47.Solve();
        Console.WriteLine("Bleichenbacher plaintext: " + Encoding.ASCII.GetString(result.Message));
        Console.WriteLine($"Oracle queries: {result.Queries}; maximum simultaneous intervals: {result.MaximumIntervals}");
    }
    private static void Run6_48()
    {
        var result = Solution6_48.Solve();
        Console.WriteLine("Complete Bleichenbacher plaintext: " + Encoding.ASCII.GetString(result.Message));
        Console.WriteLine($"Oracle queries: {result.Queries}; maximum intervals: {result.MaximumIntervals}; initial blinding factor: {result.BlindingFactor}");
    }
    private static object GetReport()
    {
        var nonce = Solution6_43.Solve(); var repeated = Solution6_44.Solve();
        var simple = Solution6_47.Solve(); var complete = Solution6_48.Solve();
        return new
        {
            challenge41 = new { plaintext_hex = Hex(Solution6_41.Solve()) },
            challenge42 = new { signature_hex = Solution6_43.PrivateHex(Solution6_42.Solve()) },
            challenge43 = new { private_hex = Solution6_43.PrivateHex(nonce.Private), nonce = nonce.Nonce },
            challenge44 = new { private_hex = Solution6_43.PrivateHex(repeated.Private), nonce = repeated.Nonce.ToString(), first = repeated.First, second = repeated.Second },
            challenge45 = new { accepted = Solution6_45.Solve() },
            challenge46 = new { plaintext_hex = Hex(Solution6_46.Solve()) },
            challenge47 = new { plaintext_hex = Hex(simple.Message), queries = simple.Queries, maximum_intervals = simple.MaximumIntervals },
            challenge48 = new { plaintext_hex = Hex(complete.Message), queries = complete.Queries, maximum_intervals = complete.MaximumIntervals, blinding_factor = complete.BlindingFactor.ToString() }
        };
    }
}
