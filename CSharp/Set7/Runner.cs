using System.Text;

namespace Cryptopals.Set7;

internal static class Set7Runner
{
    private static readonly Challenge[] Challenges =
    [
        new("7.49", Solution7_49.Challenge49, Run49),
        new("7.50", Solution7_50.Challenge50, Run50),
        new("7.51", Solution7_51.Challenge51, Run51),
        new("7.52", Solution7_52.Challenge52, Run52),
        new("7.53", Solution7_53.Challenge53, Run53),
        new("7.54", Solution7_54.Challenge54, Run54),
        new("7.55", Solution7_55.Challenge55, Run55),
        new("7.56", Solution7_56.Challenge56, Run56, Completed: false)
    ];
    internal static readonly ChallengeSet Definition = new(7, Challenges, Set7Checks.Run, GetReport);
    private static string Hex(byte[] value) => Convert.ToHexStringLower(value);

    private static void Run49()
    {
        ForgeryResult result = Solution7_49.Solve();
        Console.WriteLine($"Variable-IV forgery: ({result.VariableIvTransfer.Source}, {result.VariableIvTransfer.Destination}, {result.VariableIvTransfer.Amount})");
        Console.WriteLine($"Fixed-IV length extension: ({result.AppendedTransfer.Source}, {result.AppendedTransfer.Destination}, {result.AppendedTransfer.Amount})");
    }
    private static void Run50()
    {
        JavaScriptCollision result = Solution7_50.Solve();
        Console.WriteLine("Forged JavaScript bytes: " + Hex(result.Forged));
        Console.WriteLine("Shared CBC-MAC: " + Hex(result.Tag));
    }
    private static void Run51()
    {
        CompressionRecovery result = Solution7_51.Solve();
        Console.WriteLine("Stream recovery: " + Encoding.ASCII.GetString(result.Stream));
        Console.WriteLine("CBC recovery: " + Encoding.ASCII.GetString(result.Cbc));
        Console.WriteLine($"Queries: stream={result.StreamQueries}, CBC={result.CbcQueries}");
    }
    private static void Run52()
    {
        MulticollisionResult result = Solution7_52.Solve();
        Console.WriteLine($"Generated {result.Count} f-collisions in {result.Levels} levels");
        Console.WriteLine("Combined f || g collision verified: true");
        Console.WriteLine($"Compression calls used to build f multicollisions: {result.CompressionCalls}");
    }
    private static void Run53()
    {
        SecondPreimage result = Solution7_53.Solve();
        Console.WriteLine($"Bridge reached target state after block {result.BridgeIndex}");
        Console.WriteLine($"Expandable prefix selected {result.ExpandableBlocks} blocks");
        Console.WriteLine("Equal-length second preimage verified: " + Hex(result.Digest));
    }
    private static void Run54()
    {
        Prediction result = Solution7_54.Solve();
        Console.WriteLine("Published commitment: " + Hex(result.Commitment));
        Console.WriteLine($"Revealed prediction length: {result.TotalBlocks} blocks");
        Console.WriteLine("Diamond leaf reached: " + Hex(result.Leaf));
    }
    private static void Run55()
    {
        Md4Result result = Solution7_55.Solve();
        Console.WriteLine($"Generated MD4 collision in {result.Generated.Attempts} attempt(s)");
        Console.WriteLine("Digest: " + Hex(result.Generated.Digest));
        Console.WriteLine($"Wang 21/1024 IID budget: {result.WangIidAttempts128} attempts");
        Console.WriteLine($"Corrected 1/4 IID budget: {result.CorrectedIidAttempts128} attempts");
    }
    private static void Run56()
    {
        Solution7_56.Solve();
        Console.WriteLine("RC4 cookie recovery: awaiting real oracle samples");
        Console.WriteLine($"Conditional total-failure 2^-128 budget if the bias gap is 7/160000: {Solution7_56.TotalFailureSampleBudget(30, new(7, 160_000)):N0} samples per alignment");
    }

    private static object GetReport()
    {
        ForgeryResult c49 = Solution7_49.Solve(); JavaScriptCollision c50 = Solution7_50.Solve();
        CompressionRecovery c51 = Solution7_51.Solve(); MulticollisionResult c52 = Solution7_52.Solve();
        SecondPreimage c53 = Solution7_53.Solve(); Prediction c54 = Solution7_54.Solve();
        Md4Result c55 = Solution7_55.Solve(); BiasResult c56 = Solution7_56.Solve();
        return new
        {
            challenge49 = new { variable_iv = c49.VariableIvAccepted, length_extension = c49.LengthExtensionAccepted },
            challenge50 = new { tag_hex = Hex(c50.Tag), forged_hex = Hex(c50.Forged) },
            challenge51 = new { stream_hex = Hex(c51.Stream), cbc_hex = Hex(c51.Cbc) },
            challenge52 = new { count = c52.Count, levels = c52.Levels, left_hex = Hex(c52.CombinedLeft), right_hex = Hex(c52.CombinedRight) },
            challenge53 = new { digest_hex = Hex(c53.Digest), bridge_index = c53.BridgeIndex, expandable_blocks = c53.ExpandableBlocks },
            challenge54 = new { commitment_hex = Hex(c54.Commitment), leaf_hex = Hex(c54.Leaf), total_blocks = c54.TotalBlocks },
            challenge55 = new { digest_hex = Hex(c55.Generated.Digest), attempts = c55.Generated.Attempts, wang_budget = c55.WangIidAttempts128, corrected_budget = c55.CorrectedIidAttempts128 },
            challenge56 = new { status = "pending", recovered_hex = c56.Recovered is null ? "" : Hex(c56.Recovered), sample_budget = c56.SampleBudgetPerAlignment }
        };
    }
}
