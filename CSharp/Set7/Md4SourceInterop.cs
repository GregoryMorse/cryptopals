namespace Cryptopals.Set7;

/// <summary>Read-only diagnostic for Python/C#/Lean source-stage parity.</summary>
internal static class Md4SourceInterop
{
    internal static int Run(string[] hexBlocks)
    {
        bool stagesMode = hexBlocks is ["--stages", ..];
        bool attemptMode = hexBlocks is ["--attempt", ..];
        if (stagesMode || attemptMode) hexBlocks = hexBlocks[1..];
        if (hexBlocks.Length == 0)
            throw new ArgumentException("Supply at least one 64-byte hexadecimal MD4 block.");

        foreach (string hexBlock in hexBlocks)
        {
            byte[] source = Convert.FromHexString(hexBlock);
            if (source.Length != 64)
                throw new ArgumentException("Each MD4 source block must contain 64 bytes.");

            byte[]? prepared = null;
            List<(string Name, byte[] Block)> stages = [];
            byte[]? candidate = Md4CollisionEngine.WangsAttack(source, true, true,
                (stage, block) =>
                {
                    if (stage != "fallback") stages.Add((stage, block));
                    if (stage == "after_c6")
                    {
                        if (prepared is not null)
                            throw new InvalidOperationException("Repeated c6 preparation stage.");
                        prepared = block;
                    }
                });
            if (attemptMode)
            {
                Console.WriteLine(candidate is null ? "none" : Convert.ToHexString(candidate).ToLowerInvariant());
                continue;
            }
            if (prepared is null)
                throw new InvalidOperationException("Missing c6 preparation stage.");
            if (stagesMode)
            {
                string[] expected = ["first_round", "after_a5", "before_c5",
                    "c5_25", "c5_26", "c5_28", "c5_29", "c5_30", "after_c5",
                    "b5_28", "b5_29", "after_b5",
                    "after_a6", "after_d6", "after_c6"];
                if (stages.Count != expected.Length ||
                    !stages.Select(item => item.Name).SequenceEqual(expected))
                    throw new InvalidOperationException("Unexpected MD4 source stage order.");
                Console.WriteLine(string.Join("|", stages.Select(item =>
                    item.Name + ":" + Convert.ToHexString(item.Block).ToLowerInvariant())));
            }
            else Console.WriteLine(Convert.ToHexString(prepared).ToLowerInvariant());
        }
        return 0;
    }
}
