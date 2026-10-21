namespace Cryptopals.Set7;

/// <summary>Read-only diagnostic for Python/C#/Lean source-stage parity.</summary>
internal static class Md4SourceInterop
{
    internal static int Run(string[] hexBlocks)
    {
        if (hexBlocks.Length == 0)
            throw new ArgumentException("Supply at least one 64-byte hexadecimal MD4 block.");

        foreach (string hexBlock in hexBlocks)
        {
            byte[] source = Convert.FromHexString(hexBlock);
            if (source.Length != 64)
                throw new ArgumentException("Each MD4 source block must contain 64 bytes.");

            byte[]? prepared = null;
            Md4CollisionEngine.WangsAttack(source, true, true,
                (stage, block) =>
                {
                    if (stage == "after_c6")
                    {
                        if (prepared is not null)
                            throw new InvalidOperationException("Repeated c6 preparation stage.");
                        prepared = block;
                    }
                });
            if (prepared is null)
                throw new InvalidOperationException("Missing c6 preparation stage.");
            Console.WriteLine(Convert.ToHexString(prepared).ToLowerInvariant());
        }
        return 0;
    }
}
