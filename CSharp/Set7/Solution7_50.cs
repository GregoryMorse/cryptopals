using Cryptopals.Set1;
using Cryptopals.Set2;

namespace Cryptopals.Set7;

public sealed record JavaScriptCollision(byte[] Original, byte[] Forged, byte[] Tag, byte[] Bridge);

public static class Solution7_50
{
    public static readonly byte[] Original = "alert('MZA who was that?');\n"u8.ToArray();
    public static readonly byte[] ExpectedTag = Convert.FromHexString("296b8d7cb78a243dda4d0a61d33bbdd1");
    public static readonly byte[] Payload = "alert('Ayo, the Wu is back!');"u8.ToArray();
    private static readonly Lazy<JavaScriptCollision> Cached = new(Compute);

    public static byte[] JavaScriptMac(byte[] source) =>
        CbcMac.Compute(Solution2_9.Pad(source), Solution7_49.Key, CbcMac.ZeroIv);

    public static byte[] JavaScriptMacManual(byte[] source) =>
        CbcMac.ComputeManual(Solution2_9.PadManual(source), Solution7_49.Key, CbcMac.ZeroIv);

    private static readonly Lazy<JavaScriptCollision> CachedManual = new(() => Compute(manual: true));
    public static JavaScriptCollision Solve() => Cached.Value;
    public static JavaScriptCollision SolveManual() => CachedManual.Value;

    private static JavaScriptCollision Compute() => Compute(manual: false);

    private static bool BridgeIsSingleLine(byte[] bridge)
    {
        string decoded = System.Text.Encoding.UTF8.GetString(bridge);
        foreach (char value in decoded)
            if (value is '\r' or '\n' or '\u2028' or '\u2029') return false;
        return true;
    }

    private static JavaScriptCollision Compute(bool manual)
    {
        byte[] expected = manual
            ? Solution1_1.DecodeHexManual("296b8d7cb78a243dda4d0a61d33bbdd1")
            : ExpectedTag;
        byte[] originalBlocks = manual ? Solution2_9.PadManual(Original) : Solution2_9.Pad(Original);
        byte[] actual = manual ? JavaScriptMacManual(Original) : JavaScriptMac(Original);
        if (!actual.SequenceEqual(expected))
            throw new InvalidOperationException("Official CBC-MAC vector does not match.");
        for (int extraBlocks = 0; extraBlocks < 256; extraBlocks++)
        {
            byte[] stem;
            if (manual)
            {
                stem = new byte[Payload.Length + extraBlocks * CbcMac.BlockSize];
                for (int index = 0; index < stem.Length; index++)
                    stem[index] = index < Payload.Length ? Payload[index] : (byte)' ';
            }
            else stem = [.. Payload, .. Enumerable.Repeat((byte)' ', extraBlocks * CbcMac.BlockSize)];
            int spaces = (-stem.Length - 2) & 15;
            byte[] prefix = new byte[stem.Length + spaces + 2];
            for (int index = 0; index < stem.Length; index++) prefix[index] = stem[index];
            for (int index = stem.Length; index < prefix.Length - 2; index++) prefix[index] = (byte)' ';
            prefix[^2] = prefix[^1] = (byte)'/';
            byte[] prefixTag = manual ? CbcMac.ComputeManual(prefix, Solution7_49.Key, CbcMac.ZeroIv)
                : CbcMac.Compute(prefix, Solution7_49.Key, CbcMac.ZeroIv);
            byte[] bridge;
            if (manual)
            {
                bridge = new byte[CbcMac.BlockSize];
                for (int index = 0; index < bridge.Length; index++)
                    bridge[index] = (byte)(prefixTag[index] ^ originalBlocks[index]);
            }
            else bridge = Solution1_2.FixedXor(prefixTag, originalBlocks[..CbcMac.BlockSize]);
            if (!BridgeIsSingleLine(bridge)) continue;
            byte[] forged = [.. prefix, .. bridge, .. Original[CbcMac.BlockSize..]];
            byte[] tag = manual ? JavaScriptMacManual(forged) : JavaScriptMac(forged);
            if (tag.SequenceEqual(expected))
                return new(Original, forged, expected, bridge);
        }
        throw new InvalidOperationException("Could not obtain a single-line JavaScript bridge.");
    }

    public static bool Challenge50()
    {
        JavaScriptCollision result = Solve();
        JavaScriptCollision manual = SolveManual();
        return result.Original.SequenceEqual(manual.Original)
            && result.Forged.SequenceEqual(manual.Forged)
            && result.Tag.SequenceEqual(manual.Tag)
            && result.Bridge.SequenceEqual(manual.Bridge)
            && !result.Forged.SequenceEqual(result.Original)
            && result.Forged.AsSpan().StartsWith(Payload)
            && result.Forged.AsSpan().EndsWith(Original.AsSpan(CbcMac.BlockSize))
            && JavaScriptMac(result.Forged).SequenceEqual(result.Tag)
            && JavaScriptMacManual(manual.Forged).SequenceEqual(manual.Tag)
            && result.Tag.SequenceEqual(ExpectedTag);
    }
}
