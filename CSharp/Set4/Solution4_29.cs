namespace Cryptopals.Set4;

public static class Solution4_29
{
    public static readonly byte[] Suffix = ";admin=true"u8.ToArray();
    public static Forgery Solve()
    {
        var service = new SecretPrefixMacService(key: Solution4_28.Key);
        return LengthExtension.Forge(Hashes.Sha1, Solution4_28.Message,
            service.Sign(Solution4_28.Message), Suffix, service.Verify);
    }
    public static Forgery SolveManual()
    {
        var service = new SecretPrefixMacService(key: Solution4_28.Key);
        return LengthExtension.ForgeManual(Hashes.Sha1, Solution4_28.Message,
            service.SignManual(Solution4_28.Message), Suffix, service.VerifyManual);
    }
    public static bool Challenge29()
    {
        var result = Solve();
        var manual = SolveManual();
        return manual.GuessedKeyLength == result.GuessedKeyLength
            && manual.Message.SequenceEqual(result.Message)
            && manual.Signature.SequenceEqual(result.Signature)
            && result.GuessedKeyLength == Solution4_28.Key.Length && result.Message.AsSpan().EndsWith(Suffix)
            && new SecretPrefixMacService(key: Solution4_28.Key).Verify(result.Message, result.Signature);
    }
}
