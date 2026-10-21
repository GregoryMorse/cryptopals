namespace Cryptopals.Set4;

public static class Solution4_30
{
    public static Forgery Solve()
    {
        var service = new SecretPrefixMacService(Hashes.Md4, Solution4_28.Key);
        return LengthExtension.Forge(Hashes.Md4, Solution4_28.Message,
            service.Sign(Solution4_28.Message), Solution4_29.Suffix, service.Verify);
    }
    public static Forgery SolveManual()
    {
        var service = new SecretPrefixMacService(Hashes.Md4, Solution4_28.Key);
        return LengthExtension.ForgeManual(Hashes.Md4, Solution4_28.Message,
            service.SignManual(Solution4_28.Message), Solution4_29.Suffix, service.VerifyManual);
    }
    public static bool Challenge30()
    {
        var result = Solve();
        var manual = SolveManual();
        return manual.GuessedKeyLength == result.GuessedKeyLength
            && manual.Message.SequenceEqual(result.Message)
            && manual.Signature.SequenceEqual(result.Signature)
            && result.GuessedKeyLength == Solution4_28.Key.Length
            && result.Message.AsSpan().EndsWith(Solution4_29.Suffix)
            && new SecretPrefixMacService(Hashes.Md4, Solution4_28.Key).Verify(result.Message, result.Signature);
    }
}
