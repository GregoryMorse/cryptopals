using Cryptopals.Set5;

namespace Cryptopals.Set6;

public static class Solution6_47
{
    public static byte[] Message => "kick it, CC"u8.ToArray();
    private static readonly Lazy<(byte[] Message, int Queries, int MaximumIntervals)> Fixture = new(RecoverFixture);
    public static (byte[] Message, int Queries, int MaximumIntervals) Solve()
    {
        var result = Fixture.Value;
        return (result.Message.ToArray(), result.Queries, result.MaximumIntervals);
    }
    private static (byte[] Message, int Queries, int MaximumIntervals) RecoverFixture()
    {
        var key = RsaEncoding.FixtureKey(256);
        byte[] block = RsaEncoding.Pad(Message, key.Width, new FixtureEntropy("Challenge 47"u8.ToArray()));
        var oracle = new Pkcs1PrefixOracle(key);
        var result = Bleichenbacher.RecoverPlaintext(key.Public, key.Public.EncryptInt(Arithmetic.DecodeInteger(block)), oracle.IsConforming, true);
        if (result.Queries != oracle.Queries) throw new InvalidOperationException("Query accounting mismatch.");
        return (RsaEncoding.Unpad(key.EncodeBlock(result.Plaintext)), result.Queries, result.MaximumIntervals);
    }
    private static readonly Lazy<(byte[] Message, int Queries, int MaximumIntervals)> ManualFixture = new(RecoverFixtureManual);
    public static (byte[] Message, int Queries, int MaximumIntervals) SolveManual()
    {
        var result = ManualFixture.Value;
        return (result.Message.ToArray(), result.Queries, result.MaximumIntervals);
    }
    private static (byte[] Message, int Queries, int MaximumIntervals) RecoverFixtureManual()
    {
        var key = RsaEncoding.FixtureKeyManual(256);
        byte[] block = RsaEncoding.Pad(Message, key.Width, new FixtureEntropy("Challenge 47"u8.ToArray()));
        var oracle = new Pkcs1PrefixOracle(key, manual: true);
        var result = Bleichenbacher.RecoverPlaintextManual(
            key.Public, key.Public.EncryptInt(Arithmetic.DecodeIntegerManual(block)),
            oracle.IsConforming, assumeConforming: true);
        if (result.Queries != oracle.Queries) throw new InvalidOperationException("Query accounting mismatch.");
        return (RsaEncoding.UnpadManual(key.EncodeBlockManual(result.Plaintext)),
            result.Queries, result.MaximumIntervals);
    }
    public static bool Challenge47()
    {
        var result = Solve();
        var manual = SolveManual();
        return result.Message.SequenceEqual(manual.Message)
            && result.Queries == manual.Queries
            && result.MaximumIntervals == manual.MaximumIntervals
            && result.Message.SequenceEqual(Message) && result.Queries > 0;
    }
}
