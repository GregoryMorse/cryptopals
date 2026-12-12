using System.Numerics;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

public static class Solution6_48
{
    public static byte[] Message => "Complete interval recovery keeps every surviving range."u8.ToArray();
    private static readonly Lazy<(byte[] Message, int Queries, int MaximumIntervals, BigInteger BlindingFactor)> Fixture = new(RecoverFixture);
    public static (byte[] Message, int Queries, int MaximumIntervals, BigInteger BlindingFactor) Solve()
    {
        var result = Fixture.Value;
        return (result.Message.ToArray(), result.Queries, result.MaximumIntervals, result.BlindingFactor);
    }
    private static (byte[] Message, int Queries, int MaximumIntervals, BigInteger BlindingFactor) RecoverFixture()
    {
        var key = RsaEncoding.FixtureKey(768);
        byte[] block = RsaEncoding.Pad(Message, key.Width, new FixtureEntropy("Challenge 48/certified/2"u8.ToArray()));
        BigInteger plaintext = Arithmetic.DecodeInteger(block) * Arithmetic.InvMod(3, key.Public.Modulus) % key.Public.Modulus;
        var oracle = new Pkcs1PrefixOracle(key);
        var result = Bleichenbacher.RecoverPlaintext(key.Public, key.Public.EncryptInt(plaintext), oracle.IsConforming, false);
        if (result.Queries != oracle.Queries) throw new InvalidOperationException("Query accounting mismatch.");
        byte[] recovered = key.EncodeBlock(result.Plaintext * 3 % key.Public.Modulus);
        return (RsaEncoding.Unpad(recovered), result.Queries, result.MaximumIntervals, result.BlindingFactor);
    }
    private static readonly Lazy<(byte[] Message, int Queries, int MaximumIntervals, BigInteger BlindingFactor)> ManualFixture = new(RecoverFixtureManual);
    public static (byte[] Message, int Queries, int MaximumIntervals, BigInteger BlindingFactor) SolveManual()
    {
        var result = ManualFixture.Value;
        return (result.Message.ToArray(), result.Queries, result.MaximumIntervals, result.BlindingFactor);
    }
    private static (byte[] Message, int Queries, int MaximumIntervals, BigInteger BlindingFactor) RecoverFixtureManual()
    {
        var key = RsaEncoding.FixtureKeyManual(768);
        byte[] block = RsaEncoding.Pad(Message, key.Width, new FixtureEntropy("Challenge 48/certified/2"u8.ToArray()));
        BigInteger conforming = Arithmetic.DecodeIntegerManual(block);
        BigInteger plaintext = conforming * Arithmetic.InvMod(3, key.Public.Modulus) % key.Public.Modulus;
        var oracle = new Pkcs1PrefixOracle(key, manual: true);
        var result = Bleichenbacher.RecoverPlaintextManual(
            key.Public, key.Public.EncryptInt(plaintext), oracle.IsConforming, false);
        if (result.Queries != oracle.Queries) throw new InvalidOperationException("Query accounting mismatch.");
        byte[] recovered = key.EncodeBlockManual(result.Plaintext * 3 % key.Public.Modulus);
        return (RsaEncoding.UnpadManual(recovered), result.Queries, result.MaximumIntervals, result.BlindingFactor);
    }
    public static bool Challenge48()
    {
        var result = Solve();
        var manual = SolveManual();
        return result.Message.SequenceEqual(Message) && result.Message.SequenceEqual(manual.Message)
            && result.Queries == manual.Queries && result.MaximumIntervals == manual.MaximumIntervals
            && result.BlindingFactor == manual.BlindingFactor
            && result.Queries == 124069 && result.MaximumIntervals == 3 && result.BlindingFactor == 3;
    }
}
