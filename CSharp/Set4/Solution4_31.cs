namespace Cryptopals.Set4;

public static class Solution4_31
{
    public static readonly byte[] Key = "Timing lab secret"u8.ToArray();
    public static byte[] Solve()
    {
        var transport = new VirtualTimingTransport(new HmacTimingService(Key));
        return TimingAttack.RecoverSignature(transport.Measure);
    }
    public static byte[] SolveManual()
    {
        var transport = new VirtualTimingTransport(new HmacTimingService(Key), manual: true);
        return TimingAttack.RecoverSignatureManual(transport.Measure);
    }
    public static bool Challenge31()
    {
        byte[] reference = Solve(), manual = SolveManual();
        return reference.SequenceEqual(manual)
            && new HmacTimingService(Key).SecureVerifyManual("foo", manual);
    }
}
