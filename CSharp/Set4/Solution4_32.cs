using Cryptopals.Set5;

namespace Cryptopals.Set4;

public static class Solution4_32
{
    public static byte[] Solve()
    {
        var noise = new FixtureNoise("Timing noise"u8.ToArray());
        var transport = new VirtualTimingTransport(new HmacTimingService(Solution4_31.Key, 5000), noise: noise.Next);
        return TimingAttack.RecoverSignature(transport.Measure, samples: 65, paired: true, attempts: 2);
    }
    public static byte[] SolveManual()
    {
        var noise = new FixtureNoise("Timing noise"u8.ToArray(),
            entropy: new FixtureEntropy("Timing noise"u8.ToArray(),
                digest: Sha256Manual.Digest));
        var transport = new VirtualTimingTransport(
            new HmacTimingService(Solution4_31.Key, 5000), noise: noise.Next, manual: true);
        return TimingAttack.RecoverSignatureNoisyManual(transport.Measure,
            entropy: new FixtureEntropy("Timing attacker"u8.ToArray(),
                digest: Sha256Manual.Digest));
    }
    public static byte[] SolveStatistical(bool manual = false)
    {
        // The bound assumes independent uniform OS entropy and the virtual
        // timing-noise law; it does not describe arbitrary network latency.
        var noise = new FixtureNoise("Timing noise"u8.ToArray(),
            entropy: new WideEntropy192(new SecureEntropy(), manual));
        var transport = new VirtualTimingTransport(
            new HmacTimingService(Solution4_31.Key, 5000), noise: noise.Next,
            manual: manual);
        IEntropy source = new WideEntropy192(new SecureEntropy(), manual);
        return manual
            ? TimingAttack.RecoverSignatureNoisyManual(transport.Measure,
                samples: 1025, entropy: source, attempts: 1)
            : TimingAttack.RecoverSignature(transport.Measure,
                samples: 1025, paired: true, entropy: source, attempts: 1);
    }
    public static bool Challenge32()
    {
        byte[] reference = Solve(), manual = SolveManual();
        return reference.SequenceEqual(manual)
            && new HmacTimingService(Solution4_31.Key).SecureVerifyManual("foo", manual);
    }
}
