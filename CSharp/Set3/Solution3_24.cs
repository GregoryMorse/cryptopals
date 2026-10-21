namespace Cryptopals.Set3;

public sealed class MTStreamService
{
    private readonly ushort _seed;
    private readonly IEntropy _entropy;

    public MTStreamService(ushort? seed = null, IEntropy? entropy = null)
    {
        _entropy = entropy ?? new SecureEntropy();
        _seed = seed ?? (ushort)_entropy.Below(65536);
    }

    public byte[] Encrypt(byte[] data)
    {
        byte[] prefix = _entropy.Bytes(_entropy.Below(256));
        return Solution3_24.Crypt([.. prefix, .. data], _seed);
    }
}


public sealed class ResetTokenService
{
    private readonly Func<uint> _clock;
    private readonly int _length;

    public ResetTokenService(Func<uint>? clock = null, int length = 16)
    {
        if (length < 8)
            throw new ArgumentException("Use at least eight token bytes.");
        _clock = clock ?? (() => checked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        _length = length;
    }

    public byte[] Issue() => Solution3_24.ResetToken(_clock(), _length);
}

public static class Solution3_24
{
    public static byte[] KnownSuffix => Enumerable.Repeat((byte)'A', 14).ToArray();

    public static byte[] Crypt(byte[] data, ushort seed)
    {
        byte[] stream = new MT19937(seed).Bytes(data.Length);
        return data.Select((value, index) => (byte)(value ^ stream[index])).ToArray();
    }

    public static byte[] CryptManual(byte[] data, ushort seed)
    {
        byte[] stream = new MT19937(seed).Bytes(data.Length);
        byte[] result = new byte[data.Length];
        for (int index = 0; index < data.Length; index++)
            result[index] = (byte)(data[index] ^ stream[index]);
        return result;
    }

    public static ushort? RecoverSeed(
        byte[] ciphertext, byte[]? knownSuffix = null, ushort first = 0, ushort last = ushort.MaxValue)
    {
        byte[] suffix = knownSuffix ?? KnownSuffix;
        if (suffix.Length == 0 || suffix.Length > ciphertext.Length || first > last)
            throw new ArgumentException("Supply a nonempty suffix and inclusive 16-bit seed bounds.");
        int offset = ciphertext.Length - suffix.Length;
        byte[] expected = suffix.Select((value, index) => (byte)(value ^ ciphertext[offset + index])).ToArray();
        for (int seed = first; seed <= last; seed++)
            if (new MT19937((uint)seed).Bytes(ciphertext.Length).AsSpan(offset).SequenceEqual(expected))
                return (ushort)seed;
        return null;
    }

    public static ushort[] RecoverSeedsManual(
        byte[] ciphertext, byte[]? knownSuffix = null, ushort first = 0, ushort last = ushort.MaxValue)
    {
        byte[] suffix = knownSuffix ?? KnownSuffix;
        if (suffix.Length == 0 || suffix.Length > ciphertext.Length || first > last)
            throw new ArgumentException("Supply a nonempty suffix and inclusive 16-bit seed bounds.");
        int offset = ciphertext.Length - suffix.Length;
        var matches = new List<ushort>();
        for (int seed = first; seed <= last; seed++)
        {
            byte[] candidate = CryptManual(ciphertext, (ushort)seed);
            if (candidate.AsSpan(offset).SequenceEqual(suffix))
                matches.Add((ushort)seed);
        }
        return matches.ToArray();
    }

    public static byte[] ResetToken(uint timestamp, int length = 16)
    {
        if (length < 8)
            throw new ArgumentException("Use at least eight token bytes.");
        return new MT19937(timestamp).Bytes(length);
    }

    public static byte[] ResetTokenManual(uint timestamp, int length = 16)
    {
        if (length < 8)
            throw new ArgumentException("Use at least eight token bytes.");
        return new MT19937(timestamp).Bytes(length);
    }

    public static uint[] TokenSeeds(byte[] token, uint now, int window = 2000)
    {
        if (token.Length < 8 || window < 0)
            throw new ArgumentException("Supply at least eight token bytes and a bounded recent window.");
        var matches = new List<uint>();
        long first = Math.Max(0, (long)now - window);
        for (long timestamp = now; timestamp >= first; timestamp--)
            if (ResetToken((uint)timestamp, token.Length).SequenceEqual(token))
                matches.Add((uint)timestamp);
        return matches.ToArray();
    }

    public static uint[] TokenSeedsManual(byte[] token, uint now, int window = 2000)
    {
        if (token.Length < 8 || window < 0)
            throw new ArgumentException("Supply at least eight token bytes and a bounded recent window.");
        var matches = new List<uint>();
        long first = Math.Max(0, (long)now - window);
        for (long timestamp = now; timestamp >= first; timestamp--)
            if (ResetTokenManual((uint)timestamp, token.Length).AsSpan().SequenceEqual(token))
                matches.Add((uint)timestamp);
        return matches.ToArray();
    }

    public static (ushort Seed, uint[] TokenSeeds) Solve()
    {
        // A deterministic weak-key fixture keeps the educational example quick.
        var service = new MTStreamService(1337, new FixtureEntropy("MT stream"u8.ToArray()));
        ushort recovered = RecoverSeed(service.Encrypt(KnownSuffix))
            ?? throw new InvalidOperationException("Weak MT seed was not found.");
        const uint timestamp = 1_700_000_000;
        var issuer = new ResetTokenService(() => timestamp);
        return (recovered, TokenSeeds(issuer.Issue(), timestamp + 137));
    }

    public static bool Challenge24()
    {
        var result = Solve();
        var service = new MTStreamService(1337, new FixtureEntropy("MT stream"u8.ToArray()));
        byte[] ciphertext = service.Encrypt(KnownSuffix);
        byte[] token = ResetToken(1_700_000_000u);
        return result.Seed == 1337 && result.TokenSeeds.SequenceEqual([1_700_000_000u])
            && RecoverSeedsManual(ciphertext).SequenceEqual([(ushort)1337])
            && token.SequenceEqual(ResetTokenManual(1_700_000_000u))
            && TokenSeedsManual(token, 1_700_000_137u).SequenceEqual([1_700_000_000u]);
    }
}
