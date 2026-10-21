using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace Cryptopals.Set4;

public static class Hmac
{
    public static byte[] Sha1(byte[] key, byte[] message)
    {
        byte[] normalized = key.Length > 64 ? Hashes.Sha1.Digest(key) : key;
        byte[] block = new byte[64];
        normalized.CopyTo(block, 0);
        byte[] inner = block.Select(value => (byte)(value ^ 0x36)).ToArray();
        byte[] outer = block.Select(value => (byte)(value ^ 0x5c)).ToArray();
        return Hashes.Sha1.Digest([.. outer, .. Hashes.Sha1.Digest([.. inner, .. message])]);
    }
    public static byte[] Sha1Manual(byte[] key, byte[] message)
    {
        byte[] normalized = key.Length > 64 ? Hashes.Sha1DigestManual(key) : key;
        byte[] block = new byte[64];
        normalized.CopyTo(block, 0);
        byte[] inner = new byte[64], outer = new byte[64];
        for (int index = 0; index < 64; index++)
        {
            inner[index] = (byte)(block[index] ^ 0x36);
            outer[index] = (byte)(block[index] ^ 0x5c);
        }
        byte[] innerMessage = [.. inner, .. message];
        byte[] innerTag = Hashes.Sha1DigestManual(innerMessage);
        return Hashes.Sha1DigestManual([.. outer, .. innerTag]);
    }
    public static bool InsecureCompare(byte[] expected, byte[] signature, int delayUs, Action<int> wait)
    {
        if (delayUs < 0) throw new ArgumentException("Delay must be nonnegative.");
        if (expected.Length != signature.Length) return false;
        for (int index = 0; index < expected.Length; index++)
        {
            if (expected[index] != signature[index]) return false;
            wait(delayUs);
        }
        return true;
    }
}

public sealed class HmacTimingService
{
    private readonly byte[] _key;
    private readonly ConcurrentDictionary<string, byte[]> _tags = new();
    private readonly ConcurrentDictionary<string, byte[]> _manualTags = new();
    public int DelayUs { get; }
    public HmacTimingService(byte[]? key = null, int delayUs = 50_000, IEntropy? entropy = null)
    {
        if (delayUs < 0) throw new ArgumentException("Delay must be nonnegative.");
        _key = key is null ? (entropy ?? new SecureEntropy()).Bytes(32) : (byte[])key.Clone();
        DelayUs = delayUs;
    }
    private byte[] Tag(string file) => _tags.GetOrAdd(file, value => Hmac.Sha1(_key, Encoding.UTF8.GetBytes(value)));
    private byte[] TagManual(string file) =>
        _manualTags.GetOrAdd(file, value => Hmac.Sha1Manual(_key, Encoding.UTF8.GetBytes(value)));
    public bool VerifyManual(string file, byte[] signature, Action<int> wait) =>
        Hmac.InsecureCompare(TagManual(file), signature, DelayUs, wait);
    public bool SecureVerifyManual(string file, byte[] signature)
    {
        byte[] expected = TagManual(file);
        if (expected.Length != signature.Length) return false;
        int difference = 0;
        for (int index = 0; index < expected.Length; index++)
            difference |= expected[index] ^ signature[index];
        return difference == 0;
    }
    public bool Verify(string file, byte[] signature, Action<int> wait) =>
        Hmac.InsecureCompare(Tag(file), signature, DelayUs, wait);
    public bool SecureVerify(string file, byte[] signature) =>
        CryptographicOperations.FixedTimeEquals(Tag(file), signature);
    internal async Task<bool> VerifyAsync(string file, byte[] signature, CancellationToken cancellation)
    {
        byte[] expected = Tag(file);
        if (expected.Length != signature.Length) return false;
        for (int i = 0; i < expected.Length; i++)
        {
            if (expected[i] != signature[i]) return false;
            await Task.Delay(TimeSpan.FromMicroseconds(DelayUs), cancellation);
        }
        return true;
    }
}

public readonly record struct TimingMeasurement(bool Accepted, long ElapsedUs);

public sealed class FixtureNoise
{
    private readonly IEntropy _entropy;
    private readonly int _jitter, _outlier;
    private long _calls;
    public FixtureNoise(byte[] seed, int jitterUs = 4000, int outlierUs = 40_000,
        IEntropy? entropy = null)
    {
        if (jitterUs < 0 || jitterUs > (int.MaxValue - 1) / 2 || outlierUs < 0)
            throw new ArgumentException("Noise magnitudes must be bounded and nonnegative.");
        _entropy = entropy ?? new FixtureEntropy(seed);
        _jitter = jitterUs; _outlier = outlierUs;
    }
    public long Next()
    {
        _calls++;
        long jitter = _entropy.Below(2 * _jitter + 1) - _jitter;
        long outlier = _entropy.Below(19) == 0 ? _outlier : 0;
        return jitter + outlier + _calls * 3;
    }
}

public sealed class VirtualTimingTransport
{
    private readonly HmacTimingService _service;
    private readonly string _file;
    private readonly Func<long> _noise;
    private readonly bool _manual;
    public long Queries { get; private set; }
    public VirtualTimingTransport(HmacTimingService service, string file = "foo", Func<long>? noise = null, bool manual = false)
    { _service = service; _file = file; _noise = noise ?? (() => 0); _manual = manual; }
    public TimingMeasurement Measure(byte[] signature)
    {
        long elapsed = 0;
        bool accepted = _manual
            ? _service.VerifyManual(_file, signature, duration => elapsed += duration)
            : _service.Verify(_file, signature, duration => elapsed += duration);
        Queries++;
        return new(accepted, 10_000 + elapsed + _noise());
    }
}

public static class TimingAttack
{
    public static byte[] RecoverSignatureManual(Func<byte[], TimingMeasurement> measure)
    {
        byte[] guess = new byte[20];
        for (int position = 0; position < 20; position++)
        {
            long bestScore = long.MinValue;
            byte bestByte = 0;
            for (int candidate = 0; candidate < 256; candidate++)
            {
                guess[position] = (byte)candidate;
                TimingMeasurement result = measure((byte[])guess.Clone());
                if (result.Accepted) return guess;
                if (result.ElapsedUs > bestScore)
                {
                    bestScore = result.ElapsedUs;
                    bestByte = (byte)candidate;
                }
            }
            guess[position] = bestByte;
        }
        if (measure((byte[])guess.Clone()).Accepted) return guess;
        throw new ArgumentException("Ideal timing recovery failed.");
    }

    public static long MedianManual(List<long> values)
    {
        if (values.Count == 0) throw new ArgumentException("A median needs at least one sample.");
        long[] ordered = values.ToArray();
        for (int index = 1; index < ordered.Length; index++)
        {
            long value = ordered[index];
            int slot = index;
            while (slot > 0 && ordered[slot - 1] > value)
            {
                ordered[slot] = ordered[slot - 1];
                slot--;
            }
            ordered[slot] = value;
        }
        return ordered[ordered.Length / 2];
    }

    public static byte[] RecoverSignatureNoisyManual(
        Func<byte[], TimingMeasurement> measure, int samples = 65,
        IEntropy? entropy = null, int attempts = 2,
        Action<int, int, long[]>? onScores = null,
        Action<int, int, byte[]>? onAccept = null)
    {
        if (samples < 1 || samples % 2 == 0 || attempts < 1)
            throw new ArgumentException("Use a positive odd sample count and positive attempt count.");
        IEntropy source = entropy ?? new FixtureEntropy("Timing attacker"u8.ToArray());
        for (int attempt = 0; attempt < attempts; attempt++)
        {
            byte[] guess = new byte[20];
            for (int position = 0; position < 20; position++)
            {
                List<long>[] scores = new List<long>[256];
                for (int candidate = 0; candidate < 256; candidate++)
                    scores[candidate] = new List<long>();
                for (int round = 0; round < checked(samples * (2 * attempt + 1)); round++)
                {
                    int[] order = new int[256];
                    for (int candidate = 0; candidate < 256; candidate++) order[candidate] = candidate;
                    for (int index = 255; index > 0; index--)
                    {
                        int other = source.Below(index + 1);
                        (order[index], order[other]) = (order[other], order[index]);
                    }
                    foreach (int candidate in order)
                    {
                        guess[position] = (byte)candidate;
                        TimingMeasurement result = measure((byte[])guess.Clone());
                        if (result.Accepted)
                        {
                            onAccept?.Invoke(attempt, position, (byte[])guess.Clone());
                            return guess;
                        }
                        guess[position] = (byte)(candidate ^ 128);
                        TimingMeasurement control = measure((byte[])guess.Clone());
                        if (control.Accepted)
                        {
                            onAccept?.Invoke(attempt, position, (byte[])guess.Clone());
                            return guess;
                        }
                        scores[candidate].Add(result.ElapsedUs - control.ElapsedUs);
                    }
                }
                long bestScore = long.MinValue;
                long[] medians = new long[256];
                for (int candidate = 0; candidate < 256; candidate++)
                {
                    long score = MedianManual(scores[candidate]);
                    medians[candidate] = score;
                    if (score > bestScore)
                    {
                        bestScore = score;
                        guess[position] = (byte)candidate;
                    }
                }
                onScores?.Invoke(attempt, position, medians);
            }
            if (measure((byte[])guess.Clone()).Accepted)
            {
                onAccept?.Invoke(attempt, 20, (byte[])guess.Clone());
                return guess;
            }
        }
        throw new ArgumentException("Timing recovery failed; increase samples or reduce noise.");
    }

    public static byte[] RecoverSignature(
        Func<byte[], TimingMeasurement> measure, int samples = 1, bool paired = false,
        IEntropy? entropy = null, int attempts = 1,
        Action<int, int, long[]>? onScores = null,
        Action<int, int, byte[]>? onAccept = null)
    {
        if (samples < 1 || samples % 2 == 0 || attempts < 1)
            throw new ArgumentException("Use a positive odd sample count and positive attempt count.");
        IEntropy source = entropy ?? new FixtureEntropy("Timing attacker"u8.ToArray());
        for (int attempt = 0; attempt < attempts; attempt++)
        {
            byte[] guess = new byte[20];
            for (int position = 0; position < 20; position++)
            {
                List<long>[] scores = Enumerable.Range(0, 256).Select(_ => new List<long>()).ToArray();
                for (int round = 0; round < checked(samples * (2 * attempt + 1)); round++)
                {
                    int[] order = Enumerable.Range(0, 256).ToArray();
                    for (int index = 255; index > 0; index--)
                    {
                        int other = source.Below(index + 1);
                        (order[index], order[other]) = (order[other], order[index]);
                    }
                    foreach (int candidate in order)
                    {
                        guess[position] = (byte)candidate;
                        var result = measure((byte[])guess.Clone());
                        if (result.Accepted)
                        {
                            onAccept?.Invoke(attempt, position, (byte[])guess.Clone());
                            return guess;
                        }
                        long value = result.ElapsedUs;
                        if (paired)
                        {
                            guess[position] = (byte)(candidate ^ 128);
                            var control = measure((byte[])guess.Clone());
                            if (control.Accepted)
                            {
                                onAccept?.Invoke(attempt, position, (byte[])guess.Clone());
                                return guess;
                            }
                            value -= control.ElapsedUs;
                        }
                        scores[candidate].Add(value);
                    }
                }
                long best = long.MinValue;
                long[] medians = new long[256];
                for (int candidate = 0; candidate < 256; candidate++)
                {
                    scores[candidate].Sort();
                    long score = scores[candidate][scores[candidate].Count / 2];
                    medians[candidate] = score;
                    if (score > best) { best = score; guess[position] = (byte)candidate; }
                }
                onScores?.Invoke(attempt, position, medians);
            }
            if (measure((byte[])guess.Clone()).Accepted)
            {
                onAccept?.Invoke(attempt, 20, (byte[])guess.Clone());
                return guess;
            }
        }
        throw new ArgumentException("Timing recovery failed; increase samples or reduce transport noise.");
    }
}
