using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Cryptopals;

public interface IEntropy
{
    byte[] Bytes(int count);
    int Below(int bound);
}

public sealed class SecureEntropy : IEntropy
{
    public byte[] Bytes(int count) => RandomNumberGenerator.GetBytes(count);
    public int Below(int bound) => EntropySampling.Below32(bound, Bytes);
}

internal static class EntropySampling
{
    /// <summary>Uniform integer sampling with an explicit 2^-256 exhaustion bound.</summary>
    public static int Below32(int bound, Func<int, byte[]> draw)
    {
        if (bound < 1) throw new ArgumentException("Bound must be positive.");
        ulong limit = (1UL << 32) - (1UL << 32) % (uint)bound;
        for (int attempt = 0; attempt < Reliability.UniformRejectionAttempts; attempt++)
        {
            uint value = BinaryPrimitives.ReadUInt32BigEndian(draw(4));
            if (value < limit) return (int)(value % (uint)bound);
        }
        throw new InvalidOperationException(
            "Uniform rejection sampling exceeded its reliability budget.");
    }
}

/// <summary>Reproducible fixture entropy. Never use this to generate real keys.</summary>
public sealed class FixtureEntropy : IEntropy
{
    private readonly byte[] _seed;
    private readonly int? _mode;
    private readonly Func<byte[], byte[]> _digest;
    private ulong _counter;
    private byte[] _buffer = [];
    private int _offset;

    public ulong GeneratedBlocks => _counter;
    public int BufferedBytes => _buffer.Length - _offset;

    public FixtureEntropy(byte[]? seed = null, int? mode = null,
        Func<byte[], byte[]>? digest = null)
    {
        if (mode is not (null or 0 or 1))
            throw new ArgumentException("Fixture mode must be 0 (ECB) or 1 (CBC).");
        _seed = seed is null ? "Set 2"u8.ToArray() : (byte[])seed.Clone();
        _mode = mode;
        _digest = digest ?? (data => SHA256.HashData(data));
    }

    public byte[] Bytes(int count)
    {
        if (count < 0)
            throw new ArgumentException("Count must be nonnegative.");
        byte[] result = new byte[count];
        for (int written = 0; written < count;)
        {
            if (_offset == _buffer.Length)
            {
                byte[] counter = new byte[8];
                BinaryPrimitives.WriteUInt64BigEndian(counter, _counter++);
                _buffer = _digest([
                    .. Encoding.ASCII.GetBytes("Cryptopals fixture\0"), .. _seed, .. counter]);
                if (_buffer.Length != 32)
                    throw new ArgumentException("Fixture SHA-256 digest must contain 32 bytes.");
                _offset = 0;
            }
            int length = Math.Min(count - written, _buffer.Length - _offset);
            _buffer.AsSpan(_offset, length).CopyTo(result.AsSpan(written));
            _offset += length;
            written += length;
        }
        return result;
    }

    public int Below(int bound)
    {
        if (bound == 2 && _mode is not null)
            return _mode.Value;
        return EntropySampling.Below32(bound, Bytes);
    }
}
