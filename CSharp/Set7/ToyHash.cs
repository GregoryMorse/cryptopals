using System.Buffers.Binary;
using Cryptopals.Set1;

namespace Cryptopals.Set7;

public sealed record CollisionStep(byte[] Left, byte[] Right, byte[] State, int Calls);

/// <summary>A small-state AES-based Merkle-Damgard hash for bounded demonstrations.</summary>
public sealed class ToyHash
{
    public const int BlockSize = 16;
    public int StateBytes { get; }
    public byte[] Initial { get; }

    public ToyHash(int stateBytes, byte[]? initial = null)
    {
        if (stateBytes is < 1 or > BlockSize)
            throw new ArgumentException("State size must be in 1..16 bytes.");
        StateBytes = stateBytes;
        Initial = initial is null ? new byte[stateBytes] : (byte[])initial.Clone();
        if (Initial.Length != stateBytes) throw new ArgumentException("Initial state has the wrong width.");
    }

    public byte[] Compress(ReadOnlySpan<byte> state, ReadOnlySpan<byte> block)
    {
        if (state.Length != StateBytes || block.Length != BlockSize)
            throw new ArgumentException("Compression needs one state and one complete block.");
        byte[] key = new byte[BlockSize];
        state.CopyTo(key);
        return Solution1_7.Aes128EcbEncrypt(block, key)[..StateBytes];
    }

    public byte[] CompressManual(ReadOnlySpan<byte> state, ReadOnlySpan<byte> block)
    {
        if (state.Length != StateBytes || block.Length != BlockSize)
            throw new ArgumentException("Compression needs one state and one complete block.");
        byte[] key = new byte[BlockSize];
        for (int index = 0; index < state.Length; index++) key[index] = state[index];
        return Aes128Manual.EncryptEcb(block, key)[..StateBytes];
    }

    public byte[] StateManual(ReadOnlySpan<byte> blocks, byte[]? initial = null)
    {
        if (blocks.Length % BlockSize != 0)
            throw new ArgumentException("Hash-state input must contain complete blocks.");
        byte[] state = initial is null ? (byte[])Initial.Clone() : (byte[])initial.Clone();
        if (state.Length != StateBytes) throw new ArgumentException("Initial state has the wrong width.");
        for (int offset = 0; offset < blocks.Length; offset += BlockSize)
            state = CompressManual(state, blocks.Slice(offset, BlockSize));
        return state;
    }

    public byte[] State(ReadOnlySpan<byte> blocks, byte[]? initial = null)
    {
        if (blocks.Length % BlockSize != 0)
            throw new ArgumentException("Hash-state input must contain complete blocks.");
        byte[] state = initial is null ? (byte[])Initial.Clone() : (byte[])initial.Clone();
        if (state.Length != StateBytes) throw new ArgumentException("Initial state has the wrong width.");
        for (int offset = 0; offset < blocks.Length; offset += BlockSize)
            state = Compress(state, blocks.Slice(offset, BlockSize));
        return state;
    }

    public static byte[] Padding(int length)
    {
        if (length < 0) throw new ArgumentException("Length must be nonnegative.");
        int zeroCount = (-length - 9) & 15;
        byte[] result = new byte[zeroCount + 9];
        result[0] = 0x80;
        BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(result.Length - 8), checked((ulong)length * 8));
        return result;
    }

    public static byte[] PaddingManual(int length)
    {
        if (length < 0) throw new ArgumentException("Length must be nonnegative.");
        int zeroCount = (-length - 9) & 15;
        byte[] result = new byte[zeroCount + 9];
        result[0] = 0x80;
        ulong bits = checked((ulong)length * 8);
        for (int index = 0; index < 8; index++)
        {
            result[result.Length - 1 - index] = (byte)bits;
            bits >>= 8;
        }
        return result;
    }

    public byte[] Digest(byte[] message) => State([.. message, .. Padding(message.Length)]);
    public byte[] DigestManual(byte[] message) => StateManual([.. message, .. PaddingManual(message.Length)]);

    public static byte[] CounterBlock(int value, byte domain = 0)
    {
        if (value < 0) throw new ArgumentException("Counter must be nonnegative.");
        byte[] block = new byte[BlockSize];
        block[0] = domain;
        BinaryPrimitives.WriteUInt32BigEndian(block.AsSpan(12), (uint)value);
        return block;
    }

    public static byte[] CounterBlockManual(int value, byte domain = 0)
    {
        if (value < 0) throw new ArgumentException("Counter must be nonnegative.");
        byte[] block = new byte[BlockSize];
        block[0] = domain;
        for (int index = BlockSize - 1; index > 0; index--)
        {
            block[index] = (byte)value;
            value >>= 8;
        }
        return block;
    }

    private static int StateIndexManual(ReadOnlySpan<byte> state)
    {
        int value = 0;
        foreach (byte item in state) value = checked(value * 256 + item);
        return value;
    }

    public CollisionStep SameStateCollisionManual(byte[] state, byte domain)
    {
        if (StateBytes > 2) throw new ArgumentException("Manual search supports at most 16 state bits.");
        byte[]?[] seen = new byte[1 << (8 * StateBytes)][];
        for (int value = 0; value <= seen.Length; value++)
        {
            byte[] block = CounterBlockManual(value, domain);
            byte[] output = CompressManual(state, block);
            int index = StateIndexManual(output);
            byte[]? prior = seen[index];
            if (prior is not null && !prior.SequenceEqual(block))
                return new(prior, block, output, value + 1);
            seen[index] = block;
        }
        throw new InvalidOperationException("Pigeonhole collision search did not collide.");
    }

    public CollisionStep CrossStateCollisionManual(byte[] left, byte[] right, byte domain)
    {
        if (StateBytes > 2) throw new ArgumentException("Manual search supports at most 16 state bits.");
        for (int limit = 1 << (4 * StateBytes); limit <= 1 << (8 * StateBytes); limit *= 2)
        {
            byte[]?[] seen = new byte[1 << (8 * StateBytes)][];
            for (int value = 0; value < limit; value++)
            {
                byte[] block = CounterBlockManual(value, domain);
                int index = StateIndexManual(CompressManual(left, block));
                seen[index] ??= block;
            }
            for (int value = 0; value < limit; value++)
            {
                byte[] block = CounterBlockManual(value, (byte)(domain ^ 0x80));
                byte[] output = CompressManual(right, block);
                byte[]? leftBlock = seen[StateIndexManual(output)];
                if (leftBlock is not null) return new(leftBlock, block, output, 2 * limit);
            }
        }
        throw new InvalidOperationException("The two compression images did not meet.");
    }

    public CollisionStep SameStateCollision(byte[] state, byte domain)
    {
        if (StateBytes > 3) throw new ArgumentException("Demonstration search supports at most 24 state bits.");
        int limit = (1 << (8 * StateBytes)) + 1;
        var seen = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        for (int value = 0; value < limit; value++)
        {
            byte[] block = CounterBlock(value, domain);
            byte[] output = Compress(state, block);
            string key = Convert.ToHexString(output);
            if (seen.TryGetValue(key, out byte[]? prior) && !prior.SequenceEqual(block))
                return new(prior, block, output, value + 1);
            seen[key] = block;
        }
        throw new InvalidOperationException("Pigeonhole collision search did not collide.");
    }

    public CollisionStep CrossStateCollision(byte[] left, byte[] right, byte domain)
    {
        if (StateBytes > 3) throw new ArgumentException("Demonstration search supports at most 24 state bits.");
        for (int limit = 1 << (4 * StateBytes); limit <= 1 << (8 * StateBytes); limit *= 2)
        {
            var seen = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            for (int value = 0; value < limit; value++)
            {
                byte[] block = CounterBlock(value, domain);
                seen.TryAdd(Convert.ToHexString(Compress(left, block)), block);
            }
            for (int value = 0; value < limit; value++)
            {
                byte[] block = CounterBlock(value, (byte)(domain ^ 0x80));
                byte[] output = Compress(right, block);
                if (seen.TryGetValue(Convert.ToHexString(output), out byte[]? leftBlock))
                    return new(leftBlock, block, output, 2 * limit);
            }
        }
        throw new InvalidOperationException("The two compression images did not meet.");
    }

    public static List<byte[]> MaterializeManual(IReadOnlyList<(byte[] Left, byte[] Right)> pairs)
    {
        List<byte[]> messages = [[]];
        foreach ((byte[] left, byte[] right) in pairs)
        {
            List<byte[]> next = [];
            foreach (byte[] message in messages)
            {
                next.Add([.. message, .. left]);
                next.Add([.. message, .. right]);
            }
            messages = next;
        }
        return messages;
    }

    public static List<byte[]> Materialize(IReadOnlyList<(byte[] Left, byte[] Right)> pairs)
    {
        List<byte[]> messages = [[]];
        foreach ((byte[] left, byte[] right) in pairs)
            messages = messages.SelectMany(message => new byte[][] {
                [.. message, .. left], [.. message, .. right] }).ToList();
        return messages;
    }
}
