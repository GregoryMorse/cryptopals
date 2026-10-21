using System.Buffers.Binary;
using System.Text;
using Cryptopals.Set1;

namespace Cryptopals.Set3;

/// <summary>Challenge CTR: uint64 little-endian nonce followed by uint64 counter.</summary>
public static class Solution3_18
{
    public const string InputBase64 =
        "L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==";
    public const string Key = "YELLOW SUBMARINE";
    public const string Expected = "Yo, VIP Let's kick it Ice, Ice, baby Ice, Ice, baby ";
    public static readonly UInt128 Capacity = (UInt128)1 << 68;

    public static byte[] Crypt(
        ReadOnlySpan<byte> data, ReadOnlySpan<byte> key, ulong nonce = 0, UInt128 offset = default)
    {
        if (key.Length != 16 || offset > Capacity || (UInt128)data.Length > Capacity - offset)
            throw new ArgumentException("Use an AES-128 key and a byte range that cannot wrap.");
        if (data.IsEmpty)
            return [];
        ulong first = (ulong)(offset / 16);
        int skip = (int)(offset % 16);
        int count = checked((int)(((long)skip + data.Length + 15) / 16));
        byte[] counters = new byte[checked(count * 16)];
        for (int index = 0; index < count; index++)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(counters.AsSpan(index * 16, 8), nonce);
            BinaryPrimitives.WriteUInt64LittleEndian(
                counters.AsSpan(index * 16 + 8, 8), checked(first + (ulong)index));
        }
        byte[] stream = Solution1_7.Aes128EcbEncrypt(counters, key);
        byte[] result = new byte[data.Length];
        for (int index = 0; index < data.Length; index++)
            result[index] = (byte)(data[index] ^ stream[skip + index]);
        return result;
    }

    public static byte[] CryptManual(
        ReadOnlySpan<byte> data, ReadOnlySpan<byte> key, ulong nonce = 0,
        UInt128 offset = default)
    {
        if (key.Length != 16 || offset > Capacity || (UInt128)data.Length > Capacity - offset)
            throw new ArgumentException("Use an AES-128 key and a byte range that cannot wrap.");
        if (data.IsEmpty)
            return [];
        ulong first = (ulong)(offset / 16);
        int skip = (int)(offset % 16);
        int count = checked((int)(((long)skip + data.Length + 15) / 16));
        byte[] counters = new byte[checked(count * 16)];
        for (int index = 0; index < count; index++)
        {
            ulong counter = checked(first + (ulong)index);
            for (int digit = 0; digit < 8; digit++)
            {
                counters[index * 16 + digit] = (byte)(nonce >> (digit * 8));
                counters[index * 16 + 8 + digit] = (byte)(counter >> (digit * 8));
            }
        }
        byte[] stream = Aes128Manual.EncryptEcb(counters, key);
        byte[] result = new byte[data.Length];
        for (int index = 0; index < data.Length; index++)
            result[index] = (byte)(data[index] ^ stream[skip + index]);
        return result;
    }

    public static byte[] Solve() =>
        Crypt(Convert.FromBase64String(InputBase64), Encoding.ASCII.GetBytes(Key));

    public static byte[] SolveManual() =>
        CryptManual(Solution1_1.DecodeBase64Manual(InputBase64), Encoding.ASCII.GetBytes(Key));

    public static bool Challenge18() =>
        Solve().SequenceEqual(Encoding.ASCII.GetBytes(Expected))
        && SolveManual().SequenceEqual(Solve())
        && Crypt(Solve(), Encoding.ASCII.GetBytes(Key))
            .SequenceEqual(Convert.FromBase64String(InputBase64))
        && CryptManual(SolveManual(), Encoding.ASCII.GetBytes(Key))
            .SequenceEqual(Solution1_1.DecodeBase64Manual(InputBase64));
}
