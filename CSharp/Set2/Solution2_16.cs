using System.Text;
using Cryptopals.Set1;

namespace Cryptopals.Set2;

public sealed class CommentService
{
    private readonly byte[] _key;
    private readonly byte[] _iv;

    public CommentService(byte[]? key = null, byte[]? iv = null)
    {
        var entropy = new SecureEntropy();
        _key = key is null ? entropy.Bytes(16) : (byte[])key.Clone();
        _iv = iv is null ? entropy.Bytes(16) : (byte[])iv.Clone();
        if (_key.Length != 16 || _iv.Length != 16)
            throw new ArgumentException("Use a 16-byte key and IV.");
    }

    public byte[] Encrypt(byte[] userdata)
    {
        byte[] safe = QuoteUserdata(userdata);
        return Solution2_10.Aes128CbcEncrypt(
            Solution2_9.Pad([.. Solution2_16.Prefix, .. safe, .. Solution2_16.Suffix]),
            _key, _iv);
    }

    public byte[] EncryptManual(byte[] userdata)
    {
        byte[] safe = QuoteUserdata(userdata);
        return Solution2_10.Aes128CbcEncryptManual(
            Solution2_9.PadManual([.. Solution2_16.Prefix, .. safe, .. Solution2_16.Suffix]),
            _key, _iv);
    }

    private static byte[] QuoteUserdata(ReadOnlySpan<byte> userdata)
    {
        var safe = new List<byte>();
        foreach (byte value in userdata)
            if (value == (byte)';') safe.AddRange("%3B"u8.ToArray());
            else if (value == (byte)'=') safe.AddRange("%3D"u8.ToArray());
            else safe.Add(value);
        return [.. safe];
    }

    public bool IsAdmin(byte[] ciphertext)
    {
        try
        {
            byte[] raw = Solution2_15.Unpad(
                Solution2_10.Aes128CbcDecrypt(ciphertext, _key, _iv));
            return raw.AsSpan().IndexOf(";admin=true;"u8) >= 0;
        }
        catch (ArgumentException) { return false; }
    }

    public bool IsAdminManual(byte[] ciphertext)
    {
        try
        {
            byte[] raw = Solution2_15.Unpad(
                Solution2_10.Aes128CbcDecryptManual(ciphertext, _key, _iv));
            ReadOnlySpan<byte> admin = ";admin=true;"u8;
            for (int i = 0; i + admin.Length <= raw.Length; i++)
                if (raw.AsSpan(i, admin.Length).SequenceEqual(admin))
                    return true;
            return false;
        }
        catch (ArgumentException) { return false; }
    }
}

public static class Solution2_16
{
    public static byte[] Prefix => "comment1=cooking%20MCs;userdata="u8.ToArray();
    public static byte[] Suffix => ";comment2=%20like%20a%20pound%20of%20bacon"u8.ToArray();

    public static byte[] ForgeAdmin(Func<byte[], byte[]> encrypt)
    {
        int alignment = (16 - Prefix.Length % 16) % 16;
        byte[] known = Enumerable.Repeat((byte)'A', 16).ToArray();
        byte[] desired = Encoding.ASCII.GetBytes(";admin=true;".PadRight(16, 'A'));
        byte[] result = encrypt(Enumerable.Repeat((byte)'A', alignment + 32).ToArray());
        int start = (Prefix.Length + alignment) / 16 * 16;
        if (result.Length < start + 32)
            throw new ArgumentException("Unexpected comment oracle layout.");
        byte[] changed = Solution1_2.FixedXor(
            result.AsSpan(start, 16), Solution1_2.FixedXor(known, desired));
        changed.CopyTo(result.AsSpan(start));
        return result;
    }

    public static bool Solve()
    {
        var service = new CommentService();
        return !service.IsAdmin(service.Encrypt(";admin=true;"u8.ToArray()))
            && service.IsAdmin(ForgeAdmin(service.Encrypt));
    }

    public static bool SolveManual()
    {
        var service = new CommentService();
        return !service.IsAdminManual(service.EncryptManual(";admin=true;"u8.ToArray()))
            && service.IsAdminManual(ForgeAdmin(service.EncryptManual));
    }

    public static bool Challenge16() => Solve() && SolveManual();
}
