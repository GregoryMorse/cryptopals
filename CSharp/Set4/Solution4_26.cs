using Cryptopals.Set2;
using Cryptopals.Set3;

namespace Cryptopals.Set4;

public sealed class CtrCommentService
{
    private readonly byte[] _key;
    private readonly ulong _nonce;
    public CtrCommentService(byte[]? key = null, ulong nonce = 0, IEntropy? entropy = null)
    {
        _key = key is null ? (entropy ?? new SecureEntropy()).Bytes(16) : (byte[])key.Clone();
        _nonce = nonce;
        Solution3_18.Crypt([], _key, _nonce);
    }
    public byte[] Encrypt(byte[] data)
    {
        byte[] quoted = data.SelectMany(value => value switch
        {
            (byte)';' => "%3B"u8.ToArray(),
            (byte)'=' => "%3D"u8.ToArray(),
            _ => new[] { value }
        }).ToArray();
        return Solution3_18.Crypt([.. Solution2_16.Prefix, .. quoted, .. Solution2_16.Suffix], _key, _nonce);
    }
    public byte[] EncryptManual(byte[] data)
    {
        var quoted = new List<byte>();
        foreach (byte value in data)
        {
            if (value == (byte)';') quoted.AddRange("%3B"u8.ToArray());
            else if (value == (byte)'=') quoted.AddRange("%3D"u8.ToArray());
            else quoted.Add(value);
        }
        return Solution3_18.CryptManual([.. Solution2_16.Prefix, .. quoted, .. Solution2_16.Suffix],
            _key, _nonce);
    }
    public bool IsAdminManual(byte[] ciphertext)
    {
        byte[] raw = Solution3_18.CryptManual(ciphertext, _key, _nonce);
        byte[] marker = Solution4_26.Admin;
        for (int offset = 0; offset + marker.Length <= raw.Length; offset++)
            if (raw.AsSpan(offset, marker.Length).SequenceEqual(marker))
                return true;
        return false;
    }
    public bool IsAdmin(byte[] ciphertext) =>
        Solution3_18.Crypt(ciphertext, _key, _nonce).AsSpan().IndexOf(Solution4_26.Admin) >= 0;
}

public static class Solution4_26
{
    public static byte[] Admin => ";admin=true;"u8.ToArray();
    public static byte[] ForgeAdmin(Func<byte[], byte[]> encrypt)
    {
        byte[] known = Enumerable.Repeat((byte)'A', Solution4_26.Admin.Length).ToArray();
        byte[] result = (byte[])encrypt(known).Clone();
        if (result.Length < Solution2_16.Prefix.Length + known.Length)
            throw new ArgumentException("Comment ciphertext is too short.");
        for (int i = 0; i < known.Length; i++)
            result[Solution2_16.Prefix.Length + i] ^= (byte)(known[i] ^ Solution4_26.Admin[i]);
        return result;
    }
    public static byte[] ForgeAdminManual(Func<byte[], byte[]> encrypt)
    {
        byte[] known = new byte[Admin.Length];
        Array.Fill(known, (byte)'A');
        byte[] result = (byte[])encrypt(known).Clone();
        if (result.Length < Solution2_16.Prefix.Length + known.Length)
            throw new ArgumentException("Comment ciphertext is too short.");
        for (int index = 0; index < known.Length; index++)
            result[Solution2_16.Prefix.Length + index] ^= (byte)(known[index] ^ Admin[index]);
        return result;
    }
    public static (bool Direct, bool Forged) SolveManual()
    {
        var service = new CtrCommentService(Enumerable.Range(0, 16).Select(i => (byte)i).ToArray());
        return (service.IsAdminManual(service.EncryptManual(Admin)),
            service.IsAdminManual(ForgeAdminManual(service.EncryptManual)));
    }

    public static (bool Direct, bool Forged) Solve()
    {
        var service = new CtrCommentService(Enumerable.Range(0, 16).Select(i => (byte)i).ToArray());
        return (service.IsAdmin(service.Encrypt(Solution4_26.Admin)), service.IsAdmin(ForgeAdmin(service.Encrypt)));
    }
    public static bool Challenge26() => Solve() == (false, true) && SolveManual() == (false, true);
}
