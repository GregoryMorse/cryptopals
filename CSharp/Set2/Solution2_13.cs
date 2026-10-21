using System.Globalization;
using System.Text;
using Cryptopals.Set1;

namespace Cryptopals.Set2;

public sealed record Profile(string Email, int Uid, string Role);

public sealed class ProfileService
{
    private static readonly UTF8Encoding Text = new(false, true);
    private readonly byte[] _key;

    public ProfileService(byte[]? key = null)
    {
        _key = key is null ? new SecureEntropy().Bytes(16) : (byte[])key.Clone();
        if (_key.Length != 16)
            throw new ArgumentException("Use a 16-byte AES key.");
    }

    public byte[] Encrypt(string email) =>
        Solution1_7.Aes128EcbEncrypt(
            Solution2_9.Pad(Text.GetBytes(Solution2_13.ProfileFor(email))), _key);

    public byte[] EncryptManual(string email) =>
        Aes128Manual.EncryptEcb(
            Solution2_9.PadManual(Text.GetBytes(Solution2_13.ProfileFor(email))), _key);

    public Profile Decrypt(byte[] ciphertext)
    {
        byte[] raw = Solution2_15.Unpad(Solution1_7.Aes128EcbDecrypt(ciphertext, _key));
        return DecodeProfile(raw);
    }

    public Profile DecryptManual(byte[] ciphertext)
    {
        byte[] raw = Solution2_15.Unpad(Aes128Manual.DecryptEcb(ciphertext, _key));
        return DecodeProfile(raw);
    }

    private static Profile DecodeProfile(byte[] raw)
    {
        var fields = Solution2_13.ParseCookie(Text.GetString(raw));
        if (fields.Count != 3 || !fields.TryGetValue("email", out string? email)
            || !fields.TryGetValue("role", out string? role)
            || !fields.TryGetValue("uid", out string? uid)
            || !int.TryParse(uid, NumberStyles.None, CultureInfo.InvariantCulture, out int number))
            throw new ArgumentException("Invalid profile schema.");
        return new(email, number, role);
    }
}

public static class Solution2_13
{
    public static Dictionary<string, string> ParseCookie(string encoded)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string field in encoded.Split('&'))
        {
            string[] pair = field.Split('=');
            if (pair.Length != 2 || pair[0].Length == 0 || !fields.TryAdd(pair[0], pair[1]))
                throw new ArgumentException("Cookie fields require unique keys and one equals sign.");
        }
        return fields;
    }

    public static string ProfileFor(string email) =>
        $"email={email.Replace("&", "").Replace("=", "")}&uid=10&role=user";

    public static byte[] ForgeAdmin(Func<string, byte[]> encrypt, bool manual = false)
    {
        byte[] padded = manual ? Solution2_9.PadManual("admin"u8)
            : Solution2_9.Pad("admin"u8);
        string paddedAdmin = Encoding.ASCII.GetString(padded);
        byte[] staged = encrypt(new string('A', 10) + paddedAdmin);
        byte[] ordinary = encrypt(new string('A', 13));
        if (staged.Length < 32 || ordinary.Length < 48)
            throw new ArgumentException("Unexpected profile oracle layout.");
        return [.. ordinary.AsSpan(0, 32), .. staged.AsSpan(16, 16)];
    }

    public static Profile Solve()
    {
        var service = new ProfileService();
        return service.Decrypt(ForgeAdmin(service.Encrypt));
    }

    public static Profile SolveManual()
    {
        var service = new ProfileService();
        return service.DecryptManual(ForgeAdmin(service.EncryptManual, manual: true));
    }

    public static bool Challenge13()
    {
        var parsed = ParseCookie("foo=bar&baz=qux&zap=zazzle");
        return parsed.Count == 3 && parsed["foo"] == "bar" && parsed["baz"] == "qux"
            && parsed["zap"] == "zazzle"
            && ProfileFor("foo@bar.com") == "email=foo@bar.com&uid=10&role=user"
            && Solve() == new Profile(new string('A', 13), 10, "admin")
            && SolveManual() == new Profile(new string('A', 13), 10, "admin");
    }
}
