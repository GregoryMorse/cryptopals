using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

public static class Solution6_43
{
    public static string PrivateHex(BigInteger value) => value.ToString("x").TrimStart('0');
    public static string Fingerprint(BigInteger value) => Convert.ToHexStringLower(SHA1.HashData(Encoding.ASCII.GetBytes(PrivateHex(value))));
    public static (BigInteger Private, int Nonce) RecoverSmallNonce(byte[] message, DsaSignature signature, BigInteger publicKey, int limit = (1 << 16) - 1)
    {
        var parameters = Dsa.Standard;
        BigInteger hash = Dsa.HashInteger(message);
        BigInteger power = 1;
        for (int nonce = 1; nonce <= limit; nonce++)
        {
            power = power * parameters.G % parameters.P;
            if (power % parameters.Q != signature.R) continue;
            BigInteger privateKey = Dsa.RecoverPrivateFromNonce(hash, signature, nonce, parameters.Q);
            if (Arithmetic.ModExp(parameters.G, privateKey, parameters.P) == publicKey) return (privateKey, nonce);
        }
        throw new ArgumentException("No nonce in the supplied range matches the public transcript.");
    }
    public static (BigInteger Private, int Nonce) Solve()
    {
        var vector = Dsa.Vectors.GetProperty("challenge43");
        byte[] message = Encoding.ASCII.GetBytes(vector.GetProperty("message").GetString()!);
        if (Convert.ToHexStringLower(SHA1.HashData(message)) != vector.GetProperty("sha1").GetString()) throw new InvalidOperationException("Message hash mismatch.");
        var signature = new DsaSignature(BigInteger.Parse(vector.GetProperty("r").GetRawText()), BigInteger.Parse(vector.GetProperty("s").GetRawText()));
        BigInteger publicKey = RsaEncoding.HexInteger(vector.GetProperty("y_hex").GetString()!);
        if (!Dsa.Verify(message, signature, Dsa.Standard, publicKey)) throw new InvalidOperationException("Published DSA transcript does not verify.");
        return RecoverSmallNonce(message, signature, publicKey);
    }
    public static string PrivateHexManual(BigInteger value)
    {
        if (value < 0) throw new ArgumentException("Private key must be nonnegative.");
        if (value == 0) return "0";
        const string digits = "0123456789abcdef";
        var result = new List<char>();
        while (value > 0)
        {
            result.Add(digits[(int)(value & 15)]);
            value >>= 4;
        }
        result.Reverse();
        return new string([.. result]);
    }
    public static byte[] FingerprintManual(BigInteger value)
    {
        string hex = PrivateHexManual(value);
        byte[] ascii = new byte[hex.Length];
        for (int index = 0; index < hex.Length; index++) ascii[index] = (byte)hex[index];
        return Cryptopals.Set4.Hashes.Sha1DigestManual(ascii);
    }
    public static (BigInteger Private, int Nonce) RecoverSmallNonceManual(
        byte[] message, DsaSignature signature, BigInteger publicKey, int limit = (1 << 16) - 1)
    {
        var parameters = Dsa.StandardManual;
        BigInteger hash = Dsa.HashIntegerManual(message);
        BigInteger power = 1;
        for (int nonce = 1; nonce <= limit; nonce++)
        {
            power = power * parameters.G % parameters.P;
            if (power % parameters.Q != signature.R) continue;
            BigInteger privateKey = Dsa.RecoverPrivateFromNonce(hash, signature, nonce, parameters.Q);
            if (Arithmetic.ModExp(parameters.G, privateKey, parameters.P) == publicKey)
                return (privateKey, nonce);
        }
        throw new ArgumentException("No nonce in the supplied range matches the public transcript.");
    }
    public static (BigInteger Private, int Nonce) SolveManual()
    {
        var vector = Dsa.Vectors.GetProperty("challenge43");
        string messageText = vector.GetProperty("message").GetString()!;
        byte[] message = new byte[messageText.Length];
        for (int index = 0; index < message.Length; index++)
        {
            if (messageText[index] > 127) throw new ArgumentException("Published message must be ASCII.");
            message[index] = (byte)messageText[index];
        }
        byte[] expectedHash = Cryptopals.Set1.Solution1_1.DecodeHexManual(vector.GetProperty("sha1").GetString()!);
        if (!Cryptopals.Set4.Hashes.Sha1DigestManual(message).SequenceEqual(expectedHash))
            throw new InvalidOperationException("Message hash mismatch.");
        var signature = new DsaSignature(
            BigInteger.Parse(vector.GetProperty("r").GetRawText()),
            BigInteger.Parse(vector.GetProperty("s").GetRawText()));
        BigInteger publicKey = RsaEncoding.HexIntegerManual(vector.GetProperty("y_hex").GetString()!);
        if (!Dsa.VerifyManual(message, signature, Dsa.StandardManual, publicKey))
            throw new InvalidOperationException("Published DSA transcript does not verify.");
        return RecoverSmallNonceManual(message, signature, publicKey);
    }
    public static bool Challenge43()
    {
        var result = Solve();
        var manual = SolveManual();
        byte[] expected = Cryptopals.Set1.Solution1_1.DecodeHexManual(
            Dsa.Vectors.GetProperty("challenge43").GetProperty("fingerprint").GetString()!);
        return result == manual && result.Nonce == 16575
            && Fingerprint(result.Private) == Convert.ToHexStringLower(expected)
            && FingerprintManual(manual.Private).SequenceEqual(expected);
    }
}
