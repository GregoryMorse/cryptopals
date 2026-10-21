using System.Numerics;
using System.Security.Cryptography;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

public sealed class ReplayProtectedOracle(RsaKeyPair key, bool manual = false)
{
    private readonly HashSet<string> _seen = [];
    public RsaPublicKey Public => key.Public;
    public int Queries { get; private set; }
    public BigInteger DecryptOnce(BigInteger ciphertext)
    {
        if (ciphertext < 0 || ciphertext >= Public.Modulus) throw new ArgumentException("Ciphertext must be a canonical RSA representative.");
        string fingerprint = manual
            ? Cryptopals.Set1.Solution1_2.EncodeHexManual(
                Sha256Manual.Digest(Arithmetic.EncodeIntegerManual(ciphertext)))
            : Convert.ToHexString(SHA256.HashData(Arithmetic.EncodeInteger(ciphertext)));
        if (!_seen.Add(fingerprint)) throw new ArgumentException("Ciphertext replay rejected.");
        Queries++;
        return manual ? key.PrivateTransformManual(ciphertext)
            : key.PrivateTransform(ciphertext);
    }
}
public static class Solution6_41
{
    public static byte[] Message => "{\"time\":1356304276,\"social\":\"555-55-5555\"}"u8.ToArray();
    public static BigInteger RecoverPlaintext(RsaPublicKey publicKey, BigInteger ciphertext, Func<BigInteger, BigInteger> decryptOnce, BigInteger? multiplier = null, bool manual = false)
    {
        BigInteger s = multiplier ?? 2, n = publicKey.Modulus;
        if (ciphertext < 0 || ciphertext >= n) throw new ArgumentException("Ciphertext must be a canonical RSA representative.");
        BigInteger divisor = manual ? Arithmetic.ExtendedGcd(s, n).Gcd
            : BigInteger.GreatestCommonDivisor(s, n);
        if (s <= 1 || s >= n || divisor != 1)
            throw new ArgumentException("Multiplier must be a nontrivial unit modulo n.");
        BigInteger blinded = ciphertext * Arithmetic.ModExp(s, publicKey.Exponent, n) % n;
        if (blinded == ciphertext) throw new ArgumentException("Multiplier did not create a distinct ciphertext.");
        return decryptOnce(blinded) * Arithmetic.InvMod(s, n) % n;
    }
    public static byte[] Solve()
    {
        var key = RsaEncoding.FixtureKey(1024);
        var oracle = new ReplayProtectedOracle(key);
        BigInteger plaintext = Arithmetic.DecodeInteger(Message), ciphertext = key.Public.EncryptInt(plaintext);
        if (oracle.DecryptOnce(ciphertext) != plaintext) throw new InvalidOperationException("RSA fixture mismatch.");
        return RsaEncoding.FixedWidth(RecoverPlaintext(key.Public, ciphertext, oracle.DecryptOnce), Message.Length);
    }
    public static byte[] SolveManual()
    {
        var key = RsaEncoding.FixtureKeyManual(1024);
        var oracle = new ReplayProtectedOracle(key, manual: true);
        BigInteger plaintext = Arithmetic.DecodeIntegerManual(Message);
        BigInteger ciphertext = key.Public.EncryptInt(plaintext);
        if (oracle.DecryptOnce(ciphertext) != plaintext)
            throw new InvalidOperationException("RSA fixture mismatch.");
        BigInteger recovered = RecoverPlaintext(
            key.Public, ciphertext, oracle.DecryptOnce, manual: true);
        byte[] block = RsaEncoding.FixedWidthManual(recovered, key.Width);
        return block[^Message.Length..];
    }
    public static bool Challenge41() => Solve().SequenceEqual(Message)
        && SolveManual().SequenceEqual(Message);
}
