using System.Numerics;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

public sealed class ParityOracle(RsaKeyPair key, bool manual = false)
{
    public RsaPublicKey Public => key.Public;
    public int Queries { get; private set; }
    public bool IsEven(BigInteger ciphertext)
    {
        if (ciphertext < 0 || ciphertext >= Public.Modulus) throw new ArgumentException("Ciphertext must be a canonical RSA representative.");
        Queries++;
        return (manual ? key.PrivateTransformManual(ciphertext) : key.PrivateTransform(ciphertext)).IsEven;
    }
}
public static class Solution6_46
{
    public const string Encoded = "VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ==";
    public static (BigInteger Plaintext, int Queries) RecoverPlaintext(RsaPublicKey publicKey, BigInteger ciphertext, Func<BigInteger, bool> isEven, bool manual = false)
    {
        BigInteger n = publicKey.Modulus;
        if (n.IsEven) throw new ArgumentException("The parity interval argument requires an odd modulus.");
        if (ciphertext < 0 || ciphertext >= n) throw new ArgumentException("Ciphertext must be a canonical RSA representative.");
        BigInteger lower = 0, upper = n, denominator = 1, chosen = ciphertext;
        BigInteger multiplier = Arithmetic.ModExp(2, publicKey.Exponent, n);
        int queries = checked((int)n.GetBitLength() + 1);
        if (manual)
        {
            queries = 1;
            BigInteger remaining = n;
            while (remaining > 0) { queries++; remaining >>= 1; }
        }
        for (int i = 0; i < queries; i++)
        {
            chosen = chosen * multiplier % n;
            (BigInteger oldLower, BigInteger oldUpper) = (lower, upper);
            denominator *= 2;
            (lower, upper) = isEven(chosen) ? (2 * oldLower, oldLower + oldUpper) : (oldLower + oldUpper, 2 * oldUpper);
        }
        BigInteger first = RsaEncoding.CeilDivide(lower, denominator), last = upper / denominator;
        for (BigInteger candidate = BigInteger.Max(0, first - 1); candidate <= BigInteger.Min(n - 1, last + 1); candidate++)
            if (publicKey.EncryptInt(candidate) == ciphertext) return (candidate, queries);
        throw new ArgumentException("Parity intervals did not isolate the plaintext.");
    }
    public static (BigInteger Plaintext, int Queries) RecoverPlaintextManual(
        RsaPublicKey publicKey, BigInteger ciphertext, Func<BigInteger, bool> isEven) =>
        RecoverPlaintext(publicKey, ciphertext, isEven, manual: true);
    public static byte[] Solve()
    {
        var key = RsaEncoding.FixtureKey(1024); var oracle = new ParityOracle(key);
        byte[] message = Convert.FromBase64String(Encoded);
        var result = RecoverPlaintext(key.Public, key.Public.EncryptInt(Arithmetic.DecodeInteger(message)), oracle.IsEven);
        if (result.Queries != oracle.Queries) throw new InvalidOperationException("Query accounting mismatch.");
        return RsaEncoding.FixedWidth(result.Plaintext, message.Length);
    }
    public static byte[] SolveManual()
    {
        var key = RsaEncoding.FixtureKeyManual(1024);
        var oracle = new ParityOracle(key, manual: true);
        byte[] message = Cryptopals.Set1.Solution1_1.DecodeBase64Manual(Encoded);
        BigInteger plaintext = Arithmetic.DecodeIntegerManual(message);
        BigInteger ciphertext = key.Public.EncryptInt(plaintext);
        var result = RecoverPlaintextManual(key.Public, ciphertext, oracle.IsEven);
        if (result.Queries != oracle.Queries) throw new InvalidOperationException("Query accounting mismatch.");
        return RsaEncoding.FixedWidthManual(result.Plaintext, message.Length);
    }
    public static bool Challenge46()
    {
        byte[] reference = Solve(), manual = SolveManual();
        return reference.SequenceEqual(manual)
            && manual.SequenceEqual(Convert.FromBase64String(Encoded));
    }
}
