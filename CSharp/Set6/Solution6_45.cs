using System.Numerics;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

public static class Solution6_45
{
    public static byte[] Hello => "Hello, world"u8.ToArray();
    public static byte[] Goodbye => "Goodbye, world"u8.ToArray();
    public static BigInteger Private => RsaEncoding.HexInteger("499e6554da7afd18096df79f123e6bd17328fb15");
    public static DsaSignature MagicSignature(BigInteger publicKey, DsaParameters parameters, BigInteger z)
    {
        if (z <= 0 || z >= parameters.Q) throw new ArgumentException("Magic-signature exponent must be in 1..q-1.");
        BigInteger r = Arithmetic.ModExp(publicKey, z, parameters.P) % parameters.Q;
        return new(r, r * Arithmetic.InvMod(z, parameters.Q) % parameters.Q);
    }
    public static bool[] Solve()
    {
        var standard = Dsa.Standard;
        var zero = standard with { G = 0 }; var one = standard with { G = standard.P + 1 };
        BigInteger publicKey = Dsa.PublicKey(standard, Private);
        var signature = Dsa.Sign(Hello, zero, Private, nonce: 7, strict: false);
        var magic = MagicSignature(publicKey, one, 13);
        return [Dsa.Verify(Hello, signature, zero, publicKey, false), Dsa.Verify(Goodbye, signature, zero, publicKey, false),
            Dsa.Verify(Hello, magic, one, publicKey, false), Dsa.Verify(Goodbye, magic, one, publicKey, false)];
    }
    public static bool[] SolveManual()
    {
        var standard = Dsa.StandardManual;
        var zero = standard with { G = 0 }; var one = standard with { G = standard.P + 1 };
        BigInteger publicKey = Dsa.PublicKey(standard, Private);
        var signature = Dsa.SignManual(Hello, zero, Private, nonce: 7, strict: false);
        var magic = MagicSignature(publicKey, one, 13);
        return [Dsa.VerifyManual(Hello, signature, zero, publicKey, false),
            Dsa.VerifyManual(Goodbye, signature, zero, publicKey, false),
            Dsa.VerifyManual(Hello, magic, one, publicKey, false),
            Dsa.VerifyManual(Goodbye, magic, one, publicKey, false)];
    }
    public static bool Challenge45() => Solve().SequenceEqual(SolveManual()) && SolveManual().All(value => value);
}
