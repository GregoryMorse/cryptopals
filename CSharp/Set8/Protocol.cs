using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Cryptopals.Set8;

internal static class Protocol
{
    public static readonly byte[] Message = Encoding.ASCII.GetBytes("crazy flamboyant for the rap enjoyment");
    public static byte[] Encode(BigInteger value, bool manual = false) => manual
        ? Set5.Arithmetic.EncodeIntegerManual(value)
        : value.IsZero ? [0] : value.ToByteArray(true, true);
    public static byte[] Encode(EcPoint? point)
    {
        if (point is null) return [0];
        byte[] x = Encode(point.Value.X), y = Encode(point.Value.Y);
        int width = Math.Max(x.Length, y.Length);
        return [4, .. new byte[width - x.Length], .. x, .. new byte[width - y.Length], .. y];
    }
    public static byte[] Mac(byte[] secret, bool manual = false) => manual
        ? Set5.Sha256Manual.HmacDigest(Set5.Sha256Manual.Digest(secret), Message)
        : HMACSHA256.HashData(SHA256.HashData(secret), Message);

    public static bool Equal(byte[] left, byte[] right, bool manual = false)
    {
        if (!manual) return CryptographicOperations.FixedTimeEquals(left, right);
        if (left.Length != right.Length) return false;
        int difference = 0;
        for (int index = 0; index < left.Length; index++)
            difference |= left[index] ^ right[index];
        return difference == 0;
    }
}

internal sealed class MultiplicativeVictim(BigInteger secret, BigInteger prime)
{
    public BigInteger PublicKey(BigInteger generator, bool manual = true) =>
        manual ? NumberTheory.PowModManual(generator, secret, prime) :
            BigInteger.ModPow(generator, secret, prime);

    public byte[] Exchange(BigInteger peer) => Protocol.Mac(Protocol.Encode(BigInteger.ModPow(peer, secret, prime)));

    public byte[] ExchangeManual(BigInteger peer) =>
        Protocol.Mac(Protocol.Encode(NumberTheory.PowModManual(peer, secret, prime), true), true);
}

internal sealed class InvalidCurveVictim(BigInteger secret, WeierstrassCurve arithmetic)
{
    public byte[] Exchange(EcPoint? peer) => Protocol.Mac(Protocol.Encode(arithmetic.Scale(peer, secret, false)));
}
