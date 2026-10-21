using System.Numerics;
using System.Security.Cryptography;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

public static class Solution6_42
{
    public static byte[] Message => "hi mom"u8.ToArray();
    public static byte[] Sha1DigestInfo => Convert.FromHexString("3021300906052b0e03021a05000414");
    public static byte[] EncodedMessage(byte[] message, int width)
    {
        byte[] info = [.. Sha1DigestInfo, .. SHA1.HashData(message)];
        int padding = width - info.Length - 3;
        if (padding < 8) throw new ArgumentException("RSA modulus is too short for a strict signature block.");
        return [0, 1, .. Enumerable.Repeat((byte)255, padding), 0, .. info];
    }
    public static byte[] EncodedMessageManual(byte[] message, int width)
    {
        byte[] prefix = Cryptopals.Set1.Solution1_1.DecodeHexManual("3021300906052b0e03021a05000414");
        byte[] digest = Cryptopals.Set4.Hashes.Sha1DigestManual(message);
        int padding = width - prefix.Length - digest.Length - 3;
        if (padding < 8)
            throw new ArgumentException("RSA modulus is too short for a strict signature block.");
        byte[] block = new byte[width];
        block[1] = 1;
        for (int index = 2; index < padding + 2; index++) block[index] = 255;
        prefix.CopyTo(block, padding + 3);
        digest.CopyTo(block, padding + 3 + prefix.Length);
        return block;
    }
    public static BigInteger SignManual(byte[] message, RsaKeyPair key) =>
        key.PrivateTransformManual(Arithmetic.DecodeIntegerManual(EncodedMessageManual(message, key.Width)));
    public static BigInteger Sign(byte[] message, RsaKeyPair key) => key.PrivateTransform(Arithmetic.DecodeInteger(EncodedMessage(message, key.Width)));
    public static bool StrictVerify(byte[] message, BigInteger signature, RsaPublicKey publicKey)
    {
        if (signature < 0 || signature >= publicKey.Modulus) return false;
        int width = checked((int)(publicKey.Modulus.GetBitLength() + 7) / 8);
        if (width < Sha1DigestInfo.Length + 20 + 11) return false;
        return RsaEncoding.FixedWidth(Arithmetic.ModExp(signature, publicKey.Exponent, publicKey.Modulus), width).SequenceEqual(EncodedMessage(message, width));
    }
    public static bool VulnerableVerify(byte[] message, BigInteger signature, RsaPublicKey publicKey)
    {
        if (signature < 0 || signature >= publicKey.Modulus) return false;
        int width = checked((int)(publicKey.Modulus.GetBitLength() + 7) / 8);
        byte[] block = RsaEncoding.FixedWidth(Arithmetic.ModExp(signature, publicKey.Exponent, publicKey.Modulus), width);
        if (block.Length < 3 || block[0] != 0 || block[1] != 1 || block[2] != 255) return false;
        int separator = Array.IndexOf(block, (byte)0, 3);
        if (separator < 0 || block[2..separator].Any(value => value != 255)) return false;
        byte[] expected = [.. Sha1DigestInfo, .. SHA1.HashData(message)];
        return block.AsSpan(separator + 1).StartsWith(expected);
    }
    public static bool StrictVerifyManual(byte[] message, BigInteger signature, RsaPublicKey publicKey)
    {
        if (signature < 0 || signature >= publicKey.Modulus) return false;
        int width = checked((int)(publicKey.Modulus.GetBitLength() + 7) / 8);
        if (width < Sha1DigestInfo.Length + 20 + 11) return false;
        byte[] block = RsaEncoding.FixedWidthManual(
            Arithmetic.ModExp(signature, publicKey.Exponent, publicKey.Modulus), width);
        return block.SequenceEqual(EncodedMessageManual(message, width));
    }
    public static bool VulnerableVerifyManual(byte[] message, BigInteger signature, RsaPublicKey publicKey)
    {
        if (signature < 0 || signature >= publicKey.Modulus) return false;
        int width = checked((int)(publicKey.Modulus.GetBitLength() + 7) / 8);
        byte[] block = RsaEncoding.FixedWidthManual(
            Arithmetic.ModExp(signature, publicKey.Exponent, publicKey.Modulus), width);
        if (width < 3 || block[0] != 0 || block[1] != 1 || block[2] != 255) return false;
        int separator = 3;
        while (separator < width && block[separator] == 255) separator++;
        if (separator == width || block[separator] != 0) return false;
        byte[] info = Cryptopals.Set1.Solution1_1.DecodeHexManual("3021300906052b0e03021a05000414");
        byte[] digest = Cryptopals.Set4.Hashes.Sha1DigestManual(message);
        int start = separator + 1;
        if (start + info.Length + digest.Length > width) return false;
        for (int index = 0; index < info.Length; index++)
            if (block[start + index] != info[index]) return false;
        start += info.Length;
        for (int index = 0; index < digest.Length; index++)
            if (block[start + index] != digest[index]) return false;
        return true;
    }
    public static BigInteger Forge(byte[] message, RsaPublicKey publicKey)
    {
        if (publicKey.Exponent != 3) throw new ArgumentException("This cube-root forgery requires e=3.");
        int width = checked((int)(publicKey.Modulus.GetBitLength() + 7) / 8);
        byte[] prefix = [0, 1, 255, 0, .. Sha1DigestInfo, .. SHA1.HashData(message)];
        if (prefix.Length >= width) throw new ArgumentException("RSA modulus leaves no unchecked suffix.");
        BigInteger target = Arithmetic.DecodeInteger([.. prefix, .. new byte[width - prefix.Length]]);
        BigInteger candidate = Arithmetic.IntegerRoot(target);
        if (candidate * candidate * candidate < target) candidate++;
        if (candidate >= publicKey.Modulus || !VulnerableVerify(message, candidate, publicKey)) throw new ArgumentException("Prefix geometry did not yield a forgery.");
        return candidate;
    }
    public static BigInteger ForgeManual(byte[] message, RsaPublicKey publicKey)
    {
        if (publicKey.Exponent != 3)
            throw new ArgumentException("This cube-root forgery requires e=3.");
        int width = checked((int)(publicKey.Modulus.GetBitLength() + 7) / 8);
        byte[] info = Cryptopals.Set1.Solution1_1.DecodeHexManual("3021300906052b0e03021a05000414");
        byte[] digest = Cryptopals.Set4.Hashes.Sha1DigestManual(message);
        int prefixLength = 4 + info.Length + digest.Length;
        if (prefixLength >= width)
            throw new ArgumentException("RSA modulus leaves no unchecked suffix.");
        byte[] block = new byte[width];
        block[1] = 1; block[2] = 255;
        info.CopyTo(block, 4);
        digest.CopyTo(block, 4 + info.Length);
        BigInteger target = Arithmetic.DecodeIntegerManual(block);
        BigInteger candidate = Arithmetic.IntegerRoot(target);
        if (candidate * candidate * candidate < target) candidate++;
        if (candidate >= publicKey.Modulus || !VulnerableVerifyManual(message, candidate, publicKey))
            throw new ArgumentException("Prefix geometry did not yield a forgery.");
        return candidate;
    }
    public static BigInteger SolveManual() => ForgeManual(Message, RsaEncoding.FixtureKeyManual(1024).Public);
    public static BigInteger Solve() => Forge(Message, RsaEncoding.FixtureKey(1024).Public);
    public static bool Challenge42()
    {
        var publicKey = RsaEncoding.FixtureKey(1024).Public;
        BigInteger forged = Solve(), manual = SolveManual();
        return forged == manual && VulnerableVerify(Message, forged, publicKey)
            && VulnerableVerifyManual(Message, manual, publicKey)
            && !StrictVerify(Message, forged, publicKey)
            && !StrictVerifyManual(Message, manual, publicKey);
    }
}
