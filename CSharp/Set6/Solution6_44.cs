using System.Numerics;
using System.Text;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

public sealed record SignedRecord(byte[] Message, DsaSignature Signature, BigInteger MessageHash);
public static class Solution6_44
{
    public static SignedRecord[] LoadRecords()
    {
        string[] lines = File.ReadAllLines(ChallengeData.PathTo("44.txt"));
        if (lines.Length % 4 != 0) throw new ArgumentException("Incomplete challenge 44 record.");
        List<SignedRecord> records = [];
        for (int index = 0; index < lines.Length; index += 4)
        {
            if (!lines[index].StartsWith("msg: ", StringComparison.Ordinal) || !lines[index + 1].StartsWith("s: ", StringComparison.Ordinal)
                || !lines[index + 2].StartsWith("r: ", StringComparison.Ordinal) || !lines[index + 3].StartsWith("m: ", StringComparison.Ordinal))
                throw new ArgumentException("Malformed challenge 44 record.");
            byte[] message = Encoding.ASCII.GetBytes(lines[index][5..]);
            BigInteger hash = RsaEncoding.HexInteger(lines[index + 3][3..]);
            if (Dsa.HashInteger(message) != hash) throw new ArgumentException("Message hash mismatch; trailing spaces must be preserved.");
            records.Add(new(message, new(BigInteger.Parse(lines[index + 2][3..]), BigInteger.Parse(lines[index + 1][3..])), hash));
        }
        return records.ToArray();
    }
    public static (BigInteger Private, BigInteger Nonce, int First, int Second) RecoverRepeatedNonce(SignedRecord[] records, BigInteger publicKey)
    {
        var parameters = Dsa.Standard;
        for (int i = 0; i < records.Length; i++)
            for (int j = i + 1; j < records.Length; j++)
            {
                var first = records[i]; var second = records[j];
                if (first.Signature.R != second.Signature.R) continue;
                BigInteger denominator = Arithmetic.Mod(first.Signature.S - second.Signature.S, parameters.Q);
                if (denominator == 0) continue;
                BigInteger nonce = Arithmetic.Mod((first.MessageHash - second.MessageHash) * Arithmetic.InvMod(denominator, parameters.Q), parameters.Q);
                BigInteger privateKey = Dsa.RecoverPrivateFromNonce(first.MessageHash, first.Signature, nonce, parameters.Q);
                if (Arithmetic.ModExp(parameters.G, privateKey, parameters.P) == publicKey) return (privateKey, nonce, i, j);
            }
        throw new ArgumentException("No valid repeated-nonce pair found.");
    }
    public static (BigInteger Private, BigInteger Nonce, int First, int Second) Solve() => RecoverRepeatedNonce(LoadRecords(),
        RsaEncoding.HexInteger(Dsa.Vectors.GetProperty("challenge44").GetProperty("y_hex").GetString()!));
    public static BigInteger DecimalIntegerManual(string digits)
    {
        if (digits.Length == 0) throw new ArgumentException("Empty decimal integer.");
        BigInteger value = 0;
        foreach (char digit in digits)
        {
            if (digit < '0' || digit > '9') throw new ArgumentException("Invalid decimal integer.");
            value = value * 10 + (digit - '0');
        }
        return value;
    }
    public static SignedRecord[] LoadRecordsManual()
    {
        string[] lines = File.ReadAllLines(ChallengeData.PathTo("44.txt"));
        if (lines.Length % 4 != 0) throw new ArgumentException("Incomplete challenge 44 record.");
        List<SignedRecord> records = [];
        for (int index = 0; index < lines.Length; index += 4)
        {
            if (!lines[index].StartsWith("msg: ", StringComparison.Ordinal)
                || !lines[index + 1].StartsWith("s: ", StringComparison.Ordinal)
                || !lines[index + 2].StartsWith("r: ", StringComparison.Ordinal)
                || !lines[index + 3].StartsWith("m: ", StringComparison.Ordinal))
                throw new ArgumentException("Malformed challenge 44 record.");
            string text = lines[index][5..];
            byte[] message = new byte[text.Length];
            for (int character = 0; character < text.Length; character++)
            {
                if (text[character] > 127) throw new ArgumentException("Record message must be ASCII.");
                message[character] = (byte)text[character];
            }
            BigInteger hash = RsaEncoding.HexIntegerManual(lines[index + 3][3..]);
            if (Dsa.HashIntegerManual(message) != hash)
                throw new ArgumentException("Message hash mismatch; trailing spaces must be preserved.");
            records.Add(new(message, new(
                DecimalIntegerManual(lines[index + 2][3..]),
                DecimalIntegerManual(lines[index + 1][3..])), hash));
        }
        return records.ToArray();
    }
    public static (BigInteger Private, BigInteger Nonce, int First, int Second) RecoverRepeatedNonceManual(
        SignedRecord[] records, BigInteger publicKey)
    {
        var parameters = Dsa.StandardManual;
        for (int firstIndex = 0; firstIndex < records.Length; firstIndex++)
            for (int secondIndex = firstIndex + 1; secondIndex < records.Length; secondIndex++)
            {
                var first = records[firstIndex]; var second = records[secondIndex];
                if (first.Signature.R != second.Signature.R) continue;
                BigInteger denominator = Arithmetic.Mod(
                    first.Signature.S - second.Signature.S, parameters.Q);
                if (denominator == 0) continue;
                BigInteger nonce = Arithmetic.Mod(
                    (first.MessageHash - second.MessageHash)
                    * Arithmetic.InvMod(denominator, parameters.Q), parameters.Q);
                BigInteger privateKey = Dsa.RecoverPrivateFromNonce(
                    first.MessageHash, first.Signature, nonce, parameters.Q);
                if (Arithmetic.ModExp(parameters.G, privateKey, parameters.P) == publicKey)
                    return (privateKey, nonce, firstIndex, secondIndex);
            }
        throw new ArgumentException("No valid repeated-nonce pair found.");
    }
    public static (BigInteger Private, BigInteger Nonce, int First, int Second) SolveManual()
    {
        BigInteger publicKey = RsaEncoding.HexIntegerManual(
            Dsa.Vectors.GetProperty("challenge44").GetProperty("y_hex").GetString()!);
        SignedRecord[] records = LoadRecordsManual();
        foreach (SignedRecord record in records)
            if (!Dsa.VerifyManual(record.Message, record.Signature, Dsa.StandardManual, publicKey))
                throw new ArgumentException("Published DSA dataset contains an invalid signature.");
        return RecoverRepeatedNonceManual(records, publicKey);
    }
    public static bool Challenge44()
    {
        var reference = Solve(); var manual = SolveManual();
        byte[] expected = Cryptopals.Set1.Solution1_1.DecodeHexManual(
            Dsa.Vectors.GetProperty("challenge44").GetProperty("fingerprint").GetString()!);
        return reference == manual
            && Solution6_43.Fingerprint(reference.Private) == Convert.ToHexStringLower(expected)
            && Solution6_43.FingerprintManual(manual.Private).SequenceEqual(expected);
    }
}
