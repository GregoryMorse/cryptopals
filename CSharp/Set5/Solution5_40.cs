using System.Numerics;

namespace Cryptopals.Set5;

public sealed record Broadcast(RsaPublicKey Public, BigInteger Ciphertext);

public static class Solution5_40
{
    public static byte[] Message => "Same plaintext, three RSA recipients."u8.ToArray();

    public static BigInteger ChineseRemainder(IReadOnlyList<BigInteger> residues, IReadOnlyList<BigInteger> moduli)
    {
        if (residues.Count == 0 || residues.Count != moduli.Count)
            throw new ArgumentException("Supply equal nonempty residue and modulus collections.");
        for (int index = 0; index < moduli.Count; index++)
        {
            if (moduli[index] <= 1 || residues[index] < 0 || residues[index] >= moduli[index])
                throw new ArgumentException("Moduli must exceed one and residues must be canonical.");
            for (int earlier = 0; earlier < index; earlier++)
                if (BigInteger.GreatestCommonDivisor(moduli[index], moduli[earlier]) != 1)
                    throw new ArgumentException("CRT moduli must be pairwise coprime.");
        }
        BigInteger total = moduli.Aggregate(BigInteger.One, (product, modulus) => product * modulus);
        BigInteger accumulated = 0;
        for (int index = 0; index < moduli.Count; index++)
        {
            BigInteger partial = total / moduli[index];
            accumulated += residues[index] * partial * Arithmetic.InvMod(partial, moduli[index]);
        }
        // The official challenge's final sentence incorrectly omits this reduction.
        return accumulated % total;
    }

    public static BigInteger ChineseRemainderManual(
        IReadOnlyList<BigInteger> residues, IReadOnlyList<BigInteger> moduli)
    {
        if (residues.Count == 0 || residues.Count != moduli.Count)
            throw new ArgumentException("Supply equal nonempty residue and modulus collections.");
        BigInteger total = 1;
        for (int index = 0; index < moduli.Count; index++)
        {
            BigInteger modulus = moduli[index];
            if (modulus <= 1 || residues[index] < 0 || residues[index] >= modulus)
                throw new ArgumentException("Moduli must exceed one and residues must be canonical.");
            for (int earlier = 0; earlier < index; earlier++)
                if (Arithmetic.ExtendedGcd(modulus, moduli[earlier]).Gcd != 1)
                    throw new ArgumentException("CRT moduli must be pairwise coprime.");
            total *= modulus;
        }
        BigInteger accumulated = 0;
        for (int index = 0; index < moduli.Count; index++)
        {
            BigInteger partial = total / moduli[index];
            accumulated += residues[index] * partial * Arithmetic.InvMod(partial, moduli[index]);
        }
        return accumulated % total;
    }

    public static BigInteger RecoverBroadcast(IReadOnlyList<Broadcast> records)
    {
        if (records.Count != 3 || records.Any(record => record.Public.Exponent != 3))
            throw new ArgumentException("This attack needs three e=3 public ciphertexts.");
        BigInteger cube = ChineseRemainder(records.Select(record => record.Ciphertext).ToArray(),
            records.Select(record => record.Public.Modulus).ToArray());
        BigInteger message = Arithmetic.IntegerRoot(cube);
        if (BigInteger.Pow(message, 3) != cube || records.Any(record => message >= record.Public.Modulus))
            throw new ArgumentException("CRT result is not an exact admissible cube.");
        return message;
    }

    public static BigInteger RecoverBroadcastManual(IReadOnlyList<Broadcast> records)
    {
        if (records.Count != 3)
            throw new ArgumentException("This attack needs three e=3 public ciphertexts.");
        var residues = new BigInteger[3];
        var moduli = new BigInteger[3];
        for (int index = 0; index < 3; index++)
        {
            if (records[index].Public.Exponent != 3)
                throw new ArgumentException("This attack needs three e=3 public ciphertexts.");
            residues[index] = records[index].Ciphertext;
            moduli[index] = records[index].Public.Modulus;
        }
        BigInteger cube = ChineseRemainderManual(residues, moduli);
        BigInteger message = Arithmetic.IntegerRoot(cube);
        if (message * message * message != cube)
            throw new ArgumentException("CRT result is not an exact cube.");
        foreach (BigInteger modulus in moduli)
            if (message >= modulus)
                throw new ArgumentException("Recovered message exceeds a recipient modulus.");
        return message;
    }

    public static Broadcast[] FixtureBroadcast(byte[]? message = null)
    {
        BigInteger value = Arithmetic.DecodeInteger(message ?? Message);
        return Enumerable.Range(0, 3).Select(index =>
        {
            var key = Solution5_39.FixtureKey(index).Public;
            return new Broadcast(key, key.EncryptInt(value));
        }).ToArray();
    }
    public static byte[] Solve()
    {
        BigInteger recovered = RecoverBroadcast(FixtureBroadcast());
        byte[] minimal = Arithmetic.EncodeInteger(recovered), result = new byte[Message.Length];
        minimal.CopyTo(result, result.Length - minimal.Length);
        return result;
    }
    public static Broadcast[] FixtureBroadcastManual(byte[]? message = null)
    {
        BigInteger value = Arithmetic.DecodeIntegerManual(message ?? Message);
        var records = new Broadcast[3];
        for (int index = 0; index < 3; index++)
        {
            RsaPublicKey publicKey = Solution5_39.FixtureKeyManual(index).Public;
            records[index] = new(publicKey, publicKey.EncryptInt(value));
        }
        return records;
    }
    public static byte[] SolveManual()
    {
        BigInteger recovered = RecoverBroadcastManual(FixtureBroadcastManual());
        byte[] result = new byte[Message.Length];
        for (int index = result.Length - 1; index >= 0; index--)
        {
            result[index] = (byte)(recovered & 255);
            recovered >>= 8;
        }
        if (recovered != 0)
            throw new ArgumentException("Recovered integer exceeds the recorded byte length.");
        return result;
    }
    public static bool Challenge40() => Solve().SequenceEqual(Message)
        && SolveManual().SequenceEqual(Message);
}
