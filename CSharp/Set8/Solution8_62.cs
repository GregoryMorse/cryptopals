using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Cryptopals.Set8;

internal sealed record BiasedSignature(BigInteger Hash, BigInteger R, BigInteger S, BigInteger Nonce);
internal sealed record LatticeAttackResult(BigInteger Recovered, BigInteger Secret, BiasedSignature[] Signatures,
    BigInteger[][] ReducedBasis);

internal static class Solution8_62
{
    private const int KnownBits = 8, Scale = 1 << KnownBits, SignatureCount = 20;
    internal static readonly BigInteger PrivateKey = BigInteger.Parse("1234567890123456789012345678901234567");

    private static BigInteger Nonce(int index, bool manual = false)
    {
        byte[] prefix = Encoding.ASCII.GetBytes("Cryptopals 62 fixture\0");
        byte[] material = new byte[prefix.Length + sizeof(int)];
        prefix.CopyTo(material, 0);
        BinaryPrimitives.WriteInt32BigEndian(material.AsSpan(prefix.Length), index);
        BigInteger nonce = new BigInteger(manual ? Set5.Sha256Manual.Digest(material) :
            SHA256.HashData(material), true, true) % Curves.BaseOrder;
        nonce &= -Scale;
        return nonce.IsZero ? Scale : nonce;
    }

    private static BiasedSignature Sign(int index, bool manual = false)
    {
        byte[] message = Encoding.ASCII.GetBytes($"biased ECDSA sample {index}");
        BigInteger hash = new BigInteger(manual ? Set5.Sha256Manual.Digest(message) :
            SHA256.HashData(message), true, true) % Curves.BaseOrder;
        BigInteger nonce = Nonce(index, manual);
        EcPoint point = Curves.Weierstrass.Scale(Curves.BasePoint, nonce) ?? throw new InvalidOperationException();
        BigInteger r = point.X % Curves.BaseOrder;
        BigInteger s = NumberTheory.Mod((hash + PrivateKey * r) * NumberTheory.Inverse(nonce, Curves.BaseOrder), Curves.BaseOrder);
        if (r.IsZero || s.IsZero) throw new InvalidOperationException("Degenerate signature fixture.");
        return new(hash, r, s, nonce);
    }

    private static BigInteger[][] Basis(BiasedSignature[] signatures)
    {
        int count = signatures.Length;
        if (count < 2) throw new ArgumentException("At least two signatures are required.", nameof(signatures));
        List<BigInteger[]> basis = [];
        for (int index = 0; index < count; index++)
        {
            BigInteger[] row = new BigInteger[count + 2]; row[index] = Curves.BaseOrder * Scale; basis.Add(row);
        }
        BigInteger[] t = new BigInteger[count + 2], u = new BigInteger[count + 2];
        for (int index = 0; index < count; index++)
        {
            BigInteger denominator = signatures[index].S * Scale % Curves.BaseOrder;
            t[index] = signatures[index].R * NumberTheory.Inverse(denominator, Curves.BaseOrder) % Curves.BaseOrder * Scale;
            u[index] = signatures[index].Hash * NumberTheory.Inverse(-denominator, Curves.BaseOrder) % Curves.BaseOrder * Scale;
        }
        t[count] = 1; u[count + 1] = Curves.BaseOrder; basis.Add(t); basis.Add(u);
        return [.. basis];
    }

    internal static (LllStep[] Steps, BigInteger[][] Reduced) TraceFixture()
    {
        BiasedSignature[] signatures = Enumerable.Range(0, SignatureCount)
            .Select(index => Sign(index)).ToArray();
        var steps = new List<LllStep>();
        BigInteger[][] reduced = Lattice.Reduce(Basis(signatures), steps.Add);
        return ([.. steps], reduced);
    }

    public static LatticeAttackResult Solve()
    {
        BiasedSignature[] signatures = Enumerable.Range(0, SignatureCount)
            .Select(index => Sign(index)).ToArray();
        EcPoint publicPoint = Curves.Weierstrass.Scale(Curves.BasePoint, PrivateKey) ?? throw new InvalidOperationException();
        if (signatures.Any(item => !Solution8_61.Verify(item.Hash, (item.R, item.S), publicPoint, Curves.BasePoint)))
            throw new InvalidOperationException("Signature fixture failed.");
        BigInteger[][] reduced = Lattice.Reduce(Basis(signatures));
        if (!Lattice.IsReduced(reduced)) throw new InvalidOperationException("LLL postcondition failed.");
        foreach (BigInteger[] vector in reduced)
        {
            if (BigInteger.Abs(vector[^1]) != Curves.BaseOrder) continue;
            BigInteger candidate = NumberTheory.Mod(vector[^1].Sign > 0 ? -vector[^2] : vector[^2], Curves.BaseOrder);
            if (Curves.Weierstrass.Scale(Curves.BasePoint, candidate) == publicPoint)
                return new(candidate, PrivateKey, signatures, reduced);
        }
        throw new InvalidOperationException("Reduced basis did not expose the key.");
    }

    public static bool Challenge62()
    {
        LatticeAttackResult result = Solve();
        BigInteger[] witness = [.. result.Signatures.Select(item => -item.Nonce),
            -result.Secret, Curves.BaseOrder];
        return result.Signatures.SequenceEqual(Enumerable.Range(0, SignatureCount)
                .Select(index => Sign(index, manual: true))) &&
            result.Recovered == result.Secret &&
            result.Signatures.All(item => item.Nonce % Scale == 0) &&
            result.ReducedBasis.Any(row => row.SequenceEqual(witness));
    }
}
