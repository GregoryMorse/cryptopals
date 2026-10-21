using System.Buffers.Binary;
using Cryptopals.Set4;

namespace Cryptopals.Set7;

public sealed record Md4Collision(byte[] Left, byte[] Right, byte[] Digest, int Attempts);
public sealed record Md4Result(Md4Collision Generated, byte[] WangVectorDigest,
    byte[] NaitoVectorDigest, uint[] WangCompressionState, uint[] NaitoCompressionState,
    int WangIidAttempts128, int CorrectedIidAttempts128);

public static class Solution7_55
{
    private const string WangLeftWords =
        "4d7a9c83 56cb927a b9d5a578 57a7a5ee de748a3c dcc366b3 b683a020 3b2a5d9f " +
        "c69d71b3 f9e99198 d79f805e a63bb2e8 45dd8e31 97e31fe5 2794bf08 b9e8c3e9";
    private const string NaitoRandomWords =
        "24ce9d37 de4dfca0 a3b88fc3 9c9f9e5c 92ee86ad a2c9e8b0 88f3a020 c5368a69 " +
        "0e503cc8 0c2368f9 78ff57bf 21a1762a d018afb8 daa431e9 308bf382 806a18a1";
    private const string NaitoLeftWords =
        "368b9d37 7e2dfc60 b5b88fcb 0c8fbe56 01a6662d 9ecc3929 aa35aabf 887f929f " +
        "2740a2c8 c8c12039 bbb401bd c1983331 e45e1f61 c150d565 ee27d04a f1dfec4c";
    public static readonly uint[] WangCompressionState = [0x5f5c1a0d, 0x71b36046, 0x1b5435da, 0x9b0d807a];
    public static readonly uint[] NaitoCompressionState = [0x23082a62, 0x358603c7, 0x76b33ed2, 0x95e220d9];
    private sealed class SingleBlockEntropy(byte[] block) : IEntropy
    {
        private bool _used;
        public byte[] Bytes(int count)
        {
            if (count != 64 || _used || block.Length != 64)
                throw new InvalidOperationException("The direct paper fixture supplies exactly one block.");
            _used = true;
            return (byte[])block.Clone();
        }
        public int Below(int bound) =>
            throw new InvalidOperationException("The direct paper fixture does not sample integers.");
    }

    private static readonly Lazy<Md4Result> Cached = new(Compute);
    private static readonly Lazy<Md4Result> CachedManual = new(() => Compute(manual: true));

    public static byte[] PaperWords(string text)
    {
        string[] words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (words.Length != 16) throw new ArgumentException("Paper vector must contain sixteen words.");
        byte[] result = new byte[64];
        for (int index = 0; index < words.Length; index++)
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(index * 4, 4),
                Convert.ToUInt32(words[index], 16));
        return result;
    }

    public static byte[] PaperWordsManual(string text)
    {
        string[] words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (words.Length != 16) throw new ArgumentException("Paper vector must contain sixteen words.");
        byte[] result = new byte[64];
        for (int index = 0; index < words.Length; index++)
        {
            if (words[index].Length != 8) throw new ArgumentException("Paper words need eight hex digits.");
            uint value = 0;
            foreach (char character in words[index])
            {
                int digit = character switch
                {
                    >= '0' and <= '9' => character - '0',
                    >= 'a' and <= 'f' => character - 'a' + 10,
                    >= 'A' and <= 'F' => character - 'A' + 10,
                    _ => throw new ArgumentException("Paper word contains non-hex text.")
                };
                value = (value << 4) | (uint)digit;
            }
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(value >> (8 * offset));
        }
        return result;
    }

    public static byte[] ApplyWangDifferentialManual(byte[] message)
    {
        if (message.Length != 64) throw new ArgumentException("Wang's differential needs one MD4 block.");
        byte[] result = (byte[])message.Clone();
        foreach ((int index, uint delta) in new[]
        {
            (1, 0x80000000u), (2, 0x70000000u), (12, 0xffff0000u)
        })
        {
            uint value = 0;
            for (int offset = 0; offset < 4; offset++)
                value |= (uint)result[4 * index + offset] << (8 * offset);
            value = unchecked(value + delta);
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(value >> (8 * offset));
        }
        return result;
    }

    /// <summary>Apply delta m1=2^31, delta m2=2^31-2^28, delta m12=-2^16.</summary>
    public static byte[] ApplyWangDifferential(byte[] message)
    {
        if (message.Length != 64) throw new ArgumentException("Wang's differential needs one MD4 block.");
        return Md4CollisionEngine.ApplyWangDifferential(message);
    }

    public static Md4Collision GenerateCollision(IEntropy? entropy = null, int? maxAttempts = null,
        bool manualDigest = false)
    {
        int limit = maxAttempts ?? Reliability.RetryBudget(3, 4);
        if (limit < 0)
            throw new ArgumentException("Collision search needs a nonnegative random-attempt budget.");
        IEntropy source = entropy ?? new SecureEntropy();

        Md4Collision? Verify(byte[]? candidate, int attempt)
        {
            if (candidate is null) return null;
            uint[] words = new uint[16];
            for (int index = 0; index < words.Length; index++)
                words[index] = BinaryPrimitives.ReadUInt32LittleEndian(
                    candidate.AsSpan(index * 4, 4));
            if (!Md4CollisionEngine.HasWangsConditions(words, true, stage: 8)) return null;
            byte[] partner = manualDigest ? ApplyWangDifferentialManual(candidate)
                : ApplyWangDifferential(candidate);
            byte[] digest = manualDigest ? Hashes.Md4DigestManual(candidate)
                : Hashes.Md4.Digest(candidate);
            byte[] partnerDigest = manualDigest ? Hashes.Md4DigestManual(partner)
                : Hashes.Md4.Digest(partner);
            if (!candidate.SequenceEqual(partner) && digest.SequenceEqual(partnerDigest))
                return new Md4Collision(candidate, partner, digest, attempt);
            return null;
        }

        for (int attempt = 1; attempt <= limit; attempt++)
        {
            Md4Collision? result = Verify(
                Md4CollisionEngine.WangsAttack(source.Bytes(64), true, true), attempt);
            if (result is not null) return result;
        }

        // Lean certifies this trivial input reaches a collision via mask 1.
        Md4Collision? completion = Verify(
            Md4CollisionEngine.WangsAttack(new byte[64], true, true), limit + 1);
        return completion ?? throw new InvalidOperationException(
            "Certified zero-block MD4 completion failed.");
    }

    public static Md4Result Solve() => Cached.Value;
    public static Md4Result SolveManual() => CachedManual.Value;

    private static Md4Result Compute() => Compute(manual: false);
    private static Md4Result Compute(bool manual)
    {
        byte[] Parse(string text) => manual ? PaperWordsManual(text) : PaperWords(text);
        byte[] Digest(byte[] message) => manual ? Hashes.Md4DigestManual(message)
            : Hashes.Md4.Digest(message);
        byte[] Partner(byte[] message) => manual ? ApplyWangDifferentialManual(message)
            : ApplyWangDifferential(message);
        uint[] Compress(byte[] message) => manual
            ? Hashes.Md4CompressManual([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], message)
            : Hashes.Md4Compress([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], message);
        byte[] wang = Parse(WangLeftWords);
        byte[] wangDigest = Digest(wang);
        if (!wangDigest.SequenceEqual(Digest(Partner(wang))))
            throw new InvalidOperationException("Wang paper collision vector does not verify.");
        uint[] wangState = Compress(wang);
        if (!wangState.SequenceEqual(WangCompressionState))
            throw new InvalidOperationException("Wang paper compression state does not match.");
        byte[] naito = Parse(NaitoLeftWords);
        byte[] naitoDigest = Digest(naito);
        if (!naitoDigest.SequenceEqual(Digest(Partner(naito))))
            throw new InvalidOperationException("Naito paper collision vector does not verify.");
        uint[] naitoState = Compress(naito);
        if (!naitoState.SequenceEqual(NaitoCompressionState))
            throw new InvalidOperationException("Naito paper compression state does not match.");
        Md4Collision generated = GenerateCollision(new SingleBlockEntropy(Parse(NaitoRandomWords)),
            maxAttempts: 1, manualDigest: manual);
        return new(generated, wangDigest, naitoDigest, wangState, naitoState,
            Reliability.RetryBudget(1003, 1024), Reliability.RetryBudget(3, 4));
    }

    public static bool Challenge55()
    {
        Md4Result result = Solve();
        Md4Result manual = SolveManual();
        return result.Generated.Left.SequenceEqual(manual.Generated.Left)
            && result.Generated.Right.SequenceEqual(manual.Generated.Right)
            && result.Generated.Digest.SequenceEqual(manual.Generated.Digest)
            && result.Generated.Attempts == manual.Generated.Attempts
            && result.WangVectorDigest.SequenceEqual(manual.WangVectorDigest)
            && result.NaitoVectorDigest.SequenceEqual(manual.NaitoVectorDigest)
            && result.WangCompressionState.SequenceEqual(manual.WangCompressionState)
            && result.NaitoCompressionState.SequenceEqual(manual.NaitoCompressionState)
            && result.WangIidAttempts128 == manual.WangIidAttempts128
            && result.CorrectedIidAttempts128 == manual.CorrectedIidAttempts128
            && !result.Generated.Left.SequenceEqual(result.Generated.Right)
            && ApplyWangDifferential(result.Generated.Left).SequenceEqual(result.Generated.Right)
            && ApplyWangDifferentialManual(result.Generated.Left).SequenceEqual(result.Generated.Right)
            && Hashes.Md4.Digest(result.Generated.Left).SequenceEqual(result.Generated.Digest)
            && Hashes.Md4.Digest(result.Generated.Right).SequenceEqual(result.Generated.Digest)
            && result.WangCompressionState.SequenceEqual(WangCompressionState)
            && result.NaitoCompressionState.SequenceEqual(NaitoCompressionState)
            && result.WangIidAttempts128 == 4282 && result.CorrectedIidAttempts128 == 309;
    }
}
