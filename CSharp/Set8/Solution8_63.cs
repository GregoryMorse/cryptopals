namespace Cryptopals.Set8;

internal sealed class NonceReuseVictim(byte[] key, byte[] nonce)
{
    private readonly byte[] _key = key.ToArray();
    private readonly byte[] _nonce = nonce.ToArray();

    public GcmPacket Capture(byte[] plaintext, byte[] aad) =>
        ManualGcm.Encrypt(_key, _nonce.ToArray(), plaintext, aad.ToArray(), manual: true);

    public bool Accepts(GcmPacket packet) => ManualGcm.Authenticate(_key, packet, manual: true);
}

internal sealed record NonceReuseAttackResult(
    UInt128 RecoveredKey,
    UInt128[] Candidates,
    GcmPacket Source,
    GcmPacket Forged);

internal sealed record NonceReuseResult(
    UInt128 RecoveredKey,
    UInt128 ActualKey,
    UInt128[] Candidates,
    GcmPacket Source,
    GcmPacket Forged);

internal static class Solution8_63
{
    internal static readonly byte[] Key = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
    internal static readonly byte[] Nonce = Convert.FromHexString("51753c6580c2726f20718414");

    private static IEnumerable<byte[]> Blocks(byte[] data)
    {
        for (int offset = 0; offset < data.Length; offset += 16)
        {
            byte[] block = new byte[16];
            int count = Math.Min(16, data.Length - offset);
            for (int index = 0; index < count; index++)
                block[index] = data[offset + index];
            yield return block;
        }
    }

    private static IEnumerable<byte[]> BlocksReference(byte[] data)
    {
        for (int offset = 0; offset < data.Length; offset += 16)
        {
            byte[] block = new byte[16];
            Array.Copy(data, offset, block, 0, Math.Min(16, data.Length - offset));
            yield return block;
        }
    }

    private static byte[][] Input(GcmPacket packet, bool manualControls)
    {
        if (manualControls)
        {
            int count = (packet.Aad.Length + 15) / 16 +
                (packet.Ciphertext.Length + 15) / 16 + 1;
            byte[][] result = new byte[count][];
            int index = 0;
            foreach (byte[] block in Blocks(packet.Aad))
                result[index++] = block;
            foreach (byte[] block in Blocks(packet.Ciphertext))
                result[index++] = block;
            result[index] = ManualGcm.LengthBlockManual(
                packet.Aad.LongLength, packet.Ciphertext.LongLength);
            return result;
        }
        return [.. BlocksReference(packet.Aad), .. BlocksReference(packet.Ciphertext),
            ManualGcm.LengthBlock(packet.Aad.LongLength, packet.Ciphertext.LongLength)];
    }

    private static bool EqualBytes(byte[] left, byte[] right)
    {
        if (left.Length != right.Length)
            return false;
        for (int index = 0; index < left.Length; index++)
            if (left[index] != right[index])
                return false;
        return true;
    }

    private static UInt128[] Equation(GcmPacket left, GcmPacket right,
        bool manualControls = true)
    {
        if (!EqualBytes(left.Nonce, right.Nonce) || left.Tag.Length != 16 || right.Tag.Length != 16)
            throw new ArgumentException("Need two full-tag packets under the same nonce.");
        byte[][] leftBlocks = Input(left, manualControls);
        byte[][] rightBlocks = Input(right, manualControls);
        if (leftBlocks.Length != rightBlocks.Length)
            throw new ArgumentException("This direct polynomial aligns equal block counts.");
        UInt128[] coefficients = new UInt128[leftBlocks.Length + 1];
        coefficients[0] = Gf128.FromBlock(left.Tag) ^ Gf128.FromBlock(right.Tag);
        for (int index = 0; index < leftBlocks.Length; index++)
            coefficients[leftBlocks.Length - index] ^=
                Gf128.FromBlock(leftBlocks[index]) ^ Gf128.FromBlock(rightBlocks[index]);
        return Gf128.Polynomial(coefficients);
    }

    public static UInt128 RecoverOneBlockKey(GcmPacket left, GcmPacket right)
    {
        if (!EqualBytes(left.Nonce, right.Nonce) || !EqualBytes(left.Aad, right.Aad) ||
            left.Ciphertext.Length != 16 || right.Ciphertext.Length != 16 ||
            left.Tag.Length != 16 || right.Tag.Length != 16)
            throw new ArgumentException("Need equal-AAD, one-block, full-tag packets under one nonce.");
        UInt128 difference = Gf128.FromBlock(left.Ciphertext) ^ Gf128.FromBlock(right.Ciphertext);
        if (difference == 0)
            throw new ArgumentException("Ciphertext blocks must differ.");
        UInt128 tagDifference = Gf128.FromBlock(left.Tag) ^ Gf128.FromBlock(right.Tag);
        return Gf128.SquareRoot(Gf128.Multiply(tagDifference, Gf128.Inverse(difference)));
    }

    private static (GcmPacket First, GcmPacket Second) ChosenOneBlockPackets(
        NonceReuseVictim victim)
    {
        byte[] aad = System.Text.Encoding.ASCII.GetBytes("lesson=63");
        byte[] changed = new byte[16];
        changed[0] = 0x80;
        return (
            victim.Capture(new byte[16], aad),
            victim.Capture(changed, aad));
    }

    public static NonceReuseAttackResult Attack(NonceReuseVictim victim, bool manualControls = true)
    {
        byte[][] messages =
        [
            System.Text.Encoding.ASCII.GetBytes("The first chosen plaintext spans exactly forty-eight bytes!!")[..48],
            System.Text.Encoding.ASCII.GetBytes("A different chosen plaintext also spans forty-eight bytes!")[..48],
            System.Text.Encoding.ASCII.GetBytes("Third transcript independently checks every candidate root.")[..48]
        ];
        byte[] aad = System.Text.Encoding.ASCII.GetBytes("lesson=63");
        GcmPacket[] packets;
        if (manualControls)
        {
            packets = new GcmPacket[messages.Length];
            for (int index = 0; index < messages.Length; index++)
                packets[index] = victim.Capture(messages[index], aad);
        }
        else
            packets = messages.Select(message => victim.Capture(message, aad)).ToArray();
        UInt128[] candidates = Gf128.LinearRoots(
            Equation(packets[0], packets[1], manualControls),
            manualSort: manualControls);
        UInt128[] matching;
        if (manualControls)
        {
            List<UInt128> compatible = [];
            foreach (UInt128 candidate in candidates)
            {
                bool initialized = false, consistent = true;
                UInt128 firstMask = 0;
                foreach (GcmPacket packet in packets)
                {
                    UInt128 currentMask = Gf128.FromBlock(packet.Tag) ^
                        ManualGcm.GHash(candidate, packet.Aad, packet.Ciphertext,
                            manualControls: true);
                    if (!initialized)
                    {
                        firstMask = currentMask;
                        initialized = true;
                    }
                    else if (currentMask != firstMask)
                    {
                        consistent = false;
                        break;
                    }
                }
                if (consistent && initialized)
                    compatible.Add(candidate);
            }
            matching = new UInt128[compatible.Count];
            for (int index = 0; index < matching.Length; index++)
                matching[index] = compatible[index];
        }
        else
            matching = candidates
                .Where(candidate => packets
                    .Select(packet => Gf128.FromBlock(packet.Tag) ^
                        ManualGcm.GHash(candidate, packet.Aad, packet.Ciphertext,
                            manualControls: false))
                    .Distinct().Count() == 1)
                .Distinct()
                .ToArray();
        (GcmPacket first, GcmPacket second) = ChosenOneBlockPackets(victim);
        UInt128 recovered = RecoverOneBlockKey(first, second);
        bool found = false;
        if (manualControls)
        {
            foreach (UInt128 candidate in matching)
                if (candidate == recovered)
                {
                    found = true;
                    break;
                }
        }
        else
            found = matching.Contains(recovered);
        if (!found)
            throw new InvalidOperationException("The chosen one-block key is not transcript-consistent.");
        UInt128 mask = Gf128.FromBlock(packets[0].Tag) ^
            ManualGcm.GHash(recovered, packets[0].Aad, packets[0].Ciphertext);
        byte[] ciphertext;
        if (manualControls)
        {
            ciphertext = new byte[packets[0].Ciphertext.Length];
            for (int index = 0; index < ciphertext.Length; index++)
                ciphertext[index] = packets[0].Ciphertext[index];
        }
        else
            ciphertext = packets[0].Ciphertext.ToArray();
        ciphertext[0] ^= 0x80;
        byte[] tag = Gf128.ToBlock(mask ^ ManualGcm.GHash(recovered, packets[0].Aad, ciphertext));
        return new(recovered, candidates, packets[0],
            new(packets[0].Nonce, ciphertext, packets[0].Aad, tag));
    }

    public static NonceReuseResult Solve()
    {
        NonceReuseAttackResult attempt = Attack(new NonceReuseVictim(Key, Nonce));
        return new(attempt.RecoveredKey, ManualGcm.AuthenticationKey(Key, manual: true),
            attempt.Candidates, attempt.Source, attempt.Forged);
    }

    private static bool GcmRoutesAgree()
    {
        byte[] aad = System.Text.Encoding.ASCII.GetBytes("lesson=63");
        foreach (int length in new[] { 0, 1, 15, 16, 17, 48 })
        foreach (int tagBits in new[] { 32, 128 })
        {
            byte[] plaintext = Enumerable.Range(0, length).Select(value => (byte)value).ToArray();
            GcmPacket reference = ManualGcm.Encrypt(Key, Nonce, plaintext, aad, tagBits);
            GcmPacket handwritten = ManualGcm.Encrypt(Key, Nonce, plaintext, aad,
                tagBits, manual: true);
            UInt128 h = ManualGcm.AuthenticationKey(Key, manual: true);
            if (!reference.Ciphertext.SequenceEqual(handwritten.Ciphertext) ||
                !reference.Tag.SequenceEqual(handwritten.Tag) ||
                !ManualGcm.LengthBlockManual(aad.LongLength, plaintext.LongLength)
                    .SequenceEqual(ManualGcm.LengthBlock(aad.LongLength, plaintext.LongLength)) ||
                ManualGcm.GHash(h, aad, handwritten.Ciphertext) !=
                    ManualGcm.GHash(h, aad, handwritten.Ciphertext,
                        manualControls: false) ||
                !ManualGcm.Authenticate(Key, handwritten) ||
                !ManualGcm.Authenticate(Key, handwritten, manual: true))
                return false;
            byte[] alteredTag = handwritten.Tag.ToArray();
            alteredTag[0] ^= 1;
            if (ManualGcm.Authenticate(Key, handwritten with { Tag = alteredTag }, manual: true))
                return false;
        }
        return true;
    }

    public static bool Challenge63()
    {
        NonceReuseResult result = Solve();
        NonceReuseAttackResult reference = Attack(
            new NonceReuseVictim(Key, Nonce), manualControls: false);
        NonceReuseVictim victim = new(Key, Nonce);
        (GcmPacket first, GcmPacket second) = ChosenOneBlockPackets(victim);
        byte[] aad = System.Text.Encoding.ASCII.GetBytes("lesson=63");
        return result.RecoveredKey == result.ActualKey &&
            result.RecoveredKey == reference.RecoveredKey &&
            result.Candidates.SequenceEqual(reference.Candidates) &&
            result.Source.Ciphertext.SequenceEqual(reference.Source.Ciphertext) &&
            result.Forged.Ciphertext.SequenceEqual(reference.Forged.Ciphertext) &&
            result.Forged.Tag.SequenceEqual(reference.Forged.Tag) &&
            result.Candidates.Contains(result.RecoveredKey) &&
            !result.Source.Ciphertext.SequenceEqual(result.Forged.Ciphertext) &&
            victim.Accepts(result.Source) &&
            victim.Accepts(result.Forged) &&
            ManualGcm.AuthenticationKey(Key) == result.ActualKey &&
            GcmRoutesAgree() &&
            first.Ciphertext.SequenceEqual(ManualGcm.Encrypt(Key, Nonce, new byte[16], aad).Ciphertext) &&
            RecoverOneBlockKey(first, second) == result.ActualKey;
    }
}
