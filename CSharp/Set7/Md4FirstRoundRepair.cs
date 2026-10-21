namespace Cryptopals.Set7;

/// <summary>Rejoin the MD4 first-round register state after changing one message word.</summary>
internal static class Md4FirstRoundRepair
{
    private static readonly int[] Shifts = [3, 7, 11, 19];

    private static uint RotateLeft(uint value, int shift) =>
        (value << shift) | (value >> (32 - shift));

    private static uint RotateRight(uint value, int shift) =>
        (value >> shift) | (value << (32 - shift));

    private static uint Forward(uint a, uint b, uint c, uint d, uint word, int shift) =>
        RotateLeft(unchecked(a + ((b & c) | (~b & d)) + word), shift);

    private static uint Backward(uint a, uint b, uint c, uint d, uint output, int shift) =>
        unchecked(RotateRight(output, shift) - a - ((b & c) | (~b & d)));

    private static (uint A, uint B, uint C, uint D) Prefix(uint[] words, int steps)
    {
        (uint a, uint b, uint c, uint d) =
            (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
        for (int index = 0; index < steps; index++)
        {
            uint output = Forward(a, b, c, d, words[index], Shifts[index % 4]);
            (a, b, c, d) = (d, output, b, c);
        }
        return (a, b, c, d);
    }

    private static uint[] ReadWords(ReadOnlySpan<byte> block)
    {
        if (block.Length != 64) throw new ArgumentException("MD4 repair needs one 64-byte block.");
        uint[] original = new uint[16];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                original[index] |= (uint)block[4 * index + offset] << (8 * offset);
        return original;
    }

    public static uint[] FirstRoundOutputs(ReadOnlySpan<byte> block)
    {
        uint[] words = ReadWords(block);
        uint[] outputs = new uint[16];
        (uint a, uint b, uint c, uint d) =
            (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
        for (int index = 0; index < 16; index++)
        {
            uint output = Forward(a, b, c, d, words[index], Shifts[index % 4]);
            outputs[index] = output;
            (a, b, c, d) = (d, output, b, c);
        }
        return outputs;
    }

    public static byte[] RepairAfterWord(ReadOnlySpan<byte> block, int start, uint newWord)
    {
        if (start is < 0 or > 11)
            throw new ArgumentOutOfRangeException(nameof(start), "Four repair words must follow.");
        uint[] original = ReadWords(block);
        uint[] targets = FirstRoundOutputs(block);
        uint[] modified = (uint[])original.Clone();
        modified[start] = newWord;
        for (int index = start + 1; index < start + 5; index++)
        {
            (uint a, uint b, uint c, uint d) = Prefix(modified, index);
            modified[index] = Backward(a, b, c, d, targets[index], Shifts[index % 4]);
        }
        byte[] result = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        return result;
    }
    private static readonly int[] SecondShifts = [3, 5, 9, 13];

    private static (uint A, uint B, uint C, uint D) SecondPrefix(uint[] words, int steps)
    {
        (uint a, uint b, uint c, uint d) = Prefix(words, 16);
        for (int index = 0; index < steps; index++)
        {
            uint majority = (b & c) | (b & d) | (c & d);
            int wordIndex = 4 * (index % 4) + index / 4;
            uint output = RotateLeft(
                unchecked(a + majority + words[wordIndex] + 0x5a827999),
                SecondShifts[index % 4]);
            (a, b, c, d) = (d, output, b, c);
        }
        return (a, b, c, d);
    }

    public static uint[] FirstThreeSecondRoundOutputs(ReadOnlySpan<byte> block)
    {
        uint[] words = ReadWords(block);
        uint[] outputs = new uint[3];
        for (int index = 0; index < 3; index++)
            outputs[index] = SecondPrefix(words, index + 1).B;
        return outputs;
    }

    public static uint RoundTwoA5(ReadOnlySpan<byte> block) =>
        FirstThreeSecondRoundOutputs(block)[0];

    public static uint RoundTwoB5(ReadOnlySpan<byte> block) =>
        SecondPrefix(ReadWords(block), 4).B;

    /// <summary>Apply the guarded m10/m12/m14 correction for b5 bit 28 or 31.</summary>
    public static byte[] CorrectB5BitWithM10(ReadOnlySpan<byte> block, int outputBit)
    {
        if (outputBit is not (28 or 31))
            throw new ArgumentOutOfRangeException(nameof(outputBit));
        uint[] original = ReadWords(block);
        uint[] steps = FirstRoundOutputs(block);
        uint mask = 1u << (outputBit - 13);
        if ((steps[10] & mask) != 0 || ((steps[9] ^ steps[8]) & mask) != 0 ||
            (steps[11] & mask) == 0 || (steps[12] & mask) == 0)
            throw new ArgumentException(
                "The m10 correction requires the c3/d3/a3/b3/a4 guards.", nameof(block));
        uint[] modified = (uint[])original.Clone();
        modified[10] = unchecked(modified[10] + (1u << (outputBit - 24)));
        modified[12] = unchecked(modified[12] - mask);
        modified[14] = unchecked(modified[14] - mask);
        byte[] result = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        uint[] replay = FirstRoundOutputs(result);
        if (replay[10] != unchecked(steps[10] + mask) ||
            !replay.AsSpan(11).SequenceEqual(steps.AsSpan(11)))
            throw new InvalidOperationException("The m10 correction did not rejoin round one.");
        if (SecondPrefix(modified, 3) != SecondPrefix(original, 3))
            throw new InvalidOperationException("The m10 correction changed a5, d5, or c5.");
        if (((SecondPrefix(modified, 4).B ^ SecondPrefix(original, 4).B) & (1u << outputBit)) == 0)
            throw new InvalidOperationException("The m10 correction did not flip the target b5 bit.");
        return result;
    }

    public static byte[] CorrectB5HighBitWithM10(ReadOnlySpan<byte> block) =>
        CorrectB5BitWithM10(block, 31);

    /// <summary>Apply the checked production m11/m12/m15 correction for b5 bit 29.</summary>
    public static byte[] CorrectB5Bit29WithM11(ReadOnlySpan<byte> block)
    {
        uint[] original = ReadWords(block);
        uint[] steps = FirstRoundOutputs(block);
        const uint mask = 1u << 16;
        if ((steps[11] & mask) != 0 || (steps[12] & mask) != 0 ||
            (steps[13] & mask) == 0 || (steps[10] & mask) == 0 ||
            (steps[9] & mask) != 0)
            throw new ArgumentException(
                "The m11 correction requires the c3/d3/b3/a4/d4 guards.", nameof(block));
        uint[] modified = (uint[])original.Clone();
        modified[11] = unchecked(modified[11] + (1u << 29));
        modified[12] = unchecked(modified[12] - mask);
        modified[15] = unchecked(modified[15] - mask);
        byte[] result = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        uint[] replay = FirstRoundOutputs(result);
        if (replay[11] != unchecked(steps[11] + mask) ||
            !replay.AsSpan(12).SequenceEqual(steps.AsSpan(12)) ||
            SecondPrefix(modified, 3) != SecondPrefix(original, 3) ||
            ((SecondPrefix(modified, 4).B ^ SecondPrefix(original, 4).B) & (1u << 29)) == 0)
            throw new ArgumentException(
                "The m11 correction does not rejoin the protected MD4 trace.", nameof(block));
        return result;
    }

    public static uint RoundTwoA6(ReadOnlySpan<byte> block) =>
        SecondPrefix(ReadWords(block), 5).B;

    public static uint RoundTwoD6(ReadOnlySpan<byte> block) =>
        SecondPrefix(ReadWords(block), 6).B;

    public static uint RoundTwoC6(ReadOnlySpan<byte> block) =>
        SecondPrefix(ReadWords(block), 7).B;

    private static byte[] RepairSkippedWord(ReadOnlySpan<byte> block, int start, uint newWord)
    {
        if (start is not (1 or 5 or 9))
            throw new ArgumentOutOfRangeException(nameof(start));
        uint[] original = ReadWords(block);
        uint[] targets = FirstRoundOutputs(block);
        uint[] modified = (uint[])original.Clone();
        modified[start] = newWord;
        for (int index = start + 1; index <= start + 2; index++)
        {
            (uint a, uint b, uint c, uint d) = Prefix(modified, index);
            modified[index] = Backward(a, b, c, d, targets[index], Shifts[index % 4]);
        }
        if (Prefix(modified, start + 4).B != targets[start + 3])
            throw new ArgumentException(
                $"The m{start} correction changes the skipped output.", nameof(newWord));
        (uint beforeA, uint beforeB, uint beforeC, uint beforeD) =
            Prefix(modified, start + 4);
        modified[start + 4] = Backward(beforeA, beforeB, beforeC, beforeD,
            targets[start + 4], Shifts[(start + 4) % 4]);
        if (Prefix(modified, 16) != Prefix(original, 16))
            throw new InvalidOperationException("The skipped-word repair failed to rejoin round one.");
        int secondCount = start switch { 1 => 4, 5 => 5, _ => 6 };
        if (SecondPrefix(modified, secondCount) != SecondPrefix(original, secondCount))
            throw new InvalidOperationException(
                "The skipped-word repair changed the earlier round-two state.");
        byte[] result = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        return result;
    }

    /// <summary>Change m1 and repair m2/m3/m5 while checking the intervening a2.</summary>
    public static byte[] RepairM1ForA6(ReadOnlySpan<byte> block, uint newM1) =>
        RepairSkippedWord(block, 1, newM1);

    /// <summary>Change m5 and repair m6/m7/m9 while checking the intervening a3.</summary>
    public static byte[] RepairM5ForD6(ReadOnlySpan<byte> block, uint newM5) =>
        RepairSkippedWord(block, 5, newM5);

    /// <summary>Change m9 and repair m10/m11/m13 while checking a4.</summary>
    public static byte[] RepairM9ForC6(ReadOnlySpan<byte> block, uint newM9) =>
        RepairSkippedWord(block, 9, newM9);

    /// <summary>Invert a6 through m1, subject to the checked a2 condition.</summary>
    public static byte[] ForceA6(ReadOnlySpan<byte> block, uint target)
    {
        (uint a, uint b, uint c, uint d) = SecondPrefix(ReadWords(block), 4);
        uint majority = (b & c) | (b & d) | (c & d);
        uint newM1 = unchecked(RotateRight(target, 3) - a - majority - 0x5a827999);
        byte[] candidate = RepairM1ForA6(block, newM1);
        if (RoundTwoA6(candidate) != target)
            throw new InvalidOperationException("The repaired m1 did not reach the a6 target.");
        return candidate;
    }

    /// <summary>Invert d6 through m5, subject to the checked a3 condition.</summary>
    public static byte[] ForceD6(ReadOnlySpan<byte> block, uint target)
    {
        (uint a, uint b, uint c, uint d) = SecondPrefix(ReadWords(block), 5);
        uint majority = (b & c) | (b & d) | (c & d);
        uint newM5 = unchecked(RotateRight(target, 5) - a - majority - 0x5a827999);
        byte[] candidate = RepairM5ForD6(block, newM5);
        if (RoundTwoD6(candidate) != target)
            throw new InvalidOperationException("The repaired m5 did not reach the d6 target.");
        return candidate;
    }

    /// <summary>Invert c6 through m9, subject to the checked a4 condition.</summary>
    public static byte[] ForceC6(ReadOnlySpan<byte> block, uint target)
    {
        (uint a, uint b, uint c, uint d) = SecondPrefix(ReadWords(block), 6);
        uint majority = (b & c) | (b & d) | (c & d);
        uint newM9 = unchecked(RotateRight(target, 9) - a - majority - 0x5a827999);
        byte[] candidate = RepairM9ForC6(block, newM9);
        if (RoundTwoC6(candidate) != target)
            throw new InvalidOperationException("The repaired m9 did not reach the c6 target.");
        return candidate;
    }

    /// <summary>Apply Naito's signed m1 update; the b1 bit shields a2.</summary>
    public static byte[] NaitoA6BitCorrection(ReadOnlySpan<byte> block, int outputBit)
    {
        if (outputBit is not (28 or 29 or 31))
            throw new ArgumentOutOfRangeException(nameof(outputBit));
        uint[] words = ReadWords(block);
        uint[] first = FirstRoundOutputs(block);
        uint d1Mask = 1u << ((outputBit + 4) % 32);
        if ((first[3] & d1Mask) == 0)
            throw new ArgumentException("The b1 bit condition does not protect a2.", nameof(block));
        uint delta = 1u << (outputBit - 3);
        uint newM1 = (first[1] & d1Mask) != 0
            ? unchecked(words[1] - delta) : unchecked(words[1] + delta);
        return RepairM1ForA6(block, newM1);
    }

    /// <summary>Naito's signed m5 ±2^23 update, protected by b2 bit 30.</summary>
    public static byte[] NaitoD6BitCorrection(ReadOnlySpan<byte> block)
    {
        uint[] words = ReadWords(block);
        uint[] first = FirstRoundOutputs(block);
        if ((first[7] & (1u << 30)) == 0)
            throw new ArgumentException("The b2 bit condition does not protect a3.", nameof(block));
        uint delta = 1u << 23;
        uint newM5 = (first[5] & (1u << 30)) != 0
            ? unchecked(words[5] - delta) : unchecked(words[5] + delta);
        return RepairM5ForD6(block, newM5);
    }

    /// <summary>Naito's signed m9 update for c6 bits 28/29, with b3 shielding.</summary>
    public static byte[] NaitoC6BitCorrection(ReadOnlySpan<byte> block, int outputBit)
    {
        if (outputBit is not (28 or 29))
            throw new ArgumentOutOfRangeException(nameof(outputBit));
        uint[] words = ReadWords(block);
        uint[] first = FirstRoundOutputs(block);
        int d3Bit = outputBit - 2;
        if ((first[11] & (1u << d3Bit)) == 0)
            throw new ArgumentException("The b3 bit condition does not protect a4.", nameof(block));
        uint delta = 1u << (outputBit - 9);
        uint newM9 = (first[9] & (1u << d3Bit)) != 0
            ? unchecked(words[9] - delta) : unchecked(words[9] + delta);
        return RepairM9ForC6(block, newM9);
    }

    /// <summary>The separate m6/m9/m10 internal collision for c6 bit 32.</summary>
    public static byte[] NaitoC6Bit32Correction(ReadOnlySpan<byte> block)
    {
        uint[] original = ReadWords(block);
        uint[] first = FirstRoundOutputs(block);
        const uint bit = 1u << 22;
        if (((first[6] | first[7] | first[8]) & bit) != 0)
            throw new ArgumentException(
                "The c2/b2/a3 bit-22 protection conditions are absent.", nameof(block));
        if ((first[5] & bit) != (first[4] & bit))
            throw new ArgumentException(
                "The d2/a2 bit-22 equality condition is absent.", nameof(block));
        (uint A, uint B, uint C, uint D) beforeD6 = SecondPrefix(original, 6);
        if (((SecondPrefix(original, 7).B ^ beforeD6.B) & (1u << 31)) != 0)
            throw new ArgumentException("The c6 bit-32 condition already holds.", nameof(block));
        uint[] modified = (uint[])original.Clone();
        modified[6] = unchecked(modified[6] + (1u << 11));
        modified[9] = unchecked(modified[9] - bit);
        modified[10] = unchecked(modified[10] - bit);
        byte[] result = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        uint[] afterFirst = FirstRoundOutputs(result);
        if ((afterFirst[6] ^ first[6]) != bit)
            throw new InvalidOperationException("The m6 update did not toggle c2 bit 22.");
        for (int step = 7; step < 16; step++)
            if (afterFirst[step] != first[step])
                throw new InvalidOperationException(
                    "The c6 bit-32 compensation did not rejoin round one.");
        if (SecondPrefix(modified, 6) != beforeD6)
            throw new InvalidOperationException(
                "The c6 bit-32 correction changed the prior second round.");
        if (((SecondPrefix(modified, 7).B ^ beforeD6.B) & (1u << 31)) == 0)
            throw new InvalidOperationException(
                "The c6 bit-32 update did not flip the required bit.");
        return result;
    }

    /// <summary>Guarded m14 correction for c5's paper bit 29.</summary>
    public static byte[] NaitoC5Bit29Correction(ReadOnlySpan<byte> block)
    {
        uint[] original = ReadWords(block);
        uint[] first = FirstRoundOutputs(block);
        const uint bit = 1u << 19;
        const uint target = 1u << 28;
        if ((first[14] & bit) != 0)
            throw new ArgumentException("The c4 bit-19 zero guard is absent.", nameof(block));
        if ((first[13] & bit) != (first[12] & bit))
            throw new ArgumentException("The d4/a4 bit-19 equality guard is absent.", nameof(block));
        if ((first[15] & bit) != (first[13] & bit))
            throw new ArgumentException("The b4/d4 bit-19 equality guard is absent.", nameof(block));
        uint beforeA5 = SecondPrefix(original, 1).B;
        uint beforeD5 = SecondPrefix(original, 2).B;
        uint beforeC5 = SecondPrefix(original, 3).B;
        if ((beforeA5 & bit) != (first[15] & bit))
            throw new ArgumentException("The a5/b4 bit-19 equality guard is absent.", nameof(block));
        if (((beforeC5 ^ beforeD5) & target) == 0)
            throw new ArgumentException("The c5 bit-29 condition already holds.", nameof(block));
        uint[] modified = (uint[])original.Clone();
        modified[14] = unchecked(modified[14] + (1u << 8));
        byte[] result = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        uint[] afterFirst = FirstRoundOutputs(result);
        for (int step = 0; step < 14; step++)
            if (afterFirst[step] != first[step])
                throw new InvalidOperationException("The c5 correction changed an earlier step.");
        if ((afterFirst[14] ^ first[14]) != bit || afterFirst[15] != first[15])
            throw new InvalidOperationException("The c5 bit-29 correction violated round one.");
        uint afterA5 = SecondPrefix(modified, 1).B;
        uint afterD5 = SecondPrefix(modified, 2).B;
        uint afterC5 = SecondPrefix(modified, 3).B;
        if (afterA5 != beforeA5 || afterD5 != beforeD5)
            throw new InvalidOperationException("The c5 bit-29 correction changed a5 or d5.");
        if (((afterC5 ^ beforeC5) & target) == 0 || ((afterC5 ^ beforeD5) & target) != 0)
            throw new InvalidOperationException("The c5 bit-29 correction missed the target.");
        return result;
    }

    /// <summary>Signed m8 edit and four-word repair for c5 bit 29 or 30.</summary>
    public static byte[] CorrectC5BitWithM8(ReadOnlySpan<byte> block, int outputBit)
    {
        if (outputBit is not (29 or 30))
            throw new ArgumentOutOfRangeException(nameof(outputBit),
                "The signed m8 route corrects only c5 bits 29 and 30.");
        uint[] original = ReadWords(block);
        uint[] first = FirstRoundOutputs(block);
        uint[] before = FirstThreeSecondRoundOutputs(block);
        uint target = 1u << outputBit;
        if (outputBit == 29 && ((before[2] ^ before[1]) & target) == 0)
            throw new ArgumentException("The c5 bit-29 relation already holds.", nameof(block));
        if (outputBit == 30 && (before[2] & target) != 0)
            throw new ArgumentException("The c5 bit-30 condition already holds.", nameof(block));
        uint delta = 1u << (outputBit - 9);
        uint changedM8 = (first[8] & (1u << (outputBit - 6))) != 0
            ? unchecked(original[8] - delta) : unchecked(original[8] + delta);
        byte[] corrected = RepairAfterWord(block, 8, changedM8);
        uint[] afterFirst = FirstRoundOutputs(corrected);
        for (int step = 0; step < 8; step++)
            if (afterFirst[step] != first[step])
                throw new InvalidOperationException("The signed m8 repair changed an earlier step.");
        if ((afterFirst[8] ^ first[8]) != (1u << (outputBit - 6)))
            throw new InvalidOperationException("The signed m8 repair changed extra a3 bits.");
        for (int step = 9; step < 16; step++)
            if (afterFirst[step] != first[step])
                throw new InvalidOperationException("The signed m8 repair did not restore round one.");
        uint[] after = FirstThreeSecondRoundOutputs(corrected);
        if (after[0] != before[0] || after[1] != before[1])
            throw new InvalidOperationException("The signed m8 repair changed a5 or d5.");
        if (((after[2] ^ before[2]) & target) == 0 ||
            (outputBit == 29 && ((after[2] ^ after[1]) & target) != 0) ||
            (outputBit == 30 && (after[2] & target) == 0))
            throw new InvalidOperationException("The signed m8 repair missed the c5 target.");
        return corrected;
    }

    /// <summary>Signed m1/m4/m5 cancellation for zero-based d5 bit 18.</summary>
    public static byte[] CorrectD5Bit18WithM1(ReadOnlySpan<byte> block)
    {
        uint[] original = ReadWords(block);
        uint[] first = FirstRoundOutputs(block);
        uint[] before = FirstThreeSecondRoundOutputs(block);
        const uint mask = 1u << 13;
        const uint target = 1u << 18;
        if ((first[0] & mask) != (0xefcdab89u & mask))
            throw new ArgumentException("The a1/b0 selector guard is absent.", nameof(block));
        if ((first[2] & mask) != 0 || (first[3] & mask) != 0)
            throw new ArgumentException("The c1/b1 zero guards are absent.", nameof(block));
        if (((before[1] ^ before[0]) & target) == 0)
            throw new ArgumentException("The d5 target relation already holds.", nameof(block));
        int direction = (first[1] & mask) == 0 ? 1 : -1;
        uint[] modified = (uint[])original.Clone();
        modified[1] = unchecked(modified[1] + (uint)(direction * (1 << 6)));
        modified[4] = unchecked(modified[4] - (uint)(direction * (1 << 13)));
        modified[5] = unchecked(modified[5] - (uint)(direction * (1 << 13)));
        byte[] corrected = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                corrected[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        uint[] afterFirst = FirstRoundOutputs(corrected);
        for (int step = 0; step < 16; step++)
            if (step != 1 && afterFirst[step] != first[step])
                throw new InvalidOperationException(
                    "The signed d5 correction did not rejoin round one.");
        if ((afterFirst[1] ^ first[1]) != mask)
            throw new InvalidOperationException("The signed m1 edit changed extra d1 bits.");
        uint[] after = FirstThreeSecondRoundOutputs(corrected);
        if (after[0] != before[0])
            throw new InvalidOperationException("The signed d5 correction changed a5.");
        if (((after[1] ^ before[1]) & target) == 0 ||
            ((after[1] ^ after[0]) & target) != 0)
            throw new InvalidOperationException("The signed d5 correction missed its target.");
        return corrected;
    }

    /// <summary>Guarded m5/m8/m9 cancellation with an inverse m6 repair.</summary>
    public static byte[] CorrectC5BitWithM5(ReadOnlySpan<byte> block, int outputBit)
    {
        if (outputBit is not (25 or 26))
            throw new ArgumentOutOfRangeException(nameof(outputBit),
                "The m5 route corrects only c5 bits 25 and 26.");
        uint[] original = ReadWords(block);
        uint[] first = FirstRoundOutputs(block);
        uint[] before = FirstThreeSecondRoundOutputs(block);
        uint bit = 1u << (outputBit - 9);
        uint target = 1u << outputBit;
        if ((first[5] & bit) != 0)
            throw new ArgumentException("The d2 zero guard is absent.", nameof(block));
        if ((first[6] & bit) != 0)
            throw new ArgumentException("The c2 zero guard is absent.", nameof(block));
        if ((first[7] & bit) != 0)
            throw new ArgumentException("The b2 zero guard is absent.", nameof(block));
        if (((before[2] ^ before[1]) & target) == 0)
            throw new ArgumentException("The c5 target relation already holds.", nameof(block));
        uint[] modified = (uint[])original.Clone();
        modified[5] = unchecked(modified[5] + (1u << (outputBit - 16)));
        uint changedD2 = Forward(first[1], first[4], first[3], first[2], modified[5], 7);
        modified[6] = Backward(first[2], changedD2, first[4], first[3], first[6], 11);
        modified[8] = unchecked(modified[8] - bit);
        modified[9] = unchecked(modified[9] - bit);
        byte[] corrected = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                corrected[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        uint[] afterFirst = FirstRoundOutputs(corrected);
        for (int step = 0; step < 16; step++)
            if (step != 5 && afterFirst[step] != first[step])
                throw new InvalidOperationException(
                    "The m5/m6/m8/m9 correction did not rejoin round one.");
        if ((afterFirst[5] ^ first[5]) != bit)
            throw new InvalidOperationException("The m5 update changed extra d2 bits.");
        uint[] after = FirstThreeSecondRoundOutputs(corrected);
        if (after[0] != before[0] || after[1] != before[1])
            throw new InvalidOperationException("The m5/m6/m8/m9 correction changed a5 or d5.");
        if (((after[2] ^ before[2]) & target) == 0 ||
            ((after[2] ^ after[1]) & target) != 0)
            throw new InvalidOperationException("The m5/m6/m8/m9 correction missed c5.");
        return corrected;
    }

    /// <summary>Table 3 m14 carry correction for c5's high bit.</summary>
    public static byte[] NaitoC5Bit32Correction(ReadOnlySpan<byte> block)
    {
        uint[] original = ReadWords(block);
        uint[] first = FirstRoundOutputs(block);
        const uint bit = 1u << 21;
        const uint high = 1u << 31;
        if ((first[14] & bit) != 0)
            throw new ArgumentException("The c4 bit-21 zero guard is absent.", nameof(block));
        if ((first[13] & bit) != (first[12] & bit))
            throw new ArgumentException("The d4/a4 bit-21 equality guard is absent.", nameof(block));
        if ((first[15] & bit) != (first[13] & bit))
            throw new ArgumentException("The b4/d4 bit-21 equality guard is absent.", nameof(block));
        uint beforeA5 = SecondPrefix(original, 1).B;
        uint beforeD5 = SecondPrefix(original, 2).B;
        uint beforeC5 = SecondPrefix(original, 3).B;
        if ((beforeA5 & bit) != (first[15] & bit))
            throw new ArgumentException("The a5/b4 bit-21 equality guard is absent.", nameof(block));
        if ((beforeC5 & (1u << 30)) == 0)
            throw new ArgumentException("The c5 bit-30 carry guard is absent.", nameof(block));
        if (((beforeC5 ^ beforeD5) & high) == 0)
            throw new ArgumentException("The c5 bit-32 condition already holds.", nameof(block));
        uint[] modified = (uint[])original.Clone();
        modified[14] = unchecked(modified[14] + (1u << 10));
        byte[] result = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        uint[] afterFirst = FirstRoundOutputs(result);
        for (int step = 0; step < 14; step++)
            if (afterFirst[step] != first[step])
                throw new InvalidOperationException("The c5 correction changed an earlier step.");
        if ((afterFirst[14] ^ first[14]) != bit || afterFirst[15] != first[15])
            throw new InvalidOperationException("The c5 correction violated its first-round guards.");
        uint afterA5 = SecondPrefix(modified, 1).B;
        uint afterD5 = SecondPrefix(modified, 2).B;
        uint afterC5 = SecondPrefix(modified, 3).B;
        if (afterA5 != beforeA5 || afterD5 != beforeD5)
            throw new InvalidOperationException("The c5 correction changed a5 or d5.");
        if (((afterC5 ^ beforeC5) & high) == 0 || ((afterC5 ^ beforeD5) & high) != 0)
            throw new InvalidOperationException("The c5 correction did not reach the target high bit.");
        return result;
    }

    public static byte[] ForceSecondRoundStep(ReadOnlySpan<byte> block, int step, uint target)
    {
        if (step is < 0 or > 2)
            throw new ArgumentOutOfRangeException(nameof(step),
                "Four-word repair supports a5, d5, and c5.");
        uint[] words = ReadWords(block);
        (uint a, uint b, uint c, uint d) = SecondPrefix(words, step);
        uint majority = (b & c) | (b & d) | (c & d);
        int shift = SecondShifts[step];
        uint newWord = unchecked(RotateRight(target, shift) - a - majority - 0x5a827999);
        return RepairAfterWord(block, 4 * step, newWord);
    }

    public static byte[] ForceA5(ReadOnlySpan<byte> block, uint target) =>
        ForceSecondRoundStep(block, 0, target);

    public static byte[] ForceD5(ReadOnlySpan<byte> block, uint target) =>
        ForceSecondRoundStep(block, 1, target);

    public static byte[] ForceC5(ReadOnlySpan<byte> block, uint target) =>
        ForceSecondRoundStep(block, 2, target);

    public static byte[] ForceFirstThree(ReadOnlySpan<byte> block,
        uint wantedA5, uint wantedD5, uint wantedC5) =>
        ForceC5(ForceD5(ForceA5(block, wantedA5), wantedD5), wantedC5);

    /// <summary>Invert m11 to change selected b3 bits, then repair b4 through m15.</summary>
    public static byte[] NaitoMaskedB3Candidate(ReadOnlySpan<byte> block, uint mask)
    {
        uint[] original = ReadWords(block);
        uint[] targets = FirstRoundOutputs(block);
        uint[] modified = (uint[])original.Clone();
        (uint a, uint b, uint c, uint d) = Prefix(original, 11);
        modified[11] = Backward(a, b, c, d, targets[11] ^ mask, 19);
        for (int index = 11; index < 15; index++)
        {
            uint wanted = index == 11 ? targets[11] ^ mask : targets[index];
            if (Prefix(modified, index + 1).B != wanted)
                throw new ArgumentException("The mask changes a4, d4 or c4.", nameof(mask));
        }
        (a, b, c, d) = Prefix(modified, 15);
        modified[15] = Backward(a, b, c, d, targets[15], 19);
        if (Prefix(modified, 16) != Prefix(original, 16))
            throw new InvalidOperationException("Naito m15 repair did not restore round one.");
        byte[] result = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        return result;
    }

    /// <summary>Naito's incremental per-bit m11 changes with the same m15 repair.</summary>
    public static byte[] NaitoIncrementalB3Candidate(ReadOnlySpan<byte> block, uint mask)
    {
        uint[] original = ReadWords(block);
        uint[] targets = FirstRoundOutputs(block);
        uint[] modified = (uint[])original.Clone();
        (uint a, uint b, uint c, uint d) = Prefix(original, 11);
        uint b3 = targets[11];
        for (int inputBit = 0; inputBit < 32; inputBit++)
        {
            int outputBit = (19 + inputBit) % 32;
            uint outputMask = 1u << outputBit;
            if ((mask & outputMask) == 0) continue;
            uint delta = 1u << inputBit;
            modified[11] = (b3 & outputMask) != 0
                ? unchecked(modified[11] - delta)
                : unchecked(modified[11] + delta);
            b3 = Forward(a, b, c, d, modified[11], 19);
        }
        if (b3 != (targets[11] ^ mask))
            throw new InvalidOperationException("Incremental m11 changes missed the b3 mask.");
        for (int index = 12; index < 15; index++)
            if (Prefix(modified, index + 1).B != targets[index])
                throw new ArgumentException("The mask changes a4, d4 or c4.", nameof(mask));
        (a, b, c, d) = Prefix(modified, 15);
        modified[15] = Backward(a, b, c, d, targets[15], 19);
        if (Prefix(modified, 16) != Prefix(original, 16))
            throw new InvalidOperationException("Incremental m15 repair did not restore round one.");
        byte[] result = new byte[64];
        for (int index = 0; index < 16; index++)
            for (int offset = 0; offset < 4; offset++)
                result[4 * index + offset] = (byte)(modified[index] >> (8 * offset));
        return result;
    }
}
