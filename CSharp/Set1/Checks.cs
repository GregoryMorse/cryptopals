using System.Numerics;
using System.Text;

namespace Cryptopals.Set1;

internal static class Set1Checks
{
    public static void Run()
    {
        Check1_1();
        Check1_2();
        Check1_3();
        Check1_4();
        Check1_5();
        Check1_6();
        Check1_7();
        Check1_8();
        Console.WriteLine("Set 1: all eight vectors, exhaustive XOR keys, bit distances, raw AES and ECB checks passed.");
    }

    private static void Check1_1()
    {
        Check(Solution1_1.Challenge1(), "Challenge 1 vector");
        (string Raw, string Encoded)[] vectors =
        [
            ("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")
        ];
        foreach (var (raw, encoded) in vectors)
        {
            byte[] data = Encoding.ASCII.GetBytes(raw);
            Check(Solution1_1.EncodeBase64(data) == encoded, $"RFC 4648: {raw}");
            Check(Solution1_1.DecodeBase64Manual(encoded).SequenceEqual(data),
                $"Manual Base64 decode: {raw}");
            Check(Solution1_1.HexToBase64(Convert.ToHexString(data)) == encoded, raw);
            Check(Solution1_1.DecodeHexManual(Convert.ToHexString(data)).SequenceEqual(data),
                $"Manual hex decode: {raw}");
            Check(Solution1_1.HexToBase64Manual(Convert.ToHexString(data)) == encoded,
                $"Manual complete route: {raw}");
        }
        var random = new Random(1);
        for (int length = 0; length <= 513; length++)
        {
            byte[] data = new byte[length];
            random.NextBytes(data);
            string expected = Convert.ToBase64String(data);
            Check(Solution1_1.EncodeBase64(data) == expected, $"Binary length {length}");
            Check(Solution1_1.DecodeBase64Manual(expected).SequenceEqual(data),
                $"Manual Base64 decode length {length}");
            Check(Solution1_1.HexToBase64(Convert.ToHexString(data).ToLowerInvariant())
                == expected, $"Hex length {length}");
            Check(Solution1_1.DecodeHexManual(Convert.ToHexString(data)).SequenceEqual(data),
                $"Manual hex length {length}");
            Check(Solution1_1.HexToBase64Manual(Convert.ToHexString(data).ToLowerInvariant())
                == expected, $"Manual route length {length}");
        }
        byte[] allBytes = Enumerable.Range(0, 256).Select(value => (byte)value).ToArray();
        Check(Solution1_1.EncodeBase64(allBytes) == Convert.ToBase64String(allBytes),
            "All byte values");
        Check(Solution1_1.HexToBase64Manual(Convert.ToHexString(allBytes)) ==
            Convert.ToBase64String(allBytes), "All byte values via manual route");
        foreach (string malformed in new[] { "0", "gg", "0x49", "49 27", "４９", "\n" })
        {
            Reject<FormatException>(() => Solution1_1.HexToBase64(malformed));
            Reject<FormatException>(() => Solution1_1.HexToBase64Manual(malformed));
        }
        foreach (string malformed in new[] { "Z", "Zg=", "=g==", "Z===", "Zh==",
            "Zm9=", "Zg==Zg==", "Zm9v=", "Zm9?", "Zm9v\n" })
            Reject<FormatException>(() => Solution1_1.DecodeBase64Manual(malformed));
    }

    private static void Check1_2()
    {
        Check(Solution1_2.Challenge2(), "Challenge 2 vector");
        Check(Solution1_2.XorHex("", "") == "", "Empty XOR");
        Check(Solution1_2.XorHexManual("", "") == "", "Empty manual XOR");
        var random = new Random(2);
        for (int length = 0; length <= 513; length++)
        {
            byte[] left = new byte[length], right = new byte[length];
            random.NextBytes(left);
            random.NextBytes(right);
            byte[] original = (byte[])left.Clone();
            byte[] result = Solution1_2.FixedXor(left, right);
            Check(result.Length == length, "XOR length");
            Check(Solution1_2.FixedXor(result, right).SequenceEqual(left), "XOR involution");
            Check(result.SequenceEqual(Solution1_2.FixedXor(right, left)), "XOR symmetry");
            Check(left.SequenceEqual(original), "XOR preserves input");
            Check(Solution1_2.EncodeHexManual(result) == Convert.ToHexStringLower(result),
                "Manual hex encoder");
            Check(Solution1_2.XorHexManual(Convert.ToHexString(left),
                Convert.ToHexString(right)) == Convert.ToHexStringLower(result),
                "Manual fixed-XOR route");
        }
        for (int a = 0; a < 256; a++)
            for (int b = 0; b < 256; b++)
                Check(Solution1_2.FixedXor([(byte)a], [(byte)b])[0] == (byte)(a ^ b),
                    "Every byte pair");
        foreach (var (a, b) in new[] { ("00", ""), ("", "00"), ("00", "0000") })
        {
            Reject<ArgumentException>(() => Solution1_2.XorHex(a, b));
            Reject<ArgumentException>(() => Solution1_2.XorHexManual(a, b));
        }
        foreach (string malformed in new[] { "0", "gg", "0x00", "00 01", "??", "\n" })
        {
            Reject<FormatException>(() => Solution1_2.XorHex(malformed, "00"));
            Reject<FormatException>(() => Solution1_2.XorHexManual(malformed, "00"));
        }
        Check(~5 == -6 && ((~5) & 255) == 250, "Integer NOT / byte complement");
        Check((-3 >> 1) == -2 && (0x80000000u >> 1) == 0x40000000u,
            "Signed and unsigned right shifts");
        Check((1 << 32) == 1, "Int shift count is masked");
        Check(unchecked(int.MaxValue - (-1)) == int.MinValue, "Comparison trap");
        Check(BitOperations.RotateLeft(0x96000000u, 3) == 0xb0000004u,
            "Rotate width is 32 bits");
    }

    private static void Check1_3()
    {
        Check(Solution1_3.Challenge3(), "Challenge 3 vector");
        byte[] english = Encoding.ASCII.GetBytes(Solution1_3.ExpectedPlaintext);
        for (int key = 0; key < 256; key++)
        {
            byte[] cipher = Solution1_3.SingleByteXor(english, (byte)key);
            var result = Solution1_3.BreakSingleByteXor(cipher);
            var manual = Solution1_3.BreakSingleByteXorManual(cipher);
            Check(result.Key == key && result.Plaintext.SequenceEqual(english),
                "Exhaustive byte-key recovery");
            Check(manual.Key == result.Key && manual.Score == result.Score &&
                manual.Plaintext.SequenceEqual(result.Plaintext),
                "Manual byte-key scan matches ranked reference");
        }
        Reject<ArgumentException>(() => Solution1_3.BreakSingleByteXor([]));
        Reject<ArgumentException>(() => Solution1_3.BreakSingleByteXorManual([]));
        byte[] tied = Enumerable.Range(0, 256).Select(value => (byte)value).ToArray();
        Check(Solution1_3.BreakSingleByteXorManual(tied).Key == 0 &&
            Solution1_3.BreakSingleByteXor(tied).Key == 0,
            "Equal scores choose the lowest key");
    }

    private static void Check1_4()
    {
        Check(Solution1_4.Challenge4(), "Challenge 4 dataset");
        var manualOfficial = Solution1_4.SolveManual();
        Check(manualOfficial.LineIndex == 170 && manualOfficial.Decryption.Key == 0x35 &&
            manualOfficial.Decryption.Plaintext.SequenceEqual(
                Encoding.ASCII.GetBytes(Solution1_4.ExpectedPlaintext)),
            "Manual Challenge 4 dataset result");
        byte[] english = Encoding.ASCII.GetBytes(Solution1_3.ExpectedPlaintext);
        Reject<ArgumentException>(() => Solution1_4.DetectSingleByteXor([]));
        Reject<ArgumentException>(() => Solution1_4.DetectSingleByteXor([""]));
        Reject<ArgumentException>(() => Solution1_4.DetectSingleByteXorManual([]));
        Reject<ArgumentException>(() => Solution1_4.DetectSingleByteXorManual([""]));
        string[] tieLines = [
            Convert.ToHexString(Solution1_3.SingleByteXor(english, 9)),
            Convert.ToHexString(Solution1_3.SingleByteXor([.. english, .. english], 23))];
        var tie = Solution1_4.DetectSingleByteXor(tieLines);
        Check(tie.LineIndex == 0, "Normalized score and stable line ties");
        Check(Solution1_4.DetectSingleByteXorManual(tieLines).LineIndex == 0,
            "Manual normalized score and stable line ties");
        var rng = new Random(104);
        for (int count = 1; count < 10; count++)
        {
            string[] lines = new string[count];
            for (int i = 0; i < count; i++)
            {
                byte[] bytes = new byte[rng.Next(1, 81)];
                rng.NextBytes(bytes);
                lines[i] = Convert.ToHexString(bytes);
            }
            var reference = Solution1_4.DetectSingleByteXor(lines);
            var manual = Solution1_4.DetectSingleByteXorManual(lines);
            Check(manual.LineIndex == reference.LineIndex &&
                manual.Decryption.Key == reference.Decryption.Key &&
                manual.Decryption.Score == reference.Decryption.Score &&
                manual.Decryption.Plaintext.SequenceEqual(reference.Decryption.Plaintext),
                "Manual and reference line detection agree on binary inputs");
        }
    }

    private static void Check1_5()
    {
        Check(Solution1_5.Challenge5(), "Challenge 5 vector");
        Check(Solution1_5.AsciiBytesManual(Solution1_5.Plaintext).SequenceEqual(
            Encoding.ASCII.GetBytes(Solution1_5.Plaintext)), "Manual ASCII input");
        Reject<ArgumentException>(() => Solution1_5.AsciiBytesManual("non-ASCII: é"));
        var rng = new Random(5);
        for (int length = 0; length <= 513; length++)
        {
            byte[] data = new byte[length], key = new byte[1 + length % 40];
            rng.NextBytes(data);
            rng.NextBytes(key);
            byte[] original = (byte[])data.Clone();
            long offset = long.MaxValue - length % 7;
            byte[] encrypted = Solution1_5.RepeatingKeyXor(data, key, offset);
            Check(Solution1_2.EncodeHexManual(encrypted) == Convert.ToHexStringLower(encrypted),
                "Manual hexadecimal output");
            for (int i = 0; i < length; i++)
                Check(encrypted[i] == (data[i] ^ key[(int)(((BigInteger)offset + i) % key.Length)]),
                    "Large-offset XOR");
            Check(Solution1_5.RepeatingKeyXor(encrypted, key, offset).SequenceEqual(data),
                "Repeating XOR involution");
            Check(data.SequenceEqual(original), "Repeating XOR preserves inputs");
            int split = length / 2;
            long reduced = offset % key.Length;
            byte[] chunks = [.. Solution1_5.RepeatingKeyXor(data.AsSpan(0, split), key, reduced),
                .. Solution1_5.RepeatingKeyXor(data.AsSpan(split), key, reduced + split)];
            Check(chunks.SequenceEqual(encrypted), "Chunk keystream position");
        }
        Reject<ArgumentException>(() => Solution1_5.RepeatingKeyXor([], []));
        Reject<ArgumentException>(() => Solution1_5.RepeatingKeyXor([1], [2], -1));
    }

    private static void Check1_6()
    {
        Check(Solution1_6.Challenge6(), "Challenge 6 full plaintext and key");
        for (int a = 0; a < 256; a++)
            for (int b = 0; b < 256; b++)
            {
                int independent = 0;
                for (int bit = 0; bit < 8; bit++)
                    if ((a >> bit & 1) != (b >> bit & 1))
                        independent++;
                Check(Solution1_6.HammingDistance([(byte)a], [(byte)b]) == independent,
                    "Hamming distance for every byte pair");
                Check(Solution1_6.HammingDistanceManual([(byte)a], [(byte)b]) == independent,
                    "Manual Hamming distance for every byte pair");
            }
        Reject<ArgumentException>(() => Solution1_6.HammingDistance([1], []));
        Reject<ArgumentException>(() => Solution1_6.HammingDistanceManual([1], []));
        var distance = Solution1_6.NormalizedDistance([0, 0, 0, 255, 255, 255, 0], 3);
        Check(distance.CompareTo(new(8, 1)) == 0, "Partial block excluded from normalization");
        Check(Solution1_6.NormalizedDistanceManual([0, 0, 0, 255, 255, 255, 0], 3)
            .CompareTo(distance) == 0, "Manual distance excludes partial block");
        Reject<ArgumentException>(() => Solution1_6.NormalizedDistance([1, 2], 2));
        Reject<ArgumentException>(() => Solution1_6.NormalizedDistanceManual([1, 2], 2));
        Reject<ArgumentException>(() => Solution1_6.BreakRepeatingKeyXor([]));
        Reject<ArgumentException>(() => Solution1_6.BreakRepeatingKeyXorManual([]));
        byte[] knownPlaintext = Solution1_6.Solve().Plaintext;
        foreach (int keyLength in new[] { 3, 7 })
        {
            byte[] key = Enumerable.Range(0, keyLength)
                .Select(index => (byte)(17 + index * 29)).ToArray();
            byte[] ciphertext = Solution1_5.RepeatingKeyXor(knownPlaintext, key);
            var reference = Solution1_6.BreakRepeatingKeyXor(
                ciphertext, keyLength, keyLength, 1);
            var manual = Solution1_6.BreakRepeatingKeyXorManual(
                ciphertext, keyLength, keyLength, 1);
            Check(reference.Key.SequenceEqual(key) && manual.Key.SequenceEqual(key) &&
                reference.Plaintext.SequenceEqual(knownPlaintext) &&
                manual.Plaintext.SequenceEqual(knownPlaintext),
                "Both routes recover an independently chosen repeating key");
        }
        Check(Solution1_6.MinimalPeriod("ICEICEICE"u8).SequenceEqual("ICE"u8.ToArray()),
            "Canonical repeating key period");
    }

    private static void Check1_7()
    {
        Check(Solution1_7.Challenge7(), "Challenge 7 full raw plaintext");
        byte[] aesKey = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
        byte[] plain = Convert.FromHexString(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
        byte[] cipherBlocks = Convert.FromHexString(
            "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf" +
            "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4");
        Check(Solution1_7.Aes128EcbEncrypt(plain, aesKey).SequenceEqual(cipherBlocks),
            "NIST SP 800-38A ECB encryption");
        Check(Aes128Manual.EncryptEcb(plain, aesKey).SequenceEqual(cipherBlocks),
            "Manual NIST SP 800-38A ECB encryption");
        Check(Solution1_7.Aes128EcbDecrypt(cipherBlocks, aesKey).SequenceEqual(plain),
            "NIST SP 800-38A ECB decryption");
        Check(Aes128Manual.DecryptEcb(cipherBlocks, aesKey).SequenceEqual(plain),
            "Manual NIST SP 800-38A ECB decryption");
        Check(Solution1_7.Aes128EcbDecrypt([], aesKey).Length == 0, "Empty ECB input");
        Check(Aes128Manual.DecryptEcb([], aesKey).Length == 0, "Empty manual ECB input");
        foreach (int keySize in new[] { 0, 1, 15, 17, 24, 32 })
        {
            Reject<ArgumentException>(() => Solution1_7.Aes128EcbDecrypt(cipherBlocks, new byte[keySize]));
            Reject<ArgumentException>(() => Aes128Manual.DecryptEcb(cipherBlocks, new byte[keySize]));
        }
        foreach (int length in new[] { 1, 15, 17, 31 })
        {
            Reject<ArgumentException>(() => Solution1_7.Aes128EcbDecrypt(new byte[length], aesKey));
            Reject<ArgumentException>(() => Aes128Manual.DecryptEcb(new byte[length], aesKey));
        }
        Check(Solution1_7.Solve().TakeLast(4).All(value => value == 4),
            "Raw plaintext keeps padding bytes");
        byte[] fipsKey = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        byte[] fipsPlain = Convert.FromHexString("00112233445566778899aabbccddeeff");
        byte[] fipsCipher = Convert.FromHexString("69c4e0d86a7b0430d8cdb78070b4c55a");
        Check(Aes128Manual.EncryptBlock(fipsPlain, fipsKey).SequenceEqual(fipsCipher) &&
            Aes128Manual.DecryptBlock(fipsCipher, fipsKey).SequenceEqual(fipsPlain),
            "Manual FIPS 197 block vector");
        var rng = new Random(107);
        for (int blocks = 0; blocks <= 16; blocks++)
        {
            byte[] key = new byte[16], input = new byte[16 * blocks];
            rng.NextBytes(key);
            rng.NextBytes(input);
            byte[] encrypted = Aes128Manual.EncryptEcb(input, key);
            Check(encrypted.SequenceEqual(Solution1_7.Aes128EcbEncrypt(input, key)) &&
                Aes128Manual.DecryptEcb(encrypted, key).SequenceEqual(input),
                "Manual AES agrees with library on binary blocks");
        }
    }

    private static void Check1_8()
    {
        Check(Solution1_8.Challenge8(), "Challenge 8 dataset");
        byte[] block = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        byte[] other = block.Reverse().ToArray();
        for (int count = 0; count <= 20; count++)
        {
            Check(Solution1_8.RepeatedBlockPairs(
                Enumerable.Repeat(block, count).SelectMany(x => x).ToArray())
                == count * (count - 1) / 2, "Equal-block pair count");
            Check(Solution1_8.RepeatedBlockPairsManual(
                Enumerable.Repeat(block, count).SelectMany(x => x).ToArray())
                == count * (count - 1) / 2, "Manual equal-block pair count");
        }
        Check(Solution1_8.RepeatedBlockPairs([.. block, .. other, .. block]) == 1,
            "Nonadjacent repeated blocks");
        Check(Solution1_8.RepeatedBlockPairsManual([.. block, .. other, .. block]) == 1,
            "Manual nonadjacent repeated blocks");
        Check(Solution1_8.DetectEcb([]).Length == 0, "Empty ECB search");
        Check(Solution1_8.DetectEcbManual([]).Length == 0, "Empty manual ECB search");
        Reject<ArgumentException>(() => Solution1_8.RepeatedBlockPairs([1]));
        Reject<ArgumentException>(() => Solution1_8.RepeatedBlockPairsManual([1]));
        Reject<ArgumentException>(() => Solution1_8.RepeatedBlockPairs([], 0));
        Reject<ArgumentException>(() => Solution1_8.RepeatedBlockPairsManual([], 0));
        var rng = new Random(108);
        for (int count = 1; count < 12; count++)
        {
            byte[][] blocks = new byte[4][];
            for (int i = 0; i < blocks.Length; i++)
            {
                blocks[i] = new byte[16];
                rng.NextBytes(blocks[i]);
            }
            string[] lines = new string[8];
            for (int line = 0; line < lines.Length; line++)
            {
                byte[] data = new byte[16 * count];
                for (int i = 0; i < count; i++)
                    blocks[rng.Next(blocks.Length)].CopyTo(data, 16 * i);
                lines[line] = Convert.ToHexString(data);
            }
            var reference = Solution1_8.DetectEcb(lines);
            var manual = Solution1_8.DetectEcbManual(lines);
            Check(reference.Length == manual.Length &&
                reference.Zip(manual).All(pair =>
                    pair.First.LineIndex == pair.Second.LineIndex &&
                    pair.First.CollisionPairs == pair.Second.CollisionPairs &&
                    pair.First.Ciphertext.SequenceEqual(pair.Second.Ciphertext)),
                "Manual ECB detector agrees with reference on repeated binary blocks");
        }
    }

    private static void Check(bool condition, string label)
    {
        if (!condition)
            throw new InvalidOperationException($"Failed: {label}");
    }

    private static void Reject<TException>(Action action) where TException : Exception
    {
        try { action(); }
        catch (TException) { return; }
        throw new InvalidOperationException("Accepted an invalid Set 1 input.");
    }
}
