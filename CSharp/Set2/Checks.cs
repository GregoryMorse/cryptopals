using Cryptopals.Set1;

namespace Cryptopals.Set2;

internal static class Set2Checks
{
    public static void Run()
    {
        Check2_9(); Check2_10(); Check2_11(); Check2_12();
        Check2_13(); Check2_14(); Check2_15(); Check2_16();
        Console.WriteLine("Set 2: padding, manual CBC, encryption-only oracle attacks and malformed inputs passed.");
    }

    private static void Check2_9()
    {
        Check(Solution2_9.Challenge9(), "Challenge 9");
        for (int size = 1; size <= 255; size++)
            foreach (int length in new[] { 0, 1, size - 1, size, size + 1, 2 * size })
            {
                byte[] data = Enumerable.Range(0, length).Select(value => (byte)value).ToArray();
                byte[] padded = Solution2_9.Pad(data, size);
                Check(Solution2_9.PadManual(data, size).SequenceEqual(padded),
                    "Manual padding agrees across block boundaries");
                Check(padded.Length % size == 0 && padded.Length > data.Length, "Padding boundary");
                Check(Solution2_15.Unpad(padded, size).SequenceEqual(data), "Padding inverse");
            }
        Reject(() => Solution2_9.Pad([], 0));
        Reject(() => Solution2_9.Pad([], 256));
        Reject(() => Solution2_9.PadManual([], 0));
        Reject(() => Solution2_9.PadManual([], 256));
    }

    private static void Check2_10()
    {
        Check(Solution2_10.Challenge10(), "Challenge 10 full dataset");
        byte[] key = Convert.FromHexString("2b7e151628aed2a6abf7158809cf4f3c");
        byte[] iv = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        byte[] plaintext = Convert.FromHexString(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
        byte[] ciphertext = Convert.FromHexString(
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2" +
            "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
        Check(Solution2_10.Aes128CbcEncrypt(plaintext, key, iv).SequenceEqual(ciphertext), "NIST CBC encryption");
        Check(Solution2_10.Aes128CbcDecrypt(ciphertext, key, iv).SequenceEqual(plaintext), "NIST CBC decryption");
        Check(Solution2_10.Aes128CbcEncryptManual(plaintext, key, iv).SequenceEqual(ciphertext),
            "Manual NIST CBC encryption");
        Check(Solution2_10.Aes128CbcDecryptManual(ciphertext, key, iv).SequenceEqual(plaintext),
            "Manual NIST CBC decryption");
        var entropy = new FixtureEntropy("CBC checks"u8.ToArray());
        for (int count = 0; count < 32; count++)
        {
            byte[] data = entropy.Bytes(count * 16), snapshot = (byte[])data.Clone();
            byte[] encrypted = Solution2_10.Aes128CbcEncrypt(data, key, iv);
            Check(Solution2_10.Aes128CbcDecrypt(encrypted, key, iv).SequenceEqual(data), "Binary CBC round trip");
            Check(Solution2_10.Aes128CbcEncryptManual(data, key, iv).SequenceEqual(encrypted),
                "Manual binary CBC encrypt agreement");
            Check(Solution2_10.Aes128CbcDecryptManual(encrypted, key, iv).SequenceEqual(data),
                "Manual binary CBC decrypt agreement");
            Check(data.SequenceEqual(snapshot), "CBC preserves input");
        }
        Reject(() => Solution2_10.Aes128CbcEncrypt([1], key, iv));
        Reject(() => Solution2_10.Aes128CbcEncryptManual([1], key, iv));
        Reject(() => Solution2_10.Aes128CbcDecrypt([], key, new byte[15]));
        Reject(() => Solution2_10.Aes128CbcDecryptManual([], key, new byte[15]));
        Reject(() => Solution2_10.Aes128CbcEncrypt([], new byte[24], iv));
    }

    private static void Check2_11()
    {
        Check(Solution2_11.Challenge11(), "Challenge 11");
        foreach (CipherMode mode in Enum.GetValues<CipherMode>())
            for (int seed = 0; seed < 64; seed++)
            {
                var oracle = new EncryptionOracle(new FixtureEntropy([(byte)seed], (int)mode));
                Check(Solution2_11.DetectMode(oracle.Encrypt) == mode, "Mode fixture");
                var manual = new EncryptionOracle(new FixtureEntropy([(byte)seed], (int)mode));
                Check(Solution2_11.DetectModeManual(manual.EncryptManual) == mode,
                    "Manual mode fixture");
                var reference = new EncryptionOracle(new FixtureEntropy([(byte)seed], (int)mode))
                    .Encrypt(Solution2_11.Probe);
                var manualCipher = new EncryptionOracle(new FixtureEntropy([(byte)seed], (int)mode))
                    .EncryptManual(Solution2_11.Probe);
                Check(reference.SequenceEqual(manualCipher) &&
                    Solution2_11.ClassifyMode(reference) == mode &&
                    Solution2_11.ClassifyModeManual(reference) == mode,
                    "Manual oracle and classifier agree on one ciphertext");
            }
        byte[] key = new byte[16];
        byte[] iv = Solution1_7.Aes128EcbEncrypt(new byte[16], key);
        byte[] deceptive = Solution2_10.Aes128CbcEncrypt(
            Enumerable.Repeat(iv, 8).SelectMany(block => block).ToArray(), key, iv);
        Check(Solution1_8.RepeatedBlockPairs(deceptive) == 28 &&
            Solution2_11.ClassifyMode(deceptive) == CipherMode.CBC &&
            Solution2_11.ClassifyModeManual(deceptive) == CipherMode.CBC,
            "Two-region detector rejects a one-value CBC fixed point");
        byte[] boundaryKey = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        byte[] boundaryIv = boundaryKey.Reverse().ToArray();
        for (int prefixLength = 5; prefixLength <= 10; prefixLength++)
            foreach (byte prefixByte in new byte[] { 0, (byte)'A', (byte)'B' })
            {
                byte[] plaintext = Solution2_9.Pad([
                    .. Enumerable.Repeat(prefixByte, prefixLength),
                    .. Solution2_11.Probe, .. "tail!"u8.ToArray()]);
                byte[] ecb = Solution1_7.Aes128EcbEncrypt(plaintext, boundaryKey);
                byte[] cbc = Solution2_10.Aes128CbcEncrypt(plaintext, boundaryKey, boundaryIv);
                Check(Solution2_11.ClassifyMode(ecb) == CipherMode.ECB &&
                    Solution2_11.ClassifyModeManual(ecb) == CipherMode.ECB &&
                    Solution2_11.ClassifyMode(cbc) == CipherMode.CBC &&
                    Solution2_11.ClassifyModeManual(cbc) == CipherMode.CBC,
                    "Mixed-boundary invariant for every prefix length");
            }
    }

    private static void Check2_12()
    {
        Check(Solution2_12.Challenge12(), "Challenge 12");
        Check(Solution2_12.DefaultSecret.SequenceEqual(Solution2_12.DefaultSecretManual),
            "Manual Base64 suffix decoding");
        byte[] key = new byte[16];
        foreach (byte[] secret in new[]
        {
            Array.Empty<byte>(), new byte[] { 0 }, new byte[] { 255 },
            Enumerable.Repeat((byte)16, 16).ToArray(),
            Enumerable.Range(0, 256).Select(value => (byte)value).ToArray()
        })
        {
            var oracle = new SuffixOracle(secret, key);
            foreach (byte[] input in new[] { Array.Empty<byte>(), new byte[15], new byte[16],
                         Enumerable.Range(0, 255).Select(value => (byte)value).ToArray() })
                Check(oracle.EncryptManual(input).SequenceEqual(oracle.Encrypt(input)),
                    "Manual and maintained-library ECB oracles agree");
            int calls = 0;
            byte[] Query(byte[] input) { calls++; return oracle.Encrypt(input); }
            Check(new ByteAtATimeAttacker(Query).Recover().SequenceEqual(secret), "Arbitrary suffix");
            Check(new ByteAtATimeAttacker(oracle.EncryptManual, manual: true).Recover()
                .SequenceEqual(secret), "Manual arbitrary suffix recovery");
            Check(calls <= 2 * secret.Length + 100, "Batched dictionary query count");
        }
    }

    private static void Check2_13()
    {
        Check(Solution2_13.Challenge13(), "Challenge 13");
        var service = new ProfileService(new byte[16]);
        Check(service.Decrypt(service.Encrypt("x&role=admin")).Role == "user", "Direct profile injection");
        foreach (string email in new[] { "x&role=admin", "élève@example.org", new string('A', 13) })
        {
            Check(service.EncryptManual(email).SequenceEqual(service.Encrypt(email)),
                "Manual profile ciphertext parity");
            Check(service.DecryptManual(service.EncryptManual(email)) ==
                  service.Decrypt(service.Encrypt(email)), "Manual profile parser parity");
        }
        int calls = 0;
        byte[] Query(string email) { calls++; return service.Encrypt(email); }
        byte[] forged = Solution2_13.ForgeAdmin(Query);
        Check(service.Decrypt(forged).Role == "admin" && calls == 2, "Two-query splice");
        int manualCalls = 0;
        byte[] ManualQuery(string email) { manualCalls++; return service.EncryptManual(email); }
        byte[] manualForged = Solution2_13.ForgeAdmin(ManualQuery, manual: true);
        Check(manualCalls == 2 && manualForged.SequenceEqual(forged) &&
              service.DecryptManual(manualForged).Role == "admin", "Manual two-query splice");
        Reject(() => Solution2_13.ParseCookie("a=1&a=2"));
        Reject(() => Solution2_13.ParseCookie("missing"));
        Reject(() => Solution2_13.ParseCookie("=empty"));
        Reject(() => Solution2_13.ParseCookie("a=b=c"));
    }

    private static void Check2_14()
    {
        Check(Solution2_14.Challenge14(), "Challenge 14");
        byte[] key = new byte[16], secret = [0, 255, 16, 16, 59, 61];
        for (int length = 0; length <= 80; length++)
        {
            byte[] prefix = Enumerable.Repeat((byte)'B', length).ToArray();
            var oracle = new PrefixedSuffixOracle(secret, key, prefix);
            PrefixAlignment found = Solution2_14.DiscoverPrefix(oracle.Encrypt, 16);
            Check(found.PrefixLength == length, "Exact prefix discovery");
            Check(new PrefixedByteAtATimeAttacker(oracle.Encrypt).Recover().SequenceEqual(secret), "All prefix alignments");
            foreach (byte[] input in new[] { Array.Empty<byte>(), new byte[47], new byte[48] })
                Check(oracle.EncryptManual(input).SequenceEqual(oracle.Encrypt(input)),
                    "Manual prefixed ciphertext parity");
            Check(Solution2_14.DiscoverPrefix(oracle.EncryptManual, 16) == found,
                "Manual exact prefix discovery");
            Check(new PrefixedByteAtATimeAttacker(oracle.EncryptManual, manual: true)
                .Recover().SequenceEqual(secret), "Manual all-prefix recovery");
        }
    }

    private static void Check2_15()
    {
        Check(Solution2_15.Challenge15(), "Challenge 15");
        Reject(() => Solution2_15.Unpad([]));
        Reject(() => Solution2_15.Unpad([1]));
        Reject(() => Solution2_15.Unpad(new byte[16]));
        for (int count = 1; count <= 16; count++)
        {
            byte[] valid = Solution2_9.Pad(new byte[16 - count]);
            for (int position = 16 - count; position < 16; position++)
            {
                byte[] bad = (byte[])valid.Clone();
                bad[position] ^= 1;
                Reject(() => Solution2_15.Unpad(bad));
            }
        }
    }

    private static void Check2_16()
    {
        Check(Solution2_16.Challenge16(), "Challenge 16");
        for (int seed = 0; seed < 32; seed++)
        {
            var entropy = new FixtureEntropy([(byte)seed]);
            var service = new CommentService(entropy.Bytes(16), entropy.Bytes(16));
            Check(!service.IsAdmin(service.Encrypt(";admin=true;"u8.ToArray())), "Quoted direct injection");
            foreach (byte[] input in new[] { Array.Empty<byte>(), ";admin=true;"u8.ToArray(),
                         Enumerable.Range(0, 256).Select(value => (byte)value).ToArray() })
                Check(service.EncryptManual(input).SequenceEqual(service.Encrypt(input)),
                    "Manual quoted CBC ciphertext parity");
            int calls = 0;
            byte[] Query(byte[] input) { calls++; return service.Encrypt(input); }
            byte[] forged = Solution2_16.ForgeAdmin(Query);
            Check(service.IsAdmin(forged) && calls == 1, "Encryption-only CBC forgery");
            int manualCalls = 0;
            byte[] ManualQuery(byte[] input) { manualCalls++; return service.EncryptManual(input); }
            Check(Solution2_16.ForgeAdmin(ManualQuery).SequenceEqual(forged) &&
                  manualCalls == 1 && service.IsAdminManual(forged),
                "Manual encryption-only CBC forgery");
            Check(!service.IsAdminManual(service.EncryptManual(";admin=true;"u8.ToArray())),
                "Manual direct injection is quoted");
            Check(!service.IsAdmin([1]), "Malformed ciphertext");
            Check(!service.IsAdminManual([1]), "Manual malformed ciphertext");
        }
    }

    private static void Check(bool condition, string label)
    {
        if (!condition)
            throw new InvalidOperationException($"Failed: {label}");
    }

    private static void Reject(Action action)
    {
        try { action(); } catch (ArgumentException) { return; }
        throw new InvalidOperationException("Accepted invalid Set 2 input.");
    }
}
