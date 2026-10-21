using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using Cryptopals.Set1;
using Cryptopals.Set2;

namespace Cryptopals.Set3;

internal static class Set3Checks
{
    public static void Run()
    {
        Check3_17();
        Check3_18();
        Check3_19();
        Check3_20();
        Check3_21();
        Check3_22();
        Check3_23();
        Check3_24();
        Console.WriteLine("Set 3: padding oracle, CTR, explicit cribs, MT recurrence, cloning and seed attacks passed.");
    }

    private static void Check3_17()
    {
        Check(Solution3_17.Challenge17(), "Challenge 17");
        byte[][] messages = [.. Solution3_17.Messages, [], [255], .. Enumerable.Range(0, 32)
            .Select(length => Enumerable.Repeat((byte)(16 - length % 16), length).ToArray())];
        foreach (byte[] plaintext in messages)
        {
            var service = new PaddingOracleService([plaintext], new byte[16], new FixtureEntropy("Padding check"u8.ToArray()));
            var packet = service.Issue();
            byte[] snapshot = (byte[])packet.Ciphertext.Clone();
            Check(new PaddingOracleAttacker(service.Valid).Recover(packet).SequenceEqual(plaintext), "Every padding and binary data");
            Check(packet.Ciphertext.SequenceEqual(snapshot), "Ciphertext input preserved");
            Check(!service.Valid([], packet.IV) && !service.Valid([1], packet.IV), "Malformed oracle queries");
        }
        Check(Solution3_17.Messages.Zip(Solution3_17.MessagesManual)
            .All(pair => pair.First.SequenceEqual(pair.Second)), "Manual Base64 message list");
        foreach (byte[] plaintext in new[] { Array.Empty<byte>(), new byte[14], new byte[15],
                     new byte[16], Enumerable.Repeat((byte)255, 31).ToArray() })
        {
            byte[] key = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
            byte[] seed = "Manual padding parity"u8.ToArray();
            var reference = new PaddingOracleService([plaintext], key, new FixtureEntropy(seed));
            var manual = new PaddingOracleService([plaintext], key, new FixtureEntropy(seed));
            SealedMessage packet = reference.Issue();
            SealedMessage manualPacket = manual.IssueManual();
            Check(packet.IV.SequenceEqual(manualPacket.IV) &&
                  packet.Ciphertext.SequenceEqual(manualPacket.Ciphertext),
                "Manual padding-oracle packet parity");
            Check(manual.ValidManual(packet.Ciphertext, packet.IV) ==
                  reference.Valid(packet.Ciphertext, packet.IV),
                "Manual padding-oracle validity parity");
            Check(new PaddingOracleAttacker(manual.ValidManual).Recover(packet)
                .SequenceEqual(plaintext), "Manual padding-oracle recovery");
        }
        Reject(() => new PaddingOracleAttacker((_, _) => false).Recover(new(new byte[16], new byte[16])));
        Reject(() => new PaddingOracleAttacker((_, _) => true).Recover(new(new byte[16], new byte[16])));
    }

    private static void Check3_18()
    {
        Check(Solution3_18.Challenge18(), "Challenge 18");
        byte[] key = new byte[16], data = Enumerable.Range(0, 257).Select(value => (byte)value).ToArray();
        byte[] whole = Solution3_18.Crypt(data, key, 0x0123456789abcdef);
        Check(Solution3_18.CryptManual(data, key, 0x0123456789abcdef)
            .SequenceEqual(whole), "Manual CTR and library parity");
        Check(Solution3_18.Crypt(whole, key, 0x0123456789abcdef).SequenceEqual(data), "CTR involution");
        Check(Solution3_18.CryptManual(whole, key, 0x0123456789abcdef)
            .SequenceEqual(data), "Manual CTR involution");
        foreach (int cut in Enumerable.Range(0, data.Length + 1))
        {
            Check(Solution3_18.Crypt(data.AsSpan(cut), key, 0x0123456789abcdef, (UInt128)cut)
                .SequenceEqual(whole.AsSpan(cut).ToArray()), "CTR random access");
            Check(Solution3_18.CryptManual(data.AsSpan(cut), key, 0x0123456789abcdef,
                (UInt128)cut).SequenceEqual(whole.AsSpan(cut).ToArray()),
                "Manual CTR random access");
        }
        byte[] final = Solution3_18.Crypt(new byte[16], key, ulong.MaxValue, Solution3_18.Capacity - 16);
        Check(final.SequenceEqual(Solution1_7.Aes128EcbEncrypt(Enumerable.Repeat((byte)255, 16).ToArray(), key)), "Last counter block");
        Check(Solution3_18.CryptManual(new byte[16], key, ulong.MaxValue,
            Solution3_18.Capacity - 16).SequenceEqual(final), "Manual last counter block");
        Check(Solution3_18.Crypt([], key, offset: Solution3_18.Capacity).Length == 0, "Empty end-of-stream slice");
        Check(Solution3_18.CryptManual([], key, offset: Solution3_18.Capacity).Length == 0,
            "Manual empty end-of-stream slice");
        Reject(() => Solution3_18.Crypt([0], key, offset: Solution3_18.Capacity));
        Reject(() => Solution3_18.CryptManual([0], key, offset: Solution3_18.Capacity));
        Reject(() => Solution3_18.Crypt([], new byte[15]));
        Reject(() => Solution3_18.CryptManual([], new byte[15]));
    }

    private static void Check3_19()
    {
        Check(Solution3_19.Challenge19(), "Challenge 19 with explicit crib");
        var service = new FixedNonceCtrService(new byte[16]);
        byte[][] plaintexts = ["A complete chosen sentence."u8.ToArray(), "A second intercepted line."u8.ToArray()];
        byte[][] ciphertexts = service.EncryptMany(plaintexts);
        Check(service.EncryptManyManual(plaintexts).Zip(ciphertexts)
            .All(pair => pair.First.SequenceEqual(pair.Second)), "Manual fixed-nonce ciphertext parity");
        Check(Solution1_2.FixedXor(ciphertexts[0].AsSpan(0, 25), ciphertexts[1].AsSpan(0, 25))
            .SequenceEqual(Solution1_2.FixedXor(plaintexts[0].AsSpan(0, 25), plaintexts[1].AsSpan(0, 25))), "Reused stream cancels");
        var attacker = new SubstitutionAttacker(ciphertexts);
        var manualAttacker = new SubstitutionAttacker(ciphertexts, manual: true);
        attacker.AddCrib(0, 0, plaintexts[0]);
        manualAttacker.AddCrib(0, 0, plaintexts[0]);
        Check(attacker.Recover().Plaintexts.Zip(plaintexts).All(pair => pair.First.SequenceEqual(pair.Second)), "Crib propagates to every record");
        Check(manualAttacker.Recover().Plaintexts.Zip(plaintexts)
            .All(pair => pair.First.SequenceEqual(pair.Second)),
            "Manual crib propagates to every record");
        Reject(() => attacker.AddCrib(0, 0, "Wrong"u8.ToArray()));
        Reject(() => attacker.AddCrib(0, -1, [1]));
    }

    private static void Check3_20()
    {
        Check(Solution3_20.Challenge20(), "Challenge 20 exact common prefixes");
        var result = Solution3_20.Solve();
        var manual = Solution3_20.SolveManual();
        Check(result.Keystream.Length == 53 && result.Plaintexts.Length == 60, "Common truncation dimensions");
        Check(manual.Keystream.SequenceEqual(result.Keystream) &&
              manual.Columns.SequenceEqual(result.Columns) &&
              manual.Plaintexts.Zip(result.Plaintexts)
                  .All(pair => pair.First.SequenceEqual(pair.Second)),
            "Manual common-prefix statistical recovery parity");
        Reject(() => Solution3_20.RecoverCommon([]));
        Reject(() => Solution3_20.RecoverCommonManual([]));
        Reject(() => Solution3_20.RecoverCommon([[], [1]]));
        Reject(() => Solution3_20.RecoverCommonManual([[], [1]]));
    }

    private static void Check3_21()
    {
        Check(Solution3_21.Challenge21(), "Authors' reference first outputs");
        using var reference = JsonDocument.Parse(File.ReadAllText(
            ChallengeData.PathTo("mt19937-reference.json")));
        foreach (var vector in reference.RootElement.GetProperty("vectors").EnumerateArray())
        {
            uint seed = vector.GetProperty("seed").GetUInt32();
            int count = vector.GetProperty("count").GetInt32();
            byte[] stream = new MT19937(seed).Bytes(count * 4);
            Check(Convert.ToHexStringLower(SHA256.HashData(stream))
                == vector.GetProperty("sha256_le32").GetString(), "Independent 10000-word reference");
            foreach (var checkpoint in vector.GetProperty("checkpoints").EnumerateObject())
            {
                int index = int.Parse(checkpoint.Name);
                Check(BinaryPrimitives.ReadUInt32LittleEndian(stream.AsSpan(index * 4, 4))
                    == checkpoint.Value.GetUInt32(), "Reference checkpoints across twist boundaries");
            }
        }
        Reject(() => MT19937.FromState(new uint[623]));
        Reject(() => new MT19937(0).Bytes(-1));
    }

    private static void Check3_22()
    {
        Check(Solution3_22.Challenge22(), "Challenge 22");
        uint output = new MT19937(0).NextUInt32();
        Check(Solution3_22.RecentSeeds(output, 0, 0).SequenceEqual([0u]), "Window clipped at epoch");
        Check(Solution3_22.RecentSeeds(output, 1, 0).Length == 0, "No match outside window");
        Reject(() => Solution3_22.RecentSeeds(output, 0, -1));
    }

    private static void Check3_23()
    {
        Check(Solution3_23.Challenge23(), "Challenge 23 future continuation");
        foreach (uint value in new uint[] { 0, 1, uint.MaxValue, 0x80000000, 0x12345678 })
            Check(Solution3_23.Untemper(MT19937.Temper(value)) == value, "Untemper words");
        for (int bit = 0; bit < 32; bit++)
            Check(Solution3_23.Untemper(MT19937.Temper(1u << bit)) == 1u << bit, "Untemper every basis bit");
        foreach (int skip in new[] { 0, 1, 623, 624, 1000 })
        {
            var original = new MT19937(uint.MaxValue);
            for (int count = 0; count < skip; count++) original.NextUInt32();
            uint[] observed = Enumerable.Range(0, 624)
                .Select(_ => original.NextUInt32()).ToArray();
            var copy = Solution3_23.Clone(observed);
            var manual = Solution3_23.CloneManual(observed);
            for (int count = 0; count < 10000; count++)
            {
                uint expected = original.NextUInt32();
                Check(copy.NextUInt32() == expected && manual.NextUInt32() == expected,
                    "Unknown capture phase through both clone routes");
            }
        }
        Reject(() => Solution3_23.Clone(new uint[623]));
        Reject(() => Solution3_23.CloneManual(new uint[623]));
        Reject(() => Solution3_23.UndoRight(0, 0));
    }

    private static void Check3_24()
    {
        Check(Solution3_24.Challenge24(), "Challenge 24");
        byte[] data = Enumerable.Range(0, 133).Select(value => (byte)value).ToArray();
        Check(Solution3_24.Crypt(Solution3_24.Crypt(data, ushort.MaxValue), ushort.MaxValue)
            .SequenceEqual(data), "MT stream involution");
        byte[] ciphertext = Solution3_24.Crypt([.. data, .. Solution3_24.KnownSuffix], ushort.MaxValue);
        Check(Solution3_24.RecoverSeed(ciphertext) == ushort.MaxValue, "Inclusive final seed 65535");
        Check(Solution3_24.CryptManual(data, ushort.MaxValue)
            .SequenceEqual(Solution3_24.Crypt(data, ushort.MaxValue)), "Manual MT stream parity");
        Check(Solution3_24.RecoverSeedsManual(ciphertext).SequenceEqual([(ushort)ushort.MaxValue]),
            "Manual exhaustive seed candidates");
        Check(Solution3_24.RecoverSeed(ciphertext, first: 0, last: 10) is null, "Bounded search no match");
        byte[] token = new ResetTokenService(() => 1_700_000_000).Issue();
        Check(Solution3_24.TokenSeeds(token, 1_700_000_010, 10).SequenceEqual([1_700_000_000u]), "Token seed at window boundary");
        Check(Solution3_24.ResetTokenManual(1_700_000_000u).SequenceEqual(token),
            "Manual token parity");
        Check(Solution3_24.TokenSeedsManual(token, 1_700_000_010, 10).SequenceEqual([1_700_000_000u]),
            "Manual token seed search");
        var firstBytes = new Dictionary<byte, ushort>();
        bool collisionFound = false;
        for (int seed = 0; seed < 257; seed++)
        {
            byte firstByte = new MT19937((uint)seed).Bytes(1)[0];
            if (firstBytes.TryGetValue(firstByte, out ushort earlier))
            {
                byte[] shortCiphertext = Solution3_24.CryptManual("A"u8.ToArray(), (ushort)seed);
                ushort[] matches = Solution3_24.RecoverSeedsManual(shortCiphertext, "A"u8.ToArray(), last: (ushort)seed);
                Check(matches.Contains(earlier) && matches.Contains((ushort)seed),
                    "Colliding seeds remain visible");
                collisionFound = true;
                break;
            }
            firstBytes[firstByte] = (ushort)seed;
        }
        Check(collisionFound, "Pigeonhole collision among 257 eight-bit outputs");
        Check(Solution3_24.TokenSeeds(new byte[16], 1_700_000_010, 10).Length == 0, "Unrelated token");
        Reject(() => Solution3_24.TokenSeeds([], 0));
    }

    private static void Check(bool condition, string label)
    {
        if (!condition)
            throw new InvalidOperationException($"Failed: {label}");
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException("Accepted invalid Set 3 input.");
    }
}
