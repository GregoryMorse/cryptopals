using System.Buffers.Binary;
using System.Numerics;
using Cryptopals.Set4;

namespace Cryptopals.Set7;

internal static class Set7Checks
{
    public static void Run()
    {
        Check(Solution7_49.Challenge49(), "CBC-MAC protocol forgeries");
        foreach (byte[] key in new[] { Solution7_49.Key, Enumerable.Range(0, 16).Select(i => (byte)i).ToArray() })
        {
            var client = new BankClient(Solution7_49.Attacker, key);
            var manualClient = new BankClient(Solution7_49.Attacker, key, manual: true);
            PacketV1 own = client.Transfer(3, 1_000_000, CbcMac.ZeroIv);
            PacketV1 ownManual = manualClient.Transfer(3, 1_000_000, CbcMac.ZeroIv);
            Check(own.Message.SequenceEqual(ownManual.Message) && own.Tag.SequenceEqual(ownManual.Tag),
                "Manual CBC-MAC tag parity");
            byte[] wanted = (byte[])own.Message[..CbcMac.BlockSize].Clone();
            "from=1"u8.CopyTo(wanted);
            PacketV1 forged = CbcMacAttacker.ReplaceFirstBlockManual(own, wanted);
            PacketV1 uncompensated = new(forged.Message, own.Iv, own.Tag);
            foreach (bool manual in new[] { false, true })
            {
                var server = new BankServer(key, manual);
                Check(!server.Execute(uncompensated) && server.Ledger.Count == 0,
                    "Uncompensated IV change rejected");
                Check(server.Execute(forged) && server.Ledger[^1] == new Transfer(1, 3, 1_000_000),
                    "Manual variable-IV forgery accepted");
            }
            PacketV2 victim = new BankClient(1, key).Batch("2:1");
            PacketV2 controlled = client.Batch("3:0;;;;;;;;;;;;;3:1000000");
            Check(victim.Tag.SequenceEqual(new BankClient(1, key, manual: true).Batch("2:1").Tag)
                && controlled.Tag.SequenceEqual(manualClient.Batch("3:0;;;;;;;;;;;;;3:1000000").Tag),
                "Manual batch tag parity");
            PacketV2 extended = CbcMacAttacker.LengthExtendManual(victim, controlled);
            PacketV2 noBridge = new([.. victim.Message, .. controlled.Message], controlled.Tag);
            foreach (bool manual in new[] { false, true })
            {
                var server = new BankServer(key, manual);
                Check(!server.Execute(noBridge) && server.Ledger.Count == 0,
                    "Unbridged extension rejected");
                Check(server.Execute(extended) && server.Ledger[^1] == new Transfer(1, 3, 1_000_000),
                    "Manual fixed-IV extension accepted");
            }
        }
        Reject(() => CbcMac.Compute([], Solution7_49.Key, CbcMac.ZeroIv));
        Check(Solution7_50.Challenge50(), "JavaScript CBC-MAC collision");
        byte[] lzssSample = "sessionid=AbC== sessionid=AbC=="u8.ToArray();
        Check(Convert.ToHexStringLower(LzssManual.Compress(lzssSample)) ==
            "00730065007300730069006f006e00690064003d004100620043003d003d00200f10",
            "Handwritten LZSS vector");
        foreach (byte[] data in new[] { Array.Empty<byte>(), "a"u8.ToArray(),
            "abcabcabc"u8.ToArray(), Enumerable.Range(0, 256).Select(i => (byte)i).ToArray() })
            Check(LzssManual.Decompress(LzssManual.Compress(data)).SequenceEqual(data),
                "Handwritten LZSS round trip");
        foreach (bool manual in new[] { false, true })
            foreach (bool cbc in new[] { false, true })
            {
                var oracle = new CompressionOracle(cbc, manual: manual);
                foreach (byte[] payload in new[] { Array.Empty<byte>(), "sessionid=T"u8.ToArray(),
                    Enumerable.Range(0, 70).Select(i => (byte)i).ToArray() })
                {
                    int observed = oracle.Length(payload);
                    byte[] first = oracle.EncryptSample(payload, new FixtureEntropy("first"u8.ToArray()));
                    byte[] second = oracle.EncryptSample(payload, new FixtureEntropy("second"u8.ToArray()));
                    Check(first.Length == observed && second.Length == observed &&
                        !first.SequenceEqual(second), "Full encrypted length matches oracle shortcut");
                    var literal = new CompressionOracle(cbc, manual: manual,
                        fullEncryption: true, entropy: new FixtureEntropy("full oracle"u8.ToArray()));
                    Check(literal.Length(payload) == observed && literal.Queries == 1,
                        "Literal full-encryption oracle matches length shortcut");
                }
            }
        foreach (byte[] secret in new[] { "AbC=="u8.ToArray(), "TWFu"u8.ToArray() })
            foreach (bool cbc in new[] { false, true })
            {
                var oracle = new CompressionOracle(cbc, secret, manual: true);
                Check(Solution7_51.RecoverCookieManual(oracle, secret.Length).SequenceEqual(secret),
                    "Manual alternate-cookie recovery");
            }
        Check(Solution7_51.Challenge51(), "compression side channels");
        Check(Solution7_52.Challenge52(), "Joux multicollisions");
        Check(Solution7_53.Challenge53(), "expandable-message second preimage");
        SecondPreimage secondPreimage = Solution7_53.Solve();
        Check(secondPreimage.BridgeIndex == 78 && secondPreimage.ExpandableBlocks == 77 &&
            secondPreimage.CompressionCalls == 5749 && secondPreimage.Digest.SequenceEqual(new byte[] { 0x93, 0x04 }),
            "expandable-message exact transcript");
        var toy53 = new ToyHash(2);
        foreach (int levels in new[] { 2, 3, 8 })
        {
            var stages = Solution7_53.BuildExpandable(toy53, levels);
            var manualStages = Solution7_53.BuildExpandable(toy53, levels, manual: true);
            Check(stages.State.SequenceEqual(manualStages.State) && stages.Calls == manualStages.Calls &&
                stages.Stages.Count == manualStages.Stages.Count,
                "expandable-stage manual/reference parity");
            for (int index = 0; index < stages.Stages.Count; index++)
                Check(stages.Stages[index].Short.SequenceEqual(manualStages.Stages[index].Short) &&
                    stages.Stages[index].Long.SequenceEqual(manualStages.Stages[index].Long),
                    "expandable-stage pair parity");
            for (int blocks = levels; blocks < levels + (1 << levels); blocks++)
            {
                byte[] message = Solution7_53.ExpandTo(manualStages.Stages, blocks);
                Check(message.Length == blocks * ToyHash.BlockSize &&
                    toy53.StateManual(message).SequenceEqual(manualStages.State),
                    "expandable-message complete length range");
            }
        }
        Check(Solution7_54.Challenge54(), "herding commitment");
        Prediction prediction = Solution7_54.Solve();
        Check(prediction.Commitment.SequenceEqual(new byte[] { 0x45, 0x0c }) &&
            prediction.Leaf.SequenceEqual(new byte[] { 0x00, 0x6d }) &&
            prediction.CompressionCalls == 182588 && prediction.TotalBlocks == 41,
            "herding exact transcript");
        foreach (int depth in new[] { 2, 3 })
        {
            var toy54 = new ToyHash(2);
            Diamond diamond = Solution7_54.BuildDiamond(toy54, depth);
            ManualDiamond manualDiamond = Solution7_54.BuildDiamondManual(toy54, depth);
            Check(diamond.Root.SequenceEqual(manualDiamond.Root) &&
                diamond.CompressionCalls == manualDiamond.CompressionCalls,
                "herding manual/reference diamond parity");
            foreach (byte[] startingLeaf in manualDiamond.Leaves)
            {
                byte[] state = startingLeaf;
                foreach (ManualEdge?[] edges in manualDiamond.Levels)
                {
                    ManualEdge? edge = edges[state[0] * 256 + state[1]];
                    Check(edge is not null, "diamond edge present");
                    Check(toy54.CompressManual(state, edge!.Block).SequenceEqual(edge.Parent),
                        "diamond edge AES transition");
                    state = edge.Parent;
                }
                Check(state.SequenceEqual(manualDiamond.Root), "diamond leaf reaches root");
            }
        }
        foreach (int length in new[] { 0, 1, 55, 56, 63, 64, 119, 120 })
        {
            byte[] source = Enumerable.Range(0, length).Select(index => (byte)index).ToArray();
            byte[] padded = Md4CollisionEngine.MD4Pad(source, PriorBlocks: 2);
            int zeros = (55 - length % 64 + 64) % 64;
            Check(padded.Length % 64 == 0 && padded.AsSpan(0, length).SequenceEqual(source)
                && padded[length] == 0x80 && padded.AsSpan(length + 1, zeros).IndexOfAnyExcept((byte)0) < 0
                && BinaryPrimitives.ReadUInt64LittleEndian(padded.AsSpan(padded.Length - 8)) ==
                    (ulong)(length + 128) * 8, "MD4 padding at the 56-byte boundary");
            using var legacyMd4 = new Md4CollisionEngine();
            Check(legacyMd4.ComputeHash(source).SequenceEqual(Hashes.Md4.Digest(source))
                && Hashes.Md4DigestManual(source).SequenceEqual(Hashes.Md4.Digest(source)),
                "MD4 digest at the 56-byte boundary");
        }
        Check(Solution7_55.Challenge55(), "Wang/Naito MD4 collision");
        uint a3Required = (1u << 12) | (1u << 13) | (1u << 14) | (1u << 21);
        uint a3Cleared = (1u << 16) | (1u << 18) | (1u << 19) | (1u << 20);
        uint a3Aligned = (1u << 22) | (1u << 25);
        foreach (uint raw in new[] { 0u, 0xFFFFFFFFu, 0x13579BDFu })
            foreach (uint b2 in new[] { 0u, 0xFFFFFFFFu, 0x2468ACE0u })
            {
                uint target = Md4CollisionEngine.A3Target(raw, b2);
                Check((target & a3Required) == a3Required &&
                    (target & a3Cleared) == 0 &&
                    (target & a3Aligned) == (b2 & a3Aligned),
                    "a3 path sets, clears, and aligns every source target bit");
            }
        uint d3Required = (1u << 12) | (1u << 13) | (1u << 14) |
            (1u << 20) | (1u << 21) | (1u << 25);
        uint d3Cleared = (1u << 16) | (1u << 19) | (1u << 22);
        uint d3Aligned = (1u << 15) | (1u << 18) | (1u << 29);
        foreach (uint raw in new[] { 0u, 0xFFFFFFFFu, 0x13579BDFu })
            foreach (uint a3 in new[] { 0u, 0xFFFFFFFFu, 0x2468ACE0u })
            {
                uint target = Md4CollisionEngine.D3Target(raw, a3, true);
                Check((target & d3Required) == d3Required &&
                    (target & d3Cleared) == 0 &&
                    (target & d3Aligned) == (a3 & d3Aligned),
                    "d3 path sets bits 20, 21, 25 and aligns the selector bits");
                uint nonMulti = Md4CollisionEngine.D3Target(raw, a3, false);
                uint multiOnly = (1u << 15) | (1u << 18);
                Check((nonMulti & multiOnly) == (raw & multiOnly),
                    "d3 non-multi route preserves optional alignment bits");
            }
        Check(Md4CollisionEngine.NaitoShieldMask == 0x41827FFFu,
            "Naito shield enumerates bits 0-14, 17, 23, 24 and 30");
        uint c3Set = (1u << 16) | (1u << 29);
        uint c3Clear = (1u << 15) | (1u << 18) | (1u << 19) |
            (1u << 20) | (1u << 21) | (1u << 22) | (1u << 25);
        uint b3Set = (1u << 15) | (1u << 18) | (1u << 20) |
            (1u << 21) | (1u << 25) | (1u << 26) | (1u << 27);
        uint b3Clear = (1u << 16) | (1u << 19) | (1u << 29) | (1u << 31);
        uint a4Set = (1u << 15) | (1u << 18) | (1u << 29);
        uint a4Clear = (1u << 16) | (1u << 22) | (1u << 25) | (1u << 31);
        foreach (uint raw in new[] { 0u, 0xFFFFFFFFu, 0x13579BDFu })
            foreach (uint reference in new[] { 0u, 0xFFFFFFFFu, 0x2468ACE0u })
            {
                uint c3 = Md4CollisionEngine.C3Target(raw, reference, true, true);
                Check((c3 & c3Set) == c3Set && (c3 & c3Clear) == 0 &&
                    (c3 & ((1u << 31) | Md4CollisionEngine.NaitoShieldMask)) ==
                    (reference & ((1u << 31) | Md4CollisionEngine.NaitoShieldMask)),
                    "c3 source path and Naito shield alignment");
                uint b3 = Md4CollisionEngine.B3Target(raw, reference, true);
                Check((b3 & b3Set) == b3Set && (b3 & b3Clear) == 0 &&
                    (b3 & (1u << 22)) == (reference & (1u << 22)),
                    "b3 source path and c3 alignment");
                uint a4 = Md4CollisionEngine.A4Target(raw, reference, true, true);
                Check((a4 & a4Set) == a4Set && (a4 & a4Clear) == 0 &&
                    (a4 & Md4CollisionEngine.NaitoShieldMask) == 0 &&
                    (a4 & ((1u << 26) | (1u << 28))) ==
                    (reference & ((1u << 26) | (1u << 28))),
                    "a4 source path, b3 alignment, and Naito shield clear");
            }
        foreach (byte[] block in new[] { new byte[64],
            Enumerable.Range(0, 64).Select(i => (byte)i).ToArray(),
            Enumerable.Repeat((byte)255, 64).ToArray() })
        {
            uint[] manualWords = Md4CollisionEngine.DecodeBlockWordsManual(block);
            Check(manualWords.SequenceEqual(Md4CollisionEngine.DecodeBlockWords(block)) &&
                Md4CollisionEngine.SnapshotWordsManual(manualWords).SequenceEqual(block) &&
                Md4CollisionEngine.SnapshotWordsManual(manualWords).SequenceEqual(
                    Md4CollisionEngine.SnapshotWords(manualWords)),
                "MD4 source manual/native little-endian block round trip");
            Check(Solution7_55.ApplyWangDifferentialManual(block).SequenceEqual(
                Solution7_55.ApplyWangDifferential(block)),
                "manual Wang differential across carry boundaries");
        }
        Check(Md4CollisionEngine.DecodeBlockWordsManual(
                [0x12, 0x34, 0x56, 0x78, ..new byte[60]])[0] == 0x78563412u,
            "MD4 source byte order");
        Md4Result md4 = Solution7_55.Solve();
        uint[] generatedWords = new uint[16];
        for (int word = 0; word < 16; word++)
            for (int offset = 0; offset < 4; offset++)
                generatedWords[word] |= (uint)md4.Generated.Left[4 * word + offset] << (8 * offset);
        uint[] baselineFirstRound = Md4FirstRoundRepair.FirstRoundOutputs(md4.Generated.Left);
        Check(Md4FirstRoundRepair.RoundTwoB5(md4.Generated.Left) == 0x316d3580u,
            "C# b5 matches the independent Python 48-step replay");
        byte[] preparedB5 = (byte[])md4.Generated.Left.Clone();
        foreach ((int index, int delta) in new[]
            { (10, -(1 << 7)), (12, 1 << 18), (14, 1 << 18) })
        {
            uint word = BitConverter.ToUInt32(preparedB5, 4 * index);
            uint changed = unchecked(word + (uint)delta);
            for (int offset = 0; offset < 4; offset++)
                preparedB5[4 * index + offset] = (byte)(changed >> (8 * offset));
        }
        byte[] correctedB5 = Md4FirstRoundRepair.CorrectB5HighBitWithM10(preparedB5);
        Check(correctedB5.SequenceEqual(md4.Generated.Left),
            "guarded m10 correction recreates the generated MD4 block");
        uint[] preparedB5Steps = Md4FirstRoundRepair.FirstRoundOutputs(preparedB5);
        uint[] correctedB5Steps = Md4FirstRoundRepair.FirstRoundOutputs(correctedB5);
        Check((preparedB5Steps[10] ^ correctedB5Steps[10]) == 1u << 18 &&
            preparedB5Steps.AsSpan(11).SequenceEqual(correctedB5Steps.AsSpan(11)) &&
            (Md4FirstRoundRepair.RoundTwoB5(preparedB5) ^
                Md4FirstRoundRepair.RoundTwoB5(correctedB5)) == 1u << 31,
            "guarded m10 correction preserves the trace through c5 and flips b5");
        bool rejectedB5 = false;
        try { Md4FirstRoundRepair.CorrectB5HighBitWithM10(md4.Generated.Left); }
        catch (ArgumentException) { rejectedB5 = true; }
        Check(rejectedB5, "m10 correction rejects absent selector guards");
        Random b5Rng = new(0xB5);
        int acceptedB5 = 0;
        for (int sample = 0; sample < 512; sample++)
        {
            byte[] block = new byte[64];
            b5Rng.NextBytes(block);
            byte[] corrected;
            try { corrected = Md4FirstRoundRepair.CorrectB5HighBitWithM10(block); }
            catch (ArgumentException) { continue; }
            uint[] before = Md4FirstRoundRepair.FirstRoundOutputs(block);
            uint[] after = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
            Check((before[10] ^ after[10]) == 1u << 18 &&
                before.AsSpan(11).SequenceEqual(after.AsSpan(11)) &&
                ((Md4FirstRoundRepair.RoundTwoB5(block) ^
                    Md4FirstRoundRepair.RoundTwoB5(corrected)) & (1u << 31)) != 0,
                "m10 correction rejoins and flips b5 on guarded random blocks");
            for (int word = 0; word < 16; word++)
                if (word is not (10 or 12 or 14))
                    Check(block.AsSpan(4 * word, 4).SequenceEqual(
                        corrected.AsSpan(4 * word, 4)),
                        "m10 correction changes only its three paper words");
            acceptedB5++;
        }
        Check(acceptedB5 >= 10, "random m10 fixtures exercised guarded route");
        byte[] preparedB5Bit28 = Convert.FromHexString(
            "D4DE15EF8570FF89939BC5C3C88D30079E34DD15675D2F293FEA844028289A1C6" +
            "B303486344AD957432415F274FD4470727B9ACBE11FFF4C5A0DB81CCA437CB7");
        byte[] expectedB5Bit28 = Convert.FromHexString(
            "D4DE15EF8570FF89939BC5C3C88D30079E34DD15675D2F293FEA844028289A1C6" +
            "B303486344AD957532415F274FD447072FB99CBE11FFF4C5A8DB71CCA437CB7");
        Check(Md4FirstRoundRepair.CorrectB5BitWithM10(preparedB5Bit28, 28)
            .SequenceEqual(expectedB5Bit28), "Python/C# production m10 bit-28 fixture parity");
        Random b5Bit28Rng = new(0xB528);
        int acceptedB5Bit28 = 0;
        for (int sample = 0; sample < 512; sample++)
        {
            byte[] block = new byte[64];
            b5Bit28Rng.NextBytes(block);
            byte[] corrected;
            try { corrected = Md4FirstRoundRepair.CorrectB5BitWithM10(block, 28); }
            catch (ArgumentException) { continue; }
            uint[] before = Md4FirstRoundRepair.FirstRoundOutputs(block);
            uint[] after = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
            Check((before[10] ^ after[10]) == 1u << 15 &&
                before.AsSpan(11).SequenceEqual(after.AsSpan(11)) &&
                ((Md4FirstRoundRepair.RoundTwoB5(block) ^
                    Md4FirstRoundRepair.RoundTwoB5(corrected)) & (1u << 28)) != 0,
                "m10 bit-28 correction rejoins on guarded random blocks");
            acceptedB5Bit28++;
        }
        Check(acceptedB5Bit28 >= 10, "random m10 bit-28 fixtures exercised guarded route");
        byte[] preparedB5Bit29 = Convert.FromHexString(
            "642E8537329E587304685C500D064E8C36D3908139631966720392AC530CA604" +
            "1008F75C473B9882AA5E7EA7DF8307DA2437EF1A4699FEAC5031BFD9401C55BF");
        byte[] expectedB5Bit29 = Convert.FromHexString(
            "642E8537329E587304685C500D064E8C36D3908139631966720392AC530CA604" +
            "1008F75C473B9882AA5E7EA7DF8307FA2437EE1A4699FEAC5031BFD9401C54BF");
        Check(Md4FirstRoundRepair.CorrectB5Bit29WithM11(preparedB5Bit29)
            .SequenceEqual(expectedB5Bit29), "Python/C# production m11 fixture parity");
        byte[] oldM11GuardCounterexample = Convert.FromHexString(
            "5251DE2FBE98A6015DF7A45CA1CB9637CBB8EF57B2A8548EDC053EFBA8ECA13" +
            "A2CF2A581CDD5B2EBCD3D3B898E9BAF8EDFBAB21FF0C1C257A3C42B8FB957AE1F");
        uint[] oldM11Steps = Md4FirstRoundRepair.FirstRoundOutputs(oldM11GuardCounterexample);
        const uint m11Mask = 1u << 16;
        Check((oldM11Steps[11] & m11Mask) == 0 &&
            (oldM11Steps[12] & m11Mask) == 0 &&
            (oldM11Steps[13] & m11Mask) != 0 &&
            (oldM11Steps[10] & m11Mask) != 0 &&
            (oldM11Steps[9] & m11Mask) != 0,
            "m11 counterexample passes old guards but violates d3 guard");
        bool rejectedOldM11Guard = false;
        try { Md4FirstRoundRepair.CorrectB5Bit29WithM11(oldM11GuardCounterexample); }
        catch (ArgumentException) { rejectedOldM11Guard = true; }
        Check(rejectedOldM11Guard, "m11 correction rejects incomplete old guards");
        Random b5Bit29Rng = new(0xB529);
        int acceptedB5Bit29 = 0;
        int rejectedB5Bit29 = 0;
        for (int sample = 0; sample < 512; sample++)
        {
            byte[] block = new byte[64];
            b5Bit29Rng.NextBytes(block);
            byte[] corrected;
            try { corrected = Md4FirstRoundRepair.CorrectB5Bit29WithM11(block); }
            catch (ArgumentException) { rejectedB5Bit29++; continue; }
            uint[] before = Md4FirstRoundRepair.FirstRoundOutputs(block);
            uint[] after = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
            Check((before[11] ^ after[11]) == 1u << 16 &&
                before.AsSpan(12).SequenceEqual(after.AsSpan(12)) &&
                ((Md4FirstRoundRepair.RoundTwoB5(block) ^
                    Md4FirstRoundRepair.RoundTwoB5(corrected)) & (1u << 29)) != 0,
                "m11 correction rejoins and flips b5 on guarded random blocks");
            for (int word = 0; word < 16; word++)
                if (word is not (11 or 12 or 15))
                    Check(block.AsSpan(4 * word, 4).SequenceEqual(
                        corrected.AsSpan(4 * word, 4)),
                        "m11 correction changes only its three paper words");
            acceptedB5Bit29++;
        }
        Check(acceptedB5Bit29 >= 8 && rejectedB5Bit29 > 0,
            "random m11 fixtures exercised guarded route and rejection");
        foreach (int start in new[] { 0, 4, 8, 11 })
        {
            uint changedWord = generatedWords[start] ^ 1u;
            byte[] repaired = Md4FirstRoundRepair.RepairAfterWord(
                md4.Generated.Left, start, changedWord);
            uint[] repairedSteps = Md4FirstRoundRepair.FirstRoundOutputs(repaired);
            for (int step = start + 1; step < 16; step++)
                Check(repairedSteps[step] == baselineFirstRound[step],
                    "four-word MD4 repair rejoins first-round path");
            for (int offset = 4 * (start + 5); offset < 64; offset++)
                Check(repaired[offset] == md4.Generated.Left[offset],
                    "four-word MD4 repair preserves later message words");
            if (start == 0)
                Check(Convert.ToHexString(repaired).Equals(
                    "369D4F2450FC4D6ED38FB83756BE8FA035637697AA3C4A9EC8A273C85F92B6C" +
                    "4C8CA120AD9D8E64B9B6D2B05EC63A11161A95CE2AF24642E02FC86301C176A80",
                    StringComparison.Ordinal), "Python/C# generic MD4 repair parity");
        }
        uint targetA5 = Md4FirstRoundRepair.RoundTwoA5(md4.Generated.Left) ^ 0x80000000u;
        byte[] forcedA5 = Md4FirstRoundRepair.ForceA5(md4.Generated.Left, targetA5);
        Check(Md4FirstRoundRepair.RoundTwoA5(forcedA5) == targetA5,
            "exact second-round a5 targeting");
        uint[] forcedFirstRound = Md4FirstRoundRepair.FirstRoundOutputs(forcedA5);
        for (int step = 5; step < 16; step++)
            Check(forcedFirstRound[step] == baselineFirstRound[step],
                "a5 targeting preserves full first-round state");
        Check(Convert.ToHexString(forcedA5).Equals(
            "379D4F1461FC4D6ECB8FB8B75FBE8F202E637617AA3C4A9EC8A273C85F92B6C" +
            "4C8CA120AD9D8E64B9B6D2B05EC63A11161A95CE2AF24642E02FC86301C176A80",
            StringComparison.Ordinal), "Python/C# exact a5 repair parity");
        uint[] baselineSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(
            md4.Generated.Left);
        uint[] wantedSecond = [baselineSecond[0] ^ 0x80000000u,
            baselineSecond[1] ^ 0x40000000u, baselineSecond[2] ^ 0x20000000u];
        byte[] d5Only = Md4FirstRoundRepair.ForceD5(md4.Generated.Left, wantedSecond[1]);
        byte[] c5Only = Md4FirstRoundRepair.ForceC5(md4.Generated.Left, wantedSecond[2]);
        uint[] d5Outputs = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(d5Only);
        uint[] c5Outputs = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(c5Only);
        Check(d5Outputs[0] == baselineSecond[0] && d5Outputs[1] == wantedSecond[1],
            "exact d5 targeting preserves a5");
        Check(c5Outputs[0] == baselineSecond[0] &&
            c5Outputs[1] == baselineSecond[1] && c5Outputs[2] == wantedSecond[2],
            "exact c5 targeting preserves a5 and d5");
        byte[] forcedFirstThree = Md4FirstRoundRepair.ForceFirstThree(
            md4.Generated.Left, wantedSecond[0], wantedSecond[1], wantedSecond[2]);
        Check(Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(forcedFirstThree)
            .SequenceEqual(wantedSecond), "all first three second-round targets forced");
        uint[] forcedThreeFirstRound = Md4FirstRoundRepair.FirstRoundOutputs(forcedFirstThree);
        for (int step = 12; step < 16; step++)
            Check(forcedThreeFirstRound[step] == baselineFirstRound[step],
                "three-step correction preserves final first-round state");
        Check(Convert.ToHexString(forcedFirstThree).Equals(
            "379D4F1461FC4D6ECB8FB8B75FBE8F202D637695A23C4A8EE4A273D86392B6B" +
            "4C8CA224AFCD8E64ABB6DAB88F363A10F88A9DC61AF24642E02FC86301C176A80",
            StringComparison.Ordinal), "Python/C# three-step MD4 repair parity");
        int validA6 = 0, invalidA6 = 0;
        foreach (byte[] block in new[] { md4.Generated.Left,
            new byte[64], Enumerable.Range(0, 64).Select(i => (byte)i).ToArray() })
        {
            uint m1 = 0;
            for (int offset = 0; offset < 4; offset++)
                m1 |= (uint)block[4 + offset] << (8 * offset);
            uint[] initialFirst = Md4FirstRoundRepair.FirstRoundOutputs(block);
            uint initialB5 = Md4FirstRoundRepair.RoundTwoB5(block);
            for (int bit = 0; bit < 32; bit++)
            {
                byte[] corrected;
                try
                {
                    corrected = Md4FirstRoundRepair.RepairM1ForA6(block, m1 ^ (1u << bit));
                }
                catch (ArgumentException)
                {
                    invalidA6++;
                    continue;
                }
                validA6++;
                uint[] correctedFirst = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
                for (int step = 2; step < 16; step++)
                    Check(correctedFirst[step] == initialFirst[step],
                        "a6 correction rejoins the first round");
                Check(Md4FirstRoundRepair.RoundTwoB5(corrected) == initialB5,
                    "a6 correction preserves the second round through b5");
                uint target = Md4FirstRoundRepair.RoundTwoA6(corrected);
                Check(Md4FirstRoundRepair.ForceA6(block, target).SequenceEqual(corrected),
                    "a6 inverse targeting agrees with skipped-m4 repair");
                if (block == md4.Generated.Left && bit == 1)
                    Check(Convert.ToHexString(corrected).Equals(
                        "379D4F2462FC4D6ECB8FB8375EBD8FA02D637697AA3B4A9EC8A273C85F92B6C" +
                        "4C8CA120AD9D8E64B9B6D2B05EC63A11161A95CE2AF24642E02FC86301C176A80",
                        StringComparison.Ordinal), "Python/C# a6 correction parity");
            }
            foreach (int outputBit in new[] { 28, 29, 31 })
            {
                int d1Bit = (outputBit + 4) % 32;
                if ((initialFirst[3] & (1u << d1Bit)) == 0)
                {
                    bool rejected = false;
                    try { Md4FirstRoundRepair.NaitoA6BitCorrection(block, outputBit); }
                    catch (ArgumentException) { rejected = true; }
                    Check(rejected, "Naito a6 rejects a missing b1 protection bit");
                    continue;
                }
                byte[] paperStyle = Md4FirstRoundRepair.NaitoA6BitCorrection(block, outputBit);
                uint[] paperFirst = Md4FirstRoundRepair.FirstRoundOutputs(paperStyle);
                Check((paperFirst[1] ^ initialFirst[1]) == (1u << d1Bit),
                    "Naito signed m1 update toggles only the intended d1 bit");
                for (int step = 2; step < 16; step++)
                    Check(paperFirst[step] == initialFirst[step],
                        "Naito a6 correction rejoins the first round");
                Check(Md4FirstRoundRepair.RoundTwoB5(paperStyle) == initialB5,
                    "Naito a6 correction preserves b5");
                if (block == md4.Generated.Left && outputBit == 29)
                    Check(Convert.ToHexString(paperStyle).Equals(
                        "379D4F2460FC4D72CB8FB8375CBE8FA02D637697A83C4A9EC8A273C85F92B6C" +
                        "4C8CA120AD9D8E64B9B6D2B05EC63A11161A95CE2AF24642E02FC86301C176A80",
                        StringComparison.Ordinal), "Python/C# Naito signed a6 step parity");
            }
        }
        Check(validA6 > 0 && invalidA6 > 0, "a6 correction checks both a2 outcomes");
        int validD6 = 0, invalidD6 = 0, signedD6 = 0;
        foreach (byte[] block in new[] { md4.Generated.Left,
            new byte[64], Enumerable.Range(0, 64).Select(i => (byte)i).ToArray() })
        {
            uint m5 = 0;
            for (int offset = 0; offset < 4; offset++)
                m5 |= (uint)block[20 + offset] << (8 * offset);
            uint[] originalFirst = Md4FirstRoundRepair.FirstRoundOutputs(block);
            uint originalA6 = Md4FirstRoundRepair.RoundTwoA6(block);
            for (int bit = 0; bit < 32; bit++)
            {
                byte[] corrected;
                try { corrected = Md4FirstRoundRepair.RepairM5ForD6(block, m5 ^ (1u << bit)); }
                catch (ArgumentException) { invalidD6++; continue; }
                validD6++;
                uint[] correctedFirst = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
                for (int step = 6; step < 16; step++)
                    Check(correctedFirst[step] == originalFirst[step],
                        "d6 correction rejoins the first round");
                Check(Md4FirstRoundRepair.RoundTwoA6(corrected) == originalA6,
                    "d6 correction preserves the second round through a6");
                uint target = Md4FirstRoundRepair.RoundTwoD6(corrected);
                Check(Md4FirstRoundRepair.ForceD6(block, target).SequenceEqual(corrected),
                    "d6 inverse targeting agrees with skipped-m8 repair");
            }
            if ((originalFirst[7] & (1u << 30)) == 0)
            {
                bool rejected = false;
                try { Md4FirstRoundRepair.NaitoD6BitCorrection(block); }
                catch (ArgumentException) { rejected = true; }
                Check(rejected, "Naito d6 rejects a missing b2 protection bit");
                continue;
            }
            signedD6++;
            byte[] paperStyle = Md4FirstRoundRepair.NaitoD6BitCorrection(block);
            uint[] paperFirst = Md4FirstRoundRepair.FirstRoundOutputs(paperStyle);
            Check((paperFirst[5] ^ originalFirst[5]) == (1u << 30),
                "Naito signed m5 update toggles only the intended d2 bit");
            for (int step = 6; step < 16; step++)
                Check(paperFirst[step] == originalFirst[step],
                    "Naito d6 correction rejoins the first round");
            Check(Md4FirstRoundRepair.RoundTwoA6(paperStyle) == originalA6,
                "Naito d6 correction preserves a6");
            if (block == md4.Generated.Left)
                Check(Convert.ToHexString(paperStyle).Equals(
                    "379D4F2460FC4D6ECB8FB8375EBE8FA02D637697AA3CCA9EC8A273885F92B68" +
                    "4C8CA120AD9D8E60B9B6D2B05EC63A11161A95CE2AF24642E02FC86301C176A80",
                    StringComparison.Ordinal), "Python/C# Naito signed d6 step parity");
        }
        Check(validD6 > 0 && invalidD6 > 0 && signedD6 > 0,
            "d6 correction checks both a3 outcomes and signed protection");
        int validC6 = 0, invalidC6 = 0, signedC6 = 0;
        foreach (byte[] block in new[] { md4.Generated.Left,
            new byte[64], Enumerable.Range(0, 64).Select(i => (byte)i).ToArray() })
        {
            uint m9 = 0;
            for (int offset = 0; offset < 4; offset++)
                m9 |= (uint)block[36 + offset] << (8 * offset);
            uint[] originalFirst = Md4FirstRoundRepair.FirstRoundOutputs(block);
            uint originalD6 = Md4FirstRoundRepair.RoundTwoD6(block);
            for (int bit = 0; bit < 32; bit++)
            {
                byte[] corrected;
                try { corrected = Md4FirstRoundRepair.RepairM9ForC6(block, m9 ^ (1u << bit)); }
                catch (ArgumentException) { invalidC6++; continue; }
                validC6++;
                uint[] correctedFirst = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
                for (int step = 10; step < 16; step++)
                    Check(correctedFirst[step] == originalFirst[step],
                        "c6 correction rejoins the first round");
                Check(Md4FirstRoundRepair.RoundTwoD6(corrected) == originalD6,
                    "c6 correction preserves the second round through d6");
                uint target = Md4FirstRoundRepair.RoundTwoC6(corrected);
                Check(Md4FirstRoundRepair.ForceC6(block, target).SequenceEqual(corrected),
                    "c6 inverse targeting agrees with skipped-m12 repair");
            }
            foreach (int outputBit in new[] { 28, 29 })
            {
                int d3Bit = outputBit - 2;
                if ((originalFirst[11] & (1u << d3Bit)) == 0)
                {
                    bool rejected = false;
                    try { Md4FirstRoundRepair.NaitoC6BitCorrection(block, outputBit); }
                    catch (ArgumentException) { rejected = true; }
                    Check(rejected, "Naito c6 rejects a missing b3 protection bit");
                    continue;
                }
                signedC6++;
                byte[] paperStyle = Md4FirstRoundRepair.NaitoC6BitCorrection(block, outputBit);
                uint[] paperFirst = Md4FirstRoundRepair.FirstRoundOutputs(paperStyle);
                Check((paperFirst[9] ^ originalFirst[9]) == (1u << d3Bit),
                    "Naito signed m9 update toggles only the intended d3 bit");
                for (int step = 10; step < 16; step++)
                    Check(paperFirst[step] == originalFirst[step],
                        "Naito c6 correction rejoins the first round");
                Check(Md4FirstRoundRepair.RoundTwoD6(paperStyle) == originalD6,
                    "Naito c6 correction preserves d6");
                if (block == md4.Generated.Left && outputBit == 28)
                    Check(Convert.ToHexString(paperStyle).Equals(
                        "379D4F2460FC4D6ECB8FB8375EBE8FA02D637697AA3C4A9EC8A273C85F92B6C" +
                        "4C8CA120AD9D8EE4B9B6D2B09EC63A11161A95CE2AF24642A02FC86301C176A80",
                        StringComparison.Ordinal), "Python/C# Naito signed c6 step parity");
            }
        }
        Check(validC6 > 0 && invalidC6 > 0 && signedC6 > 0,
            "c6 correction checks both a4 outcomes and signed protection");
        byte[] preparedC6Bit32 = Md4FirstRoundRepair.RepairAfterWord(
            md4.Generated.Left, 6, unchecked(generatedWords[6] - (1u << 11)));
        uint[] preparedC6First = Md4FirstRoundRepair.FirstRoundOutputs(preparedC6Bit32);
        Check(((preparedC6First[6] | preparedC6First[7] | preparedC6First[8]) &
            (1u << 22)) == 0, "c6 bit-32 fixture has the prepared first-round guards");
        Check(((preparedC6First[4] ^ preparedC6First[5]) & (1u << 22)) == 0,
            "c6 bit-32 fixture preserves the d2/a2 equality guard");
        Check(((Md4FirstRoundRepair.RoundTwoC6(preparedC6Bit32) ^
            Md4FirstRoundRepair.RoundTwoD6(preparedC6Bit32)) & (1u << 31)) == 0,
            "c6 bit-32 fixture begins with the wrong high-bit relation");
        byte[] correctedC6Bit32 = Md4FirstRoundRepair.NaitoC6Bit32Correction(
            preparedC6Bit32);
        Check(correctedC6Bit32.SequenceEqual(md4.Generated.Left),
            "Python/C# c6 bit-32 internal-collision round-trip parity");
        bool missingC6GuardRejected = false;
        try { Md4FirstRoundRepair.NaitoC6Bit32Correction(md4.Generated.Left); }
        catch (ArgumentException) { missingC6GuardRejected = true; }
        Check(missingC6GuardRejected, "c6 bit-32 correction rejects missing guards");
        byte[] preparedC5Bit29 = (byte[])md4.Generated.Left.Clone();
        uint preparedM14Bit29 = unchecked(generatedWords[14] - (1u << 8));
        for (int offset = 0; offset < 4; offset++)
            preparedC5Bit29[56 + offset] = (byte)(preparedM14Bit29 >> (8 * offset));
        byte[] correctedC5Bit29 = Md4FirstRoundRepair.NaitoC5Bit29Correction(
            preparedC5Bit29);
        Check(correctedC5Bit29.SequenceEqual(md4.Generated.Left),
            "Python/C# c5 bit-29 m14 round-trip parity");
        uint[] c5Bit29FirstBefore = Md4FirstRoundRepair.FirstRoundOutputs(preparedC5Bit29);
        uint[] c5Bit29FirstAfter = Md4FirstRoundRepair.FirstRoundOutputs(correctedC5Bit29);
        uint[] c5Bit29SecondBefore = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(
            preparedC5Bit29);
        uint[] c5Bit29SecondAfter = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(
            correctedC5Bit29);
        Check((c5Bit29FirstAfter[14] ^ c5Bit29FirstBefore[14]) == (1u << 19) &&
            c5Bit29FirstAfter[15] == c5Bit29FirstBefore[15] &&
            c5Bit29SecondAfter[0] == c5Bit29SecondBefore[0] &&
            c5Bit29SecondAfter[1] == c5Bit29SecondBefore[1] &&
            ((c5Bit29SecondAfter[2] ^ c5Bit29SecondBefore[2]) & (1u << 28)) != 0 &&
            ((c5Bit29SecondAfter[2] ^ c5Bit29SecondAfter[1]) & (1u << 28)) == 0,
            "c5 bit-29 guards preserve b4/a5/d5 and flip the target bit");
        bool missingC5Bit29GuardRejected = false;
        try { Md4FirstRoundRepair.NaitoC5Bit29Correction(md4.Generated.Left); }
        catch (ArgumentException) { missingC5Bit29GuardRejected = true; }
        Check(missingC5Bit29GuardRejected, "c5 bit-29 correction rejects missing guards");
        byte[] unguardedC5Bit29 = (byte[])md4.Generated.Left.Clone();
        uint unguardedM14 = unchecked(generatedWords[14] + (1u << 8));
        for (int offset = 0; offset < 4; offset++)
            unguardedC5Bit29[56 + offset] = (byte)(unguardedM14 >> (8 * offset));
        uint[] unguardedFirst = Md4FirstRoundRepair.FirstRoundOutputs(unguardedC5Bit29);
        uint[] unguardedSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(
            unguardedC5Bit29);
        uint[] generatedSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(
            md4.Generated.Left);
        Check(unguardedFirst[15] != baselineFirstRound[15] &&
            unguardedSecond[0] != generatedSecond[0] &&
            unguardedSecond[1] != generatedSecond[1],
            "the missing c4 guard changes protected b4/a5/d5 under the old m14 edit");
        Random c5Bit29Rng = new(0xC529);
        int acceptedC5Bit29 = 0;
        for (int trial = 0; trial < 512; trial++)
        {
            byte[] block = new byte[64];
            c5Bit29Rng.NextBytes(block);
            byte[] corrected;
            try { corrected = Md4FirstRoundRepair.NaitoC5Bit29Correction(block); }
            catch (ArgumentException) { continue; }
            uint[] oldFirst = Md4FirstRoundRepair.FirstRoundOutputs(block);
            uint[] newFirst = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
            uint[] oldSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(block);
            uint[] newSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(corrected);
            Check((newFirst[14] ^ oldFirst[14]) == (1u << 19) &&
                newFirst[15] == oldFirst[15] && newSecond[0] == oldSecond[0] &&
                newSecond[1] == oldSecond[1] &&
                ((newSecond[2] ^ oldSecond[2]) & (1u << 28)) != 0 &&
                ((newSecond[2] ^ newSecond[1]) & (1u << 28)) == 0,
                "c5 bit-29 correction works on guarded random blocks");
            acceptedC5Bit29++;
        }
        Check(acceptedC5Bit29 >= 4, "random c5 bit-29 fixtures exercised guarded route");
        uint signedM8 = (baselineFirstRound[8] & (1u << 23)) != 0
            ? unchecked(generatedWords[8] - (1u << 20))
            : unchecked(generatedWords[8] + (1u << 20));
        byte[] preparedC5M8Bit29 = Md4FirstRoundRepair.RepairAfterWord(
            md4.Generated.Left, 8, signedM8);
        Check(Convert.ToHexString(preparedC5M8Bit29) ==
            "379D4F2460FC4D6ECB8FB8375EBE8FA02D637697AA3C4A9EC8A273C85F92B6C" +
            "4C8CA020AD9D8E64B9B6DAB05EC63A11161A9DCE2AF24642E02FC86301C176A80",
            "signed m8 bit-29 prepared block matches Python and Lean");
        Check(Md4FirstRoundRepair.CorrectC5BitWithM8(preparedC5M8Bit29, 29)
            .SequenceEqual(md4.Generated.Left),
            "signed m8 bit-29 repair round-trips to the generated block");
        byte[] correctedC5M8Bit30 = Md4FirstRoundRepair.CorrectC5BitWithM8(
            md4.Generated.Left, 30);
        Check(Convert.ToHexString(correctedC5M8Bit30) ==
            "379D4F2460FC4D6ECB8FB8375EBE8FA02D637697AA3C4A9EC8A273C85F92B6C" +
            "4C8CAF209D9D8E64C9B6D2B06EC63A11161A95CE3AF24642E02FC86301C176A80",
            "signed m8 bit-30 correction matches the Python fixture");
        bool c5M8AlreadyHolds = false;
        try { Md4FirstRoundRepair.CorrectC5BitWithM8(md4.Generated.Left, 29); }
        catch (ArgumentException) { c5M8AlreadyHolds = true; }
        Check(c5M8AlreadyHolds, "signed m8 correction rejects a satisfied target");
        Random c5M8Rng = new(0xC58);
        foreach (int outputBit in new[] { 29, 30 })
        {
            int acceptedM8 = 0;
            for (int trial = 0; trial < 128; trial++)
            {
                byte[] block = new byte[64];
                c5M8Rng.NextBytes(block);
                byte[] corrected;
                try { corrected = Md4FirstRoundRepair.CorrectC5BitWithM8(block, outputBit); }
                catch (ArgumentException) { continue; }
                uint[] oldFirst = Md4FirstRoundRepair.FirstRoundOutputs(block);
                uint[] newFirst = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
                uint[] oldSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(block);
                uint[] newSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(corrected);
                for (int step = 0; step < 16; step++)
                    if (step != 8)
                        Check(newFirst[step] == oldFirst[step],
                            "signed m8 repair preserves all other round-one outputs");
                Check((newFirst[8] ^ oldFirst[8]) == (1u << (outputBit - 6)) &&
                    newSecond[0] == oldSecond[0] && newSecond[1] == oldSecond[1] &&
                    ((newSecond[2] ^ oldSecond[2]) & (1u << outputBit)) != 0 &&
                    (outputBit == 29
                        ? ((newSecond[2] ^ newSecond[1]) & (1u << 29)) == 0
                        : (newSecond[2] & (1u << 30)) != 0),
                    "signed m8 repair rejoins and flips c5 on random blocks");
                acceptedM8++;
            }
            Check(acceptedM8 >= 32, "random signed m8 fixtures exercised both c5 bits");
        }
        foreach ((int oldBit, string sourceHex, string expectedHex) in new[]
        {
            (0,
                "F94C2BBE011E82061A551474B15DDBC908579149DC69C43040BD819E6983D0E1" +
                "87E9F007A2938E2D42C849CCEC316B07B0390F8342976E897F6269BF7ED521E9",
                "F94C2BBE411E82061A551474B15DDBC908379149DC49C43040BD819E6983D0E1" +
                "87E9F007A2938E2D42C849CCEC316B07B0390F8342976E897F6269BF7ED521E9"),
            (1,
                "1B8476C851B6F15C5632448C46A6AB9F1BADBF34F259A64800DFE2D1C31DAB6D" +
                "451A605D2269DBA2F4212418C8BC7C6FDCEB76FCBD278CD8309487A5C5873B85",
                "1B8476C811B6F15C5632448C46A6AB9F1BCDBF34F279A64800DFE2D1C31DAB6D" +
                "451A605D2269DBA2F4212418C8BC7C6FDCEB76FCBD278CD8309487A5C5873B85")
        })
        {
            byte[] source = Convert.FromHexString(sourceHex);
            byte[] corrected = Md4FirstRoundRepair.CorrectD5Bit18WithM1(source);
            Check(Convert.ToHexString(corrected) == expectedHex,
                "signed d5 correction matches Python's exact fixture");
            uint[] oldFirst = Md4FirstRoundRepair.FirstRoundOutputs(source);
            uint[] newFirst = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
            uint[] oldSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(source);
            uint[] newSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(corrected);
            Check(((oldFirst[1] >> 13) & 1) == oldBit &&
                (oldFirst[1] ^ newFirst[1]) == (1u << 13),
                "signed d5 correction handles both m1 directions");
            for (int step = 0; step < 16; step++)
                if (step != 1)
                    Check(newFirst[step] == oldFirst[step],
                        "signed d5 correction preserves all other round-one outputs");
            Check(newSecond[0] == oldSecond[0] &&
                ((newSecond[1] ^ oldSecond[1]) & (1u << 18)) != 0 &&
                ((newSecond[1] ^ newSecond[0]) & (1u << 18)) == 0,
                "signed d5 correction preserves a5 and reaches the target");
        }
        Random d5Rng = new(0xD519);
        int[] acceptedD5 = new int[2];
        for (int trial = 0; trial < 512; trial++)
        {
            byte[] block = new byte[64];
            d5Rng.NextBytes(block);
            byte[] corrected;
            try { corrected = Md4FirstRoundRepair.CorrectD5Bit18WithM1(block); }
            catch (ArgumentException) { continue; }
            uint[] oldFirst = Md4FirstRoundRepair.FirstRoundOutputs(block);
            uint[] newFirst = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
            uint[] newSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(corrected);
            acceptedD5[(oldFirst[1] & (1u << 13)) == 0 ? 0 : 1]++;
            for (int step = 0; step < 16; step++)
                if (step != 1)
                    Check(newFirst[step] == oldFirst[step],
                        "random signed d5 correction preserves other round-one outputs");
            Check((newFirst[1] ^ oldFirst[1]) == (1u << 13) &&
                ((newSecond[1] ^ newSecond[0]) & (1u << 18)) == 0,
                "random signed d5 correction reaches the target");
        }
        Check(acceptedD5[0] >= 4 && acceptedD5[1] >= 4,
            "random blocks exercise both signed d5 correction directions");
        int c5M6FallbackFixtures = 0;
        foreach ((int outputBit, string sourceHex, string expectedHex) in new[]
        {
            (25,
                "EF12CFDA5178392733B97D7336E472EC8512CEB21048BCD0819DC6DCD783E85B" +
                "02F757A5E4128484C49CBF09E115208F726EEAB239E939EA7EB14A5EF0381C40",
                "EF12CFDA5178392733B97D7336E472EC8512CEB2104ABCD0819DC6DCD783E85B" +
                "02F756A5E4128384C49CBF09E115208F726EEAB239E939EA7EB14A5EF0381C40"),
            (26,
                "FBF13A816AC7E8EC326FB4FAE95992E6C2EED0A2DA9E2EAB715DE83D6643BB8D" +
                "8806B221CE4E365F017A9A1BE47C96A93C519B316D4CEBD39F3183F783CDBAEA",
                "FBF13A816AC7E8EC326FB4FAE95992E6C2EED0A2DAA22EAB715DE83D6643BB8D" +
                "8806B021CE4E345F017A9A1BE47C96A93C519B316D4CEBD39F3183F783CDBAEA"),
            (25,
                "EB34CD89AF4524780FC1299ECDB9B970CB7CC65960F6778F9E750E3355EF9156" +
                "F561E1EE73B538B0C8E36C554A88887376FB2439DEE6C5344ED13481155DA77C",
                "EB34CD89AF4524780FC1299ECDB9B970CB7CC65960F8778F9E750F3355EF9156" +
                "F561E0EE73B537B0C8E36C554A88887376FB2439DEE6C5344ED13481155DA77C"),
            (26,
                "B551177DEC2A08D5422DE2122B45A58CA2F422E90387B7A8D084635E2EDEAE18" +
                "6F9A10551BEB93F743291A54D7910A040737B1B3EC45395321862F6522602DE5",
                "B551177DEC2A08D5422DE2122B45A58CA2F422E9038BB7A8D084655E2EDEAE18" +
                "6F9A0E551BEB91F743291A54D7910A040737B1B3EC45395321862F6522602DE5")
        })
        {
            byte[] source = Convert.FromHexString(sourceHex);
            byte[] corrected = Md4FirstRoundRepair.CorrectC5BitWithM5(source, outputBit);
            Check(Convert.ToHexString(corrected) == expectedHex,
                "guarded m5/m8/m9 correction matches Python's exact fixture");
            uint[] oldFirst = Md4FirstRoundRepair.FirstRoundOutputs(source);
            uint[] newFirst = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
            uint bit = 1u << (outputBit - 9);
            if (((oldFirst[4] ^ oldFirst[3]) & bit) != 0)
            {
                Check(BitConverter.ToUInt32(source, 24) != BitConverter.ToUInt32(corrected, 24),
                    "selector-mismatch fixture changes m6 through the inverse fallback");
                c5M6FallbackFixtures++;
            }
            uint[] oldSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(source);
            uint[] newSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(corrected);
            for (int step = 0; step < 16; step++)
                if (step != 5)
                    Check(newFirst[step] == oldFirst[step],
                        "guarded m5 route preserves all other round-one outputs");
            Check((newFirst[5] ^ oldFirst[5]) == (1u << (outputBit - 9)) &&
                newSecond[0] == oldSecond[0] && newSecond[1] == oldSecond[1] &&
                ((newSecond[2] ^ oldSecond[2]) & (1u << outputBit)) != 0 &&
                ((newSecond[2] ^ newSecond[1]) & (1u << outputBit)) == 0,
                "guarded m5 route rejoins and corrects c5");
            bool badD2Rejected = false;
            try { Md4FirstRoundRepair.CorrectC5BitWithM5(corrected, outputBit); }
            catch (ArgumentException) { badD2Rejected = true; }
            Check(badD2Rejected, "guarded m5 route rejects changed d2");
        }
        Check(c5M6FallbackFixtures == 2, "both c5 bits exercise the m6 fallback");
        Random c5M5Rng = new(0xC525);
        foreach (int outputBit in new[] { 25, 26 })
        {
            int acceptedM5 = 0;
            for (int trial = 0; trial < 512; trial++)
            {
                byte[] block = new byte[64];
                c5M5Rng.NextBytes(block);
                byte[] corrected;
                try { corrected = Md4FirstRoundRepair.CorrectC5BitWithM5(block, outputBit); }
                catch (ArgumentException) { continue; }
                uint[] oldFirst = Md4FirstRoundRepair.FirstRoundOutputs(block);
                uint[] newFirst = Md4FirstRoundRepair.FirstRoundOutputs(corrected);
                uint[] newSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(corrected);
                for (int step = 0; step < 16; step++)
                    if (step != 5)
                        Check(newFirst[step] == oldFirst[step],
                            "random guarded m5 route preserves the other round-one outputs");
                Check((newFirst[5] ^ oldFirst[5]) == (1u << (outputBit - 9)) &&
                    ((newSecond[2] ^ newSecond[1]) & (1u << outputBit)) == 0,
                    "random guarded m5 route reaches c5 target");
                acceptedM5++;
            }
            Check(acceptedM5 >= 4, "random fixtures exercise each guarded m5 bit");
        }
        byte[] preparedC5Bit32 = (byte[])md4.Generated.Left.Clone();
        uint preparedM14 = unchecked(generatedWords[14] - (1u << 10));
        for (int offset = 0; offset < 4; offset++)
            preparedC5Bit32[56 + offset] = (byte)(preparedM14 >> (8 * offset));
        uint[] preparedC5First = Md4FirstRoundRepair.FirstRoundOutputs(preparedC5Bit32);
        uint[] preparedC5RoundTwo = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(
            preparedC5Bit32);
        Check((preparedC5First[14] & (1u << 21)) == 0 &&
            ((preparedC5First[13] ^ preparedC5First[12]) & (1u << 21)) == 0 &&
            ((preparedC5First[15] ^ preparedC5First[13]) & (1u << 21)) == 0 &&
            ((preparedC5RoundTwo[0] ^ preparedC5First[15]) & (1u << 21)) == 0 &&
            (preparedC5RoundTwo[2] & (1u << 30)) != 0 &&
            ((preparedC5RoundTwo[2] ^ preparedC5RoundTwo[1]) & (1u << 31)) != 0,
            "c5 bit-32 fixture satisfies all Table 3 carry and shielding guards");
        byte[] correctedC5Bit32 = Md4FirstRoundRepair.NaitoC5Bit32Correction(
            preparedC5Bit32);
        Check(correctedC5Bit32.SequenceEqual(md4.Generated.Left),
            "Python/C# c5 bit-32 Table 3 round-trip parity");
        uint[] correctedC5RoundTwo = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(
            correctedC5Bit32);
        Check(preparedC5RoundTwo[2] == 0xdeb9a78e &&
            correctedC5RoundTwo[2] == 0x1eb9a78f &&
            unchecked(correctedC5RoundTwo[2] - preparedC5RoundTwo[2]) == 0x40000001,
            "Table 3 full-word increment can include a rotated carry bit");
        byte[] noCarryC5 = Md4FirstRoundRepair.RepairAfterWord(
            preparedC5Bit32, 8, generatedWords[8] ^ (1u << 20));
        Check((Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(noCarryC5)[2] &
            (1u << 30)) == 0, "c5 negative fixture lacks the carry bit");
        bool missingC5CarryRejected = false;
        try { Md4FirstRoundRepair.NaitoC5Bit32Correction(noCarryC5); }
        catch (ArgumentException error) when (error.Message.Contains("carry guard"))
        { missingC5CarryRejected = true; }
        Check(missingC5CarryRejected, "c5 bit-32 correction requires the carry guard");
        bool missingC5GuardRejected = false;
        try { Md4FirstRoundRepair.NaitoC5Bit32Correction(md4.Generated.Left); }
        catch (ArgumentException) { missingC5GuardRejected = true; }
        Check(missingC5GuardRejected, "c5 bit-32 correction rejects missing guards");
        foreach ((int m11Bit, uint changedB5, uint m12Delta, string expected) in new[]
        {
            (29, 1u << 29, unchecked(0u - (1u << 16)),
                 "379D4F2460FC4D6ECB8FB8375EBE8FA02D637697AA3C4A9EC8A273C85F92B6C" +
                 "4C8CA120AD9D8E64B9B6D2B05EC63A13161A95BE2AF24642E02FC86301C176980"),
            (30, 1u << 31, 1u << 18,
                 "379D4F2460FC4D6ECB8FB8375EBE8FA02D637697AA3C4A9EC8A273C85F92B6C" +
                 "4C8CA120AD9D8E64B9B6D2B05EC63A15161A960E2AF24682E02FC8A301C177080")
        })
        {
            byte[] altered = Md4FirstRoundRepair.RepairAfterWord(
                md4.Generated.Left, 11, generatedWords[11] ^ (1u << m11Bit));
            Check(Convert.ToHexString(altered).Equals(expected, StringComparison.Ordinal),
                "Python/C# concrete m11-to-b5 repair parity");
            uint alteredM12 = 0;
            for (int offset = 0; offset < 4; offset++)
                alteredM12 |= (uint)altered[48 + offset] << (8 * offset);
            Check(unchecked(alteredM12 - generatedWords[12]) == m12Delta,
                "m11 repair gives the certified signed m12 delta");
            uint[] alteredFirst = Md4FirstRoundRepair.FirstRoundOutputs(altered);
            for (int step = 12; step < 16; step++)
                Check(alteredFirst[step] == baselineFirstRound[step],
                    "m11 repair preserves final first-round state");
            uint[] alteredSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(altered);
            Check(alteredSecond.SequenceEqual(baselineSecond),
                "m11 repair preserves a5, d5 and c5");
            Check((Md4FirstRoundRepair.RoundTwoB5(altered) ^
                Md4FirstRoundRepair.RoundTwoB5(md4.Generated.Left)) == changedB5,
                "m11-to-b5 change matches the concrete independent certificate");
        }
        foreach (byte[] block in new[] { md4.Generated.Left, new byte[64],
            Enumerable.Range(0, 64).Select(i => (byte)i).ToArray() })
        {
            uint originalM11 = 0;
            for (int offset = 0; offset < 4; offset++)
                originalM11 |= (uint)block[44 + offset] << (8 * offset);
            uint originalB5 = Md4FirstRoundRepair.RoundTwoB5(block);
            uint[] originalFirst = Md4FirstRoundRepair.FirstRoundOutputs(block);
            uint[] originalSecond = Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(block);
            for (int bit = 0; bit < 32; bit++)
            {
                byte[] repaired = Md4FirstRoundRepair.RepairAfterWord(
                    block, 11, originalM11 ^ (1u << bit));
                uint[] repairedFirst = Md4FirstRoundRepair.FirstRoundOutputs(repaired);
                for (int step = 12; step < 16; step++)
                    Check(repairedFirst[step] == originalFirst[step],
                        "m11 repair preserves all later first-round steps");
                Check(Md4FirstRoundRepair.FirstThreeSecondRoundOutputs(repaired)
                    .SequenceEqual(originalSecond),
                    "m11 repair preserves the pre-b5 second-round state");
                bool sameM12 = repaired.AsSpan(48, 4).SequenceEqual(block.AsSpan(48, 4));
                Check((Md4FirstRoundRepair.RoundTwoB5(repaired) == originalB5) == sameM12,
                    "b5 is unchanged exactly when repaired m12 is unchanged");
            }
        }
        int[] freeInputBits = [4, 5, 11, 13, 14, 15, 16, 17, 18, 19, 20, 21,
            22, 23, 24, 25, 26, 27, 30];
        uint allFreeMask = 0;
        foreach (int inputBit in freeInputBits)
        {
            uint bitMask = 1u << ((19 + inputBit) % 32);
            allFreeMask |= bitMask;
            byte[] candidate = Md4FirstRoundRepair.NaitoMaskedB3Candidate(
                md4.Generated.Left, bitMask);
            Check(Md4FirstRoundRepair.NaitoIncrementalB3Candidate(
                md4.Generated.Left, bitMask).SequenceEqual(candidate),
                "incremental and inverse Naito candidate routes agree");
            uint[] outputs = Md4FirstRoundRepair.FirstRoundOutputs(candidate);
            Check(outputs[11] == (baselineFirstRound[11] ^ bitMask),
                "direct Naito candidate changes the requested b3 bit");
            for (int step = 12; step < 16; step++)
                Check(outputs[step] == baselineFirstRound[step],
                    "direct Naito candidate preserves a4 through b4");
        }
        Check((allFreeMask & (baselineFirstRound[10] ^ baselineFirstRound[9])) == 0 &&
            (allFreeMask & baselineFirstRound[12]) == 0 &&
            (allFreeMask & baselineFirstRound[13]) == allFreeMask,
            "all Naito free bits satisfy the a4/d4/c4 preservation conditions");
        byte[] combinedCandidate = Md4FirstRoundRepair.NaitoMaskedB3Candidate(
            md4.Generated.Left, allFreeMask);
        Check(Md4FirstRoundRepair.NaitoIncrementalB3Candidate(
            md4.Generated.Left, allFreeMask).SequenceEqual(combinedCandidate),
            "incremental full-mask Naito candidate agrees with inverse route");
        for (uint index = 0; index < 64; index++)
        {
            uint mask = unchecked(((index * 0x9e3779b9u) ^ (index << 7)) & allFreeMask);
            Check(Md4FirstRoundRepair.NaitoIncrementalB3Candidate(
                md4.Generated.Left, mask).SequenceEqual(
                Md4FirstRoundRepair.NaitoMaskedB3Candidate(md4.Generated.Left, mask)),
                "incremental and inverse routes agree on mixed Naito masks");
        }
        Check(Convert.ToHexString(combinedCandidate).Equals(
            "379D4F2460FC4D6ECB8FB8375EBE8FA02D637697AA3C4A9EC8A273C85F92B6C" +
            "4C8CA120AD9D8E64B9B6D2B05FC3B1CD961A95CE2AF24642E02FC863045DBEBBF",
            StringComparison.Ordinal), "Python/C# direct 19-bit Naito candidate parity");
        bool rejectedMask = false;
        try
        {
            Md4FirstRoundRepair.NaitoMaskedB3Candidate(md4.Generated.Left, 1u << 19);
        }
        catch (ArgumentException)
        {
            rejectedMask = true;
        }
        Check(rejectedMask, "inadmissible Naito mask is rejected");
        // Flipping one bit in Naito's random starting block forces the
        // production modifier into its 19-bit fallback and succeeds at 7.
        byte[] fallbackSource = Convert.FromHexString(
            "369DCE24A0FC4DDEC38FB8A35C9E9F9CAD86EE92B0E8C9A220A0F388698A36C5" +
            "C83C500EF968230CBF57FF782A76A121B8AF18D0E931A4DA82F38B30A1186A80");
        byte[] fallbackPrepared = Convert.FromHexString(
            "369D8B34A0FC2D6EC38FB8B55EBE901C3D43A615A9904D9ECA9AF3445F92361BC" +
            "8BE88095957F5CB9633AB06AB73A1A1AFA55B9E6364605982FA8430A5086900");
        byte[] fallbackExpected = Convert.FromHexString(
            "369D8B34A0FC2D6EC38FB8B55EBE901C3D43A615A9904D9ECA9AF3445F92361BC" +
            "8BE88095957F5CB9633AB06DB7BA1A1AFA55B9E6364605982FA8430A508E9BE");
        byte[] fallbackFirstRound = Convert.FromHexString(
            "369DCE2460FC4D5EC38FB8335CBE989C3D63EE92B0ACCDA2CA9AF3885F92361FC" +
            "8BE8A0E5957E70B0633AB06AB73A181AF25619E6364606182768930A5086A00");
        byte[] fallbackAfterA5 = Convert.FromHexString(
            "369D8B3460FC2D60C38FB8B55CBE901C3D630615B0ACCDA2CA9AF3885F92361FC" +
            "8BE8A0E5957E70B0633AB06AB73A181AF25619E6364606182768930A5086A00");
        byte[] fallbackBeforeC5 = Convert.FromHexString(
            "369D8B34A0FC2D60C38FB8B55CBE901C3D43A615B08CCD9DCA9AF3845F92361BC" +
            "8BE8A095957E70B0633AB06AB73A181AF25619E6364606182768930A5086A00");
        byte[] fallbackAfterC5 = Convert.FromHexString(
            "369D8B34A0FC2D60C38FB8B55CBE901C3D43A615B090CD9DCA9AF3845F92361BC" +
            "8BE88095957E50B0633AB06AB73A181AF25619E63646061827A8930A5086A00");
        byte[] fallbackAfterB5 = Convert.FromHexString(
            "369D8B34A0FC2D60C38FB8B55CBE901C3D43A615B090CD9DCA9AF3845F92361BC" +
            "8BE88095957E50B9633AB06AB73A1A1AFA55B9E6364606182FA8430A5086900");
        byte[] fallbackAfterA6 = Convert.FromHexString(
            "369D8B34A0FC2D6EC38FB8B55EBE901C3D43A615A990CD9DCA9AF3845F92361BC" +
            "8BE88095957E50B9633AB06AB73A1A1AFA55B9E6364606182FA8430A5086900");
        byte[] fallbackAfterD6 = Convert.FromHexString(
            "369D8B34A0FC2D6EC38FB8B55EBE901C3D43A615A9904D9ECA9AF3445F92361BC" +
            "8BE88095957E5CB9633AB06AB73A1A1AFA55B9E6364606182FA8430A5086900");
        byte[] earlySource = (byte[])fallbackSource.Clone();
        earlySource[0] ^= 1;
        var unexpectedFallback = new List<(string Stage, byte[] Block)>();
        Check(Md4CollisionEngine.WangsAttack(earlySource, true, true,
            (stage, block) => unexpectedFallback.Add((stage, block)))!
                .SequenceEqual(md4.Generated.Left) &&
            unexpectedFallback.Where(item =>
                !item.Stage.StartsWith("c5_", StringComparison.Ordinal) &&
                !item.Stage.StartsWith("b5_", StringComparison.Ordinal))
                .Select(item => item.Stage).SequenceEqual(new[]
            {
                "first_round", "after_a5", "before_c5", "after_c5",
                "after_b5", "after_a6", "after_d6", "after_c6"
            }),
            "published Naito starting block takes early branch");
        var observedFallback = new List<(string Stage, byte[] Block)>();
        Check(Md4CollisionEngine.WangsAttack(fallbackSource, true, true,
            (stage, block) => observedFallback.Add((stage, block)))!
            .SequenceEqual(fallbackExpected), "Naito fallback host selects index seven");
        (string Stage, byte[] Block)[] expectedFallbackStages =
        [
            ("first_round", fallbackFirstRound), ("after_a5", fallbackAfterA5),
            ("before_c5", fallbackBeforeC5), ("after_c5", fallbackAfterC5),
            ("after_b5", fallbackAfterB5), ("after_a6", fallbackAfterA6),
            ("after_d6", fallbackAfterD6), ("after_c6", fallbackPrepared),
            ("fallback", fallbackPrepared)
        ];
        var majorFallback = observedFallback.Where(item =>
            !item.Stage.StartsWith("c5_", StringComparison.Ordinal) &&
            !item.Stage.StartsWith("b5_", StringComparison.Ordinal)).ToArray();
        Check(majorFallback.Length == expectedFallbackStages.Length &&
            Enumerable.Range(0, majorFallback.Length).All(index =>
                majorFallback[index].Stage == expectedFallbackStages[index].Stage &&
                majorFallback[index].Block.SequenceEqual(
                    expectedFallbackStages[index].Block)),
            "Naito source-order stages match Lean certificates");
        for (int index = 1; index <= 7; index++)
        {
            uint mask = 0;
            for (int position = 0; position < freeInputBits.Length; position++)
                if ((index & (1 << position)) != 0)
                    mask |= 1u << ((19 + freeInputBits[position]) % 32);
            byte[] trial = Md4FirstRoundRepair.NaitoIncrementalB3Candidate(
                fallbackPrepared, mask);
            uint[] trialWords = new uint[16];
            for (int word = 0; word < 16; word++)
                trialWords[word] = BinaryPrimitives.ReadUInt32LittleEndian(
                    trial.AsSpan(4 * word, 4));
            Check(Md4CollisionEngine.HasWangsConditions(trialWords, true, 8) ==
                (index == 7), "Naito fallback first full-path passing index");
            if (index == 7)
                Check(trial.SequenceEqual(fallbackExpected),
                    "Naito fallback candidate agrees with direct repair");
        }
        Md4Collision zeroCompletion = Solution7_55.GenerateCollision(
            maxAttempts: 0, manualDigest: true);
        Check(zeroCompletion.Attempts == 1 && zeroCompletion.Left.SequenceEqual(
            Convert.FromHexString(
                "F87FFAFF4000E40FFCFFFF8FC03F88FF10FC1B00B8A9FFFF06F57FBFFFFF7FBB" +
                "0084510060E7FB3F8CCFAB482BF0FFF37B9C5F0B3BC4845C8088FBFF3CEE7F00")) &&
            !zeroCompletion.Left.SequenceEqual(zeroCompletion.Right),
            "certified zero-block MD4 completion uses first fallback mask");
        byte[] fallbackPartner = Solution7_55.ApplyWangDifferentialManual(fallbackExpected);
        Check(!fallbackExpected.SequenceEqual(fallbackPartner) &&
            Hashes.Md4DigestManual(fallbackExpected).SequenceEqual(
                Hashes.Md4DigestManual(fallbackPartner)),
            "Naito fallback produces an independently verified collision");
        Check(Md4CollisionEngine.HasWangsConditions(generatedWords, true, 0),
            "generated collision satisfies first-round Wang conditions");
        Check(Md4CollisionEngine.HasWangsConditions(generatedWords, true, 8),
            "generated collision satisfies complete Wang/Naito path conditions");
        Check(Hashes.Md4.Digest(md4.Generated.Left).SequenceEqual(Hashes.Md4.Digest(md4.Generated.Right)),
            "independent MD4 verification");
        Check(Solution7_56.Challenge56(), "RC4 preflight");
        var gap = new ProbabilityGap(7, 160_000);
        Check(Solution7_56.HoeffdingSampleBudget(30, gap) == 147_330_612_245,
            "RC4 calibration-inclusive rational budget");
        Check(Solution7_56.TotalFailureSampleBudget(30, gap) == 626_938_866_939,
            "RC4 conditional two-tail budget");
        Check(Solution7_56.TotalFailureSampleBudget(30,
            new ProbabilityGap(2_608_348_203, BigInteger.Pow(2, 45))) == 218_348_306_783,
            "RC4 published-count conditional budget matches Lean");
        foreach (int length in new[] { 1, 16, 17, 30, 32 })
        {
            BigInteger budget = Solution7_56.HoeffdingSampleBudget(length, gap);
            int histograms = length + (length <= 16 ? 1 : 2);
            int exponent = 128 + BitOperations.Log2((uint)(histograms * 255 - 1)) + 1;
            BigInteger target = (BigInteger)2 * exponent * gap.Denominator * gap.Denominator;
            BigInteger square = gap.Numerator * gap.Numerator;
            Check((budget - 1) * square < target && target <= budget * square,
                "RC4 exact minimal budget inequality");
            BigInteger totalBudget = Solution7_56.TotalFailureSampleBudget(length, gap);
            int ordered = histograms * 256 * 255;
            int twoTailExponent = 129 + BitOperations.Log2((uint)(ordered - 1)) + 1;
            BigInteger margin = totalBudget * gap.Numerator / (2 * gap.Denominator);
            Check(margin * margin >= (BigInteger)2 * totalBudget * twoTailExponent &&
                2 * margin * gap.Denominator <= totalBudget * gap.Numerator,
                "RC4 conditional total-failure margin inequalities");
        }
        Check(Solution7_56.HoeffdingSampleBudget(30,
            new ProbabilityGap(1, BigInteger.Pow(10, 20))) > long.MaxValue,
            "RC4 budget retains arbitrarily large exact integers");
        long[] clearMode = new long[256], ambiguousMode = new long[256];
        clearMode[0] = 1_000;
        ambiguousMode[0] = 501;
        ambiguousMode[1] = 499;
        Check(Solution7_56.ModeIsCertified(clearMode, 2_088_960), "RC4 strong-mode certificate");
        Check(!Solution7_56.ModeIsCertified(ambiguousMode, 2_088_960), "RC4 ambiguous-mode rejection");
        long[] tiedMode = new long[256];
        tiedMode[3] = tiedMode[7] = 9;
        Check(Solution7_56.ModeAndMargin(tiedMode) == (3, 0),
            "RC4 first maximum wins a tie");
        long[] likelihoodCalibration = Enumerable.Repeat(1L, 256).ToArray();
        foreach (var (value, count) in new[] { (0, 100L), (1, 90L), (2, 80L), (4, 70L), (8, 60L) })
            likelihoodCalibration[value] = count;
        long[] likelihoodCiphertext = Enumerable.Range(0, 256)
            .Select(value => likelihoodCalibration[value ^ 42]).ToArray();
        (likelihoodCiphertext[42], likelihoodCiphertext[43]) =
            (likelihoodCiphertext[43], likelihoodCiphertext[42]);
        Check(Solution7_56.CorrelationSampleBudget(new ProbabilityGap(1, 2)) == 18177,
            "RC4 exact correlation conditional budget");
        Check(Solution7_56.CorrelationTotalFailureBudget(new ProbabilityGap(1, 2)) == 72705,
            "RC4 exact correlation total-failure conditional budget");
        long[] pointCiphertext = new long[256], pointCalibration = new long[256];
        pointCiphertext[42] = pointCalibration[0] = 4544;
        Check(Solution7_56.CorrelationIsCertified(pointCiphertext, pointCalibration,
                new ProbabilityGap(1, 8)) &&
            !Solution7_56.CorrelationIsCertified(pointCiphertext, pointCalibration,
                new ProbabilityGap(1, 16)),
            "RC4 data-dependent correlation certificate respects the exact bin radius");
        Check(Solution7_56.ModeAndMargin(likelihoodCiphertext).Mode == 43 &&
            Solution7_56.LikelihoodByte(likelihoodCiphertext, likelihoodCalibration) == 42 &&
            Solution7_56.LikelihoodByteExact(likelihoodCiphertext, likelihoodCalibration) == 42 &&
            Solution7_56.CorrelationByte(likelihoodCiphertext, likelihoodCalibration) == 42,
            "RC4 all-bin estimator overcomes a misleading largest bin");
        Check(Solution7_56.LikelihoodByteExact(likelihoodCiphertext,
            Enumerable.Repeat(1L, 256).ToArray()) == 0 &&
            Solution7_56.CorrelationByte(likelihoodCiphertext,
                Enumerable.Repeat(1L, 256).ToArray()) == 0,
            "RC4 exact likelihood keeps first byte on uniform calibration");
        Check(Solution7_56.RecoverFromLikelihood(
            Enumerable.Repeat(likelihoodCiphertext, 16).ToArray(),
            Enumerable.Repeat(likelihoodCiphertext, 14).ToArray(),
            likelihoodCalibration, likelihoodCalibration, 30)
            .SequenceEqual(Enumerable.Repeat((byte)42, 30)),
            "RC4 all-bin estimator covers z16 and z32 alignments");
        Check(Solution7_56.RecoverFromCorrelation(
            Enumerable.Repeat(likelihoodCiphertext, 16).ToArray(),
            Enumerable.Repeat(likelihoodCiphertext, 14).ToArray(),
            likelihoodCalibration, likelihoodCalibration, 30)
            .SequenceEqual(Enumerable.Repeat((byte)42, 30)),
            "RC4 exact correlation covers z16 and z32 alignments");
        var referenceTable = Solution7_56.ReferenceCounts();
        Check(referenceTable.Z16.Sum() == 1L << 45 && referenceTable.Z32.Sum() == 1L << 45 &&
            Solution7_56.ModeAndMargin(referenceTable.Z16).Mode == 0xf0 &&
            Solution7_56.ModeAndMargin(referenceTable.Z32).Mode == 0xe0,
            "RC4 pinned published reference table");
        Check(Solution7_56.ReferenceObservedGuard(referenceTable.Z16) &&
            Solution7_56.ReferenceObservedGuard(referenceTable.Z32),
            "RC4 reference observable guard accepts published rows");
        var totalMoment16 = Rc4ScoreMoments.CheckTotalRow(referenceTable.Z16, 0);
        var totalMoment32 = Rc4ScoreMoments.CheckTotalRow(referenceTable.Z32, 1);
        Check(totalMoment16.SampleBudgetMet && totalMoment32.SampleBudgetMet &&
            totalMoment16.ObservedGuardPassed && totalMoment32.ObservedGuardPassed &&
            totalMoment16.Checks.Length == 255 && totalMoment32.Checks.Length == 255,
            "RC4 total-profile moment guards accept pinned diagnostic rows");
        long[] tinyCalibration = new long[256];
        tinyCalibration[0] = 2;
        Check(!Rc4ScoreMoments.CheckTotalRow(tinyCalibration, 0).SampleBudgetMet,
            "RC4 total-profile calibration rejects insufficient samples");
        long[] flattenedReference = (long[])referenceTable.Z32.Clone();
        int runnerUp = Enumerable.Range(0, 256).Where(value => value != 0xe0)
            .MaxBy(value => flattenedReference[value]);
        long transfer = (flattenedReference[0xe0] - flattenedReference[runnerUp]) / 2;
        flattenedReference[0xe0] -= transfer;
        flattenedReference[runnerUp] += transfer;
        Check(!Solution7_56.ReferenceObservedGuard(flattenedReference),
            "RC4 reference observable guard rejects a flattened mode");
        long[] alternatingReference = Enumerable.Range(0, 256)
            .Select(value => (1L << 37) + (value % 2 == 0 ? 180_000_000L : -180_000_000L))
            .ToArray();
        alternatingReference[0] += 3_000_000_000;
        long quotient = 3_000_000_000 / 255, remainder = 3_000_000_000 % 255;
        for (int value = 1; value < 256; value++)
            alternatingReference[value] -= quotient + (value <= remainder ? 1 : 0);
        Check(alternatingReference.Sum() == 1L << 45 &&
            alternatingReference.Min() >= 137_209_261_181 &&
            alternatingReference.Max() <= 142_391_746_746 &&
            Solution7_56.ModeAndMargin(alternatingReference).Margin >= 2_592_348_203 &&
            !Solution7_56.ReferenceObservedGuard(alternatingReference),
            "RC4 reference observable guard rejects excessive XOR distance");
        long[] referencePoint16 = new long[256], referencePoint32 = new long[256];
        referencePoint16[0xf0 ^ 42] = referencePoint32[0xe0 ^ 42] = 100;
        Check(Solution7_56.ReferenceLikelihoodByte(referencePoint16, referenceTable.Z16) == 42 &&
            Solution7_56.ReferenceLikelihoodByte(referencePoint32, referenceTable.Z32) == 42 &&
            Solution7_56.ReferenceIntegerLikelihoodByte(referencePoint16, referenceTable.Z16) == 42 &&
            Solution7_56.ReferenceIntegerLikelihoodByte(referencePoint32, referenceTable.Z32) == 42 &&
            Solution7_56.ReferenceIntegerLikelihoodMargin(referencePoint16, referenceTable.Z16)
                is (42, var positiveMargin) &&
                positiveMargin == BigInteger.Parse("239511791231911855501722866900") &&
            Solution7_56.ReferenceIntegerLikelihoodMargin(new long[256], referenceTable.Z16)
                is (0, var zeroMargin) && zeroMargin == 0 &&
            Solution7_56.RecoverFromReference(
                Enumerable.Repeat(referencePoint16, 16).ToArray(), [referencePoint32],
                referenceTable.Z16, referenceTable.Z32, 17)
                .SequenceEqual(Enumerable.Repeat((byte)42, 17)),
            "RC4 fixed-reference all-bin z16/z32 recovery");
        Check(Solution7_56.ReferenceIntegerWeight(137266888856) ==
            BigInteger.Parse("-99250638622412114771734634") &&
            Solution7_56.ReferenceIntegerWeight(142334119071) ==
            BigInteger.Parse("2772779788175976147973379124"),
            "RC4 eight-term integer-log weights match Python");
        Reject(() => Solution7_56.Solve(estimator: BiasEstimator.Likelihood,
            minimumGap: new ProbabilityGap(1, 1)));
        Reject(() => Solution7_56.Solve(long.MaxValue,
            new Rc4CookieOracle(entropy: new FixedKeyEntropy()),
            estimator: BiasEstimator.Correlation));
        BiasResult likelihoodFixture = Solution7_56.Solve(2,
            new Rc4CookieOracle(entropy: new FixedKeyEntropy()),
            estimator: BiasEstimator.Likelihood);
        Check(likelihoodFixture.Candidate?.SequenceEqual(Solution7_56.Cookie) == true &&
            likelihoodFixture.Recovered is null && !likelihoodFixture.CertifiedEmpirically,
            "RC4 all-bin point-mass fixture stays explicitly uncertified");
        BiasResult correlationFixture = Solution7_56.Solve(2,
            new Rc4CookieOracle(entropy: new FixedKeyEntropy()),
            estimator: BiasEstimator.Correlation);
        Check(correlationFixture.Candidate?.SequenceEqual(Solution7_56.Cookie) == true &&
            correlationFixture.Recovered is null && !correlationFixture.CertifiedEmpirically,
            "RC4 correlation point-mass fixture stays explicitly uncertified");
        BiasResult referenceFixture = Solution7_56.Solve(2,
            new Rc4CookieOracle("A"u8.ToArray(), new FixedKeyEntropy()),
            estimator: BiasEstimator.Reference);
        Check(referenceFixture.Candidate?.Length == 1 &&
            referenceFixture.OracleQueries == 3 &&
            referenceFixture.CalibratedModes is null &&
            referenceFixture.SampleBudgetPerAlignment == 1_016_985_400 &&
            referenceFixture.Recovered is null && !referenceFixture.CertifiedEmpirically &&
            referenceFixture.ReferenceMargins is { Length: 1 } margins && margins[0] >= 0,
            "RC4 fixed-reference route skips calibration and stays uncertified");
        var alignmentOracle = new Rc4CookieOracle(Solution7_56.Cookie, new FixedKeyEntropy());
        var (aligned16, aligned32) = Solution7_56.CollectHistograms(
            alignmentOracle, 2, Solution7_56.Cookie.Length);
        Check(aligned16.Length == 16 && aligned32.Length == 14 && alignmentOracle.Queries == 32,
            "RC4 sixteen-run histogram layout");
        byte[] alignmentKey = Enumerable.Range(1, 16).Select(value => (byte)value).ToArray();
        for (int index = 0; index < 16; index++)
        {
            byte[] request = Enumerable.Repeat((byte)'A', 15 - index).ToArray();
            byte[] ciphertext = Solution7_56.Rc4([.. request, .. Solution7_56.Cookie], alignmentKey);
            Check(aligned16[index].Sum() == 2 && aligned16[index][ciphertext[15]] == 2,
                "RC4 z16 histogram alignment");
            if (index < 14)
                Check(aligned32[index].Sum() == 2 && aligned32[index][ciphertext[31]] == 2,
                    "RC4 z32 histogram alignment");
        }
        BiasResult exploratory = Solution7_56.Solve(2);
        Check(exploratory.Recovered is null && exploratory.Candidate?.Length == Solution7_56.Cookie.Length &&
            !exploratory.CertifiedEmpirically, "RC4 uncertified candidate is not a recovered answer");
        var unitGap = new ProbabilityGap(1, 1);
        foreach (byte[] syntheticSecret in new[]
            { "SEVENTEEN-BYTE!!!"u8.ToArray(), Solution7_56.Cookie })
        {
            BigInteger syntheticBudget = Solution7_56.TotalFailureSampleBudget(syntheticSecret.Length, unitGap);
            Check(syntheticBudget == 1204,
                "RC4 point-mass fixture budget");
            BiasResult synthetic = Solution7_56.Solve((long)syntheticBudget,
                new Rc4CookieOracle(syntheticSecret, new FixedKeyEntropy()), unitGap);
            Check(synthetic.CertifiedEmpirically && synthetic.Recovered?.SequenceEqual(syntheticSecret) == true &&
                synthetic.Candidate?.SequenceEqual(syntheticSecret) == true &&
                synthetic.OracleQueries == 1 + (Math.Min(16, syntheticSecret.Length) + 1) * (long)syntheticBudget,
                "RC4 point-mass fixture recovers all z16 and z32 positions");
        }
        Check(Convert.ToHexStringLower(Solution7_56.Rc4(new byte[16], Convert.FromHexString("0102030405")))
            == "b2396305f03dc027ccc3524a0a1118a8", "RFC 6229 RC4 vector");
        Check(Convert.ToHexStringLower(Solution7_56.Rc4(new byte[32],
                Enumerable.Range(1, 16).Select(value => (byte)value).ToArray())) ==
            "9ac7cc9a609d1ef7b2932899cde41b97" +
            "5248c4959014126a6e8a84f11d1a9e1c", "RFC 6229 128-bit RC4 vector");
        byte[] pivotKey = Enumerable.Range(1, 16).Select(value => (byte)value).ToArray();
        byte[] pivots = Solution7_56.KsaFirstPivots(pivotKey);
        Check(Convert.ToHexStringLower(pivots) == "0103080c15202d3c475a6f8693aecbea" &&
            Solution7_56.KeyFromKsaFirstPivots(pivots).SequenceEqual(pivotKey) &&
            Convert.ToHexStringLower(Solution7_56.KsaFirstPivots(new byte[16])) ==
                "00010305090b111820242e303c495766",
            "RC4 first-16 KSA pivot coordinate bijection");
        byte[] longStream = Solution7_56.Rc4(new byte[272],
            Enumerable.Range(1, 16).Select(value => (byte)value).ToArray());
        Check(Convert.ToHexStringLower(longStream.AsSpan(240, 16)) ==
            "065902e4b620f6cc36c8589f66432f2b" &&
            Convert.ToHexStringLower(longStream.AsSpan(256, 16)) ==
            "d39d566bc6bce3010768151549f3873f",
            "RFC 6229 128-bit RC4 later stream blocks");
        byte[] secondStream = Solution7_56.Rc4(new byte[256],
            Convert.FromHexString("ebb46227c6cc8b37641910833222772a"));
        Check(Convert.ToHexStringLower(secondStream.AsSpan(0, 16)) ==
            "720c94b63edf44e131d950ca211a5a30" &&
            Convert.ToHexStringLower(secondStream.AsSpan(240, 16)) ==
            "b3394a40aabf75cba42282ef25a0059f",
            "RFC 6229 alternate 128-bit RC4 key");
        Check(Reliability.RetryBudget(1003, 1024) == 4282, "Wang retry budget");
        Check(Reliability.RetryBudget(3, 4) == 309, "corrected retry budget");
        Console.WriteLine("Set 7: challenges 49-55 passed; RC4 primitive and estimator passed, statistical recovery pending.");
    }

    private static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException("Set 7 failed: " + label);
    }
    private sealed class FixedKeyEntropy : IEntropy
    {
        public byte[] Bytes(int count)
        {
            if (count != 16) throw new InvalidOperationException("RC4 fixture expects a 128-bit key.");
            return Enumerable.Range(1, 16).Select(value => (byte)value).ToArray();
        }

        public int Below(int bound) => throw new InvalidOperationException("Unexpected bounded fixture draw.");
    }
    private static void Reject(Action action)
    {
        try { action(); }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException("Expected argument rejection.");
    }
}
