using System.Security.Cryptography;
using System.Text.Json;

namespace Cryptopals.Set4;

internal static class Set4Checks
{
    public static void Run()
    {
        Check4_25();
        Check4_26();
        Check4_27();
        Check4_28();
        Check4_29();
        Check4_30();
        Check4_31();
        Check4_32();
        CheckHttp().GetAwaiter().GetResult();
        Console.WriteLine("Set 4: CTR edits, malleability, IV=key, hash continuation and HMAC timing passed.");
    }
    private static void Check4_25()
    {
        Check(Solution4_25.Challenge25(), "Official complete plaintext");
        var service = new CtrEditService(new byte[16], ulong.MaxValue);
        byte[] plain = Enumerable.Range(0, 257).Select(i => (byte)i).ToArray();
        byte[] cipher = service.Encrypt(plain), saved = (byte[])cipher.Clone();
        Check(service.EncryptManual(plain).SequenceEqual(cipher), "Manual CTR ciphertext parity");
        foreach (int chunk in new[] { 1, 15, 16, 17, 256, 512 })
        {
            Check(Solution4_25.RecoverPlaintext(cipher, service.Edit, chunk).SequenceEqual(plain), "Bounded edits");
            Check(Solution4_25.RecoverPlaintext(cipher, service.EditManual, chunk).SequenceEqual(plain),
                "Manual bounded edits");
        }
        Check(cipher.SequenceEqual(saved), "Edit preserves input");
        Check(service.Edit(cipher, cipher.Length, []).SequenceEqual(cipher), "Empty endpoint edit");
        Check(service.EditManual(cipher, cipher.Length, []).SequenceEqual(cipher), "Manual endpoint edit");
        Reject(() => service.Edit(cipher, -1, []));
        Reject(() => service.Edit(cipher, cipher.Length, [0]));
        Reject(() => Solution4_25.RecoverPlaintext(cipher, (_, _, _) => [], 16));
    }
    private static void Check4_26()
    {
        Check(Solution4_26.Challenge26(), "CTR admin forgery");
        var service = new CtrCommentService(new byte[16]);
        byte[] known = Enumerable.Repeat((byte)'A', Solution4_26.Admin.Length).ToArray();
        byte[] original = service.Encrypt(known), forged = Solution4_26.ForgeAdmin(service.Encrypt);
        Check(forged[..32].SequenceEqual(original[..32]) && forged[44..].SequenceEqual(original[44..]), "Unchanged surrounding bytes");
        Check(!service.IsAdmin(service.Encrypt(Solution4_26.Admin)), "Quoting prevents direct injection");
        Check(service.EncryptManual(known).SequenceEqual(original), "Manual CTR comment parity");
        Check(service.EncryptManual(Solution4_26.Admin).SequenceEqual(service.Encrypt(Solution4_26.Admin)),
            "Manual quoting parity");
        Check(Solution4_26.ForgeAdminManual(service.EncryptManual).SequenceEqual(forged),
            "Manual CTR forgery parity");
        Check(service.IsAdminManual(forged) && !service.IsAdminManual(service.EncryptManual(Solution4_26.Admin)),
            "Manual administrator detection");
        Reject(() => Solution4_26.ForgeAdminManual(_ => [0]));
    }
    private static void Check4_27()
    {
        foreach (byte[] key in new[] { new byte[16], Enumerable.Repeat((byte)255, 16).ToArray(),
            Enumerable.Range(0, 16).Select(i => (byte)i).ToArray() })
        {
            var service = new IvEqualsKeyService(key);
            int calls = 0;
            bool DelayedLeak(byte[] ciphertext)
            {
                calls++;
                if (calls == 1) return true;
                return service.Validate(ciphertext);
            }
            Check(Solution4_27.RecoverKey(service.Encrypt, service.Validate).SequenceEqual(key), "Error-based key recovery");
            Check(Solution4_27.RecoverKeyManual(service.EncryptManual, service.ValidateManual)
                .SequenceEqual(key), "Manual error-based key recovery");
            Check(service.EncryptManual("ordinary ASCII"u8.ToArray())
                .SequenceEqual(service.Encrypt("ordinary ASCII"u8.ToArray())),
                "Manual CBC ciphertext parity");
            Check(Solution4_27.RecoverKey(service.Encrypt, DelayedLeak).SequenceEqual(key), "Second delta retry");
            Reject(() => Solution4_27.RecoverKey(service.Encrypt, _ => true));
            Reject(() => service.Encrypt([128]));
        }
    }
    private static void Check4_28()
    {
        Check(Solution4_28.Challenge28(), "Prefix MAC vector");
        using var reference = JsonDocument.Parse(File.ReadAllText(ChallengeData.PathTo("hash-reference.json")));
        foreach (var vector in reference.RootElement.GetProperty("vectors").EnumerateArray())
        {
            byte[] data = Convert.FromHexString(vector.GetProperty("input_hex").GetString()!);
            foreach (var (spec, name) in new[] { (Hashes.Sha1, "sha1"), (Hashes.Md4, "md4") })
            {
                string expected = vector.GetProperty(name).GetString()!;
                Check(Convert.ToHexStringLower(spec.Digest(data)) == expected, "Independent hash boundary vector");
                if (ReferenceEquals(spec, Hashes.Sha1))
                    Check(Convert.ToHexStringLower(Hashes.Sha1DigestManual(data)) == expected,
                        "Manual SHA-1 independent vector");
                if (ReferenceEquals(spec, Hashes.Md4))
                    Check(Convert.ToHexStringLower(Hashes.Md4DigestManual(data)) == expected,
                        "Manual MD4 independent vector");
                foreach (int cut in new[] { 0, Math.Min(55, data.Length), Math.Min(56, data.Length), data.Length })
                {
                    var context = spec.New().Update(data[..cut]);
                    byte[] partial = context.Digest();
                    Check(context.Digest().SequenceEqual(partial), "Digest does not mutate context");
                    Check(Convert.ToHexStringLower(context.Copy().Update(data[cut..]).Digest()) == expected, "Incremental hash");
                }
            }
        }
        foreach (ulong length in new ulong[] { 0, 1, 55, 56, 63, 64, 119, 120, 255 })
            Check(Hashes.GluePaddingManual(length, true).SequenceEqual(Hashes.GluePadding(length, true))
                && Hashes.GluePaddingManual(length, false).SequenceEqual(Hashes.GluePadding(length, false)),
                "Manual hash padding parity");
        foreach (byte[] key in new[] { Array.Empty<byte>(), new byte[] { 75 },
            Enumerable.Range(0, 32).Select(i => (byte)i).ToArray() })
        {
            var service = new SecretPrefixMacService(key: key);
            byte[] message = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
            byte[] tag = service.SignManual(message);
            Check(tag.SequenceEqual(service.Sign(message)) && service.VerifyManual(message, tag),
                "Manual prefix MAC parity");
            Check(!service.VerifyManual([.. message, (byte)'!'], tag) && !service.VerifyManual(message, tag[..^1]),
                "Manual prefix MAC tamper rejection");
        }
        Reject(() => Hashes.Sha1.New(processed: 1));
        Reject(() => Hashes.Md4.Resume([], new byte[20], 64));
        Reject(() => Hashes.GluePadding(Hashes.Limit, true));
    }
    private static void Check4_29() => CheckExtension(Hashes.Sha1);
    private static void Check4_30() => CheckExtension(Hashes.Md4);
    private static void CheckExtension(HashSpec spec)
    {
        foreach (int keyLength in new[] { 0, 1, 16, 55, 56, 64, 128 })
            foreach (int length in new[] { 0, 55, 56, 63, 64, 120 })
            {
                byte[] key = Enumerable.Range(0, keyLength).Select(i => (byte)i).ToArray();
                byte[] message = Enumerable.Repeat((byte)'x', length).ToArray();
                var service = new SecretPrefixMacService(spec, key);
                byte[] tag = service.Sign(message);
                var result = LengthExtension.Forge(spec, message, tag, Solution4_29.Suffix, service.Verify);
                Check(result.GuessedKeyLength == keyLength && service.Verify(result.Message, result.Signature), "Hidden-prefix length extension");
                {
                    var manual = LengthExtension.ForgeManual(spec, message, service.SignManual(message),
                        Solution4_29.Suffix, service.VerifyManual);
                    Check(manual.GuessedKeyLength == result.GuessedKeyLength
                        && manual.Message.SequenceEqual(result.Message)
                        && manual.Signature.SequenceEqual(result.Signature),
                        "Manual hash length extension parity");
                }
            }
        byte[] hmac = Hmac.Sha1("secret"u8.ToArray(), Solution4_28.Message);
        Reject(() => LengthExtension.Forge(Hashes.Sha1, Solution4_28.Message, hmac, Solution4_29.Suffix,
            (message, signature) => CryptographicOperations.FixedTimeEquals(Hmac.Sha1("secret"u8.ToArray(), message), signature)));
    }
    private static void Check4_31()
    {
        Check(Solution4_31.Challenge31(), "50 ms logical timing recovery");
        foreach (int length in new[] { 0, 1, 20, 63, 64, 65, 80, 129 })
        {
            byte[] key = Enumerable.Repeat((byte)0xaa, length).ToArray(), message = new byte[133];
            Check(Hmac.Sha1(key, message).SequenceEqual(HMACSHA1.HashData(key, message)), "Independent HMAC long-key normalization");
            Check(Hmac.Sha1Manual(key, message).SequenceEqual(Hmac.Sha1(key, message)),
                "Manual HMAC long-key normalization");
        }
        byte[] correct = Hmac.Sha1("secret"u8.ToArray(), "foo"u8.ToArray());
        var service = new HmacTimingService("secret"u8.ToArray(), 5000);
        var transport = new VirtualTimingTransport(service);
        for (int prefix = 0; prefix <= 20; prefix++)
        {
            byte[] candidate = (byte[])correct.Clone();
            if (prefix < 20) candidate[prefix] ^= 1;
            var result = transport.Measure(candidate);
            Check(result.ElapsedUs == 10_000 + 5000 * prefix && result.Accepted == (prefix == 20), "Exact matching-prefix delay");
        }
        Check(!transport.Measure([]).Accepted, "Malformed tag length");
        Reject(() => TimingAttack.RecoverSignature(_ => new(false, 0)));
        var ideal = new VirtualTimingTransport(service, manual: true);
        byte[] recovered = TimingAttack.RecoverSignatureManual(ideal.Measure);
        Check(recovered.SequenceEqual(correct) && ideal.Queries <= 20 * 256 + 1,
            "Ideal full-tag recovery within finite query cap");
    }
    private static void Check4_32()
    {
        foreach (bool manual in new[] { false, true })
        foreach (int bound in new[] { 1, 2, 19, 8001, int.MaxValue })
        {
            System.Numerics.BigInteger size = System.Numerics.BigInteger.One << 192;
            System.Numerics.BigInteger limit = size - size % bound;
            System.Numerics.BigInteger[] accepted =
                [0, 1, (System.Numerics.BigInteger.One << 64) + 17,
                    (System.Numerics.BigInteger.One << 128) +
                        (System.Numerics.BigInteger.One << 64) + 99, limit - 1];
            var source = new WideBlockEntropy(
                limit < size ? [.. accepted, limit] : accepted);
            var sampler = new WideEntropy192(source, manual);
            foreach (System.Numerics.BigInteger word in accepted)
                Check(sampler.Below(bound) == (int)(word % bound),
                    "Wide sampler accepted residues");
            if (limit < size)
            {
                bool exhausted = false;
                try { sampler.Below(bound); }
                catch (InvalidOperationException) { exhausted = true; }
                Check(exhausted, "Wide sampler rejects the top interval");
            }
            Check(source.Calls == accepted.Length + (limit < size ? 1 : 0),
                "Wide sampler fixed draw count");
            Reject(() => sampler.Below(0));
        }
        foreach (bool manual in new[] { false, true })
        foreach ((int cutoff, int samples, bool accepted) in new[]
            { (1, 1025, true), (2, 1025, true), (512, 1025, false),
                (10_241, 1, false) })
        {
            var attacker = new RecordingWideEntropy(manual);
            var noiseSource = new RecordingWideEntropy(manual);
            var noise = new FixtureNoise("unused"u8.ToArray(), entropy: noiseSource);
            int queries = 0;
            TimingMeasurement MeasureTrace(byte[] _)
            {
                queries++;
                long elapsed = noise.Next();
                if (queries == cutoff && !accepted) throw new EndTimingRoundException();
                return new(queries == cutoff && accepted, elapsed);
            }
            if (accepted)
            {
                byte[] tag = manual
                    ? TimingAttack.RecoverSignatureNoisyManual(MeasureTrace,
                        samples: samples, entropy: attacker, attempts: 1)
                    : TimingAttack.RecoverSignature(MeasureTrace,
                        samples: samples, paired: true, entropy: attacker, attempts: 1);
                Check(tag.Length == 20, "Early source trace returns a tag");
            }
            else
            {
                bool stopped = false;
                try
                {
                    if (manual)
                        TimingAttack.RecoverSignatureNoisyManual(MeasureTrace,
                            samples: samples, entropy: attacker, attempts: 1);
                    else
                        TimingAttack.RecoverSignature(MeasureTrace,
                            samples: samples, paired: true, entropy: attacker, attempts: 1);
                }
                catch (EndTimingRoundException) { stopped = true; }
                Check(stopped, "Source trace reaches the selected stop");
            }
            int rounds = cutoff == 10_241 ? 20 : 1;
            Check(queries == cutoff && attacker.Bounds.SequenceEqual(
                Enumerable.Range(0, rounds).SelectMany(_ =>
                    Enumerable.Range(2, 255).Reverse()))
                && noiseSource.Bounds.Count == 2 * cutoff
                && Enumerable.Range(0, cutoff).All(i =>
                    noiseSource.Bounds[2 * i] == 8001 &&
                    noiseSource.Bounds[2 * i + 1] == 19),
                "Wide source streams consume the scheduled prefixes");
        }
        foreach (bool manual in new[] { false, true })
        foreach ((string fault, int rejectAt, int expectedQueries, int[] expectedNoise)
            in new[]
            {
                ("shuffle", 2, 0, Array.Empty<int>()),
                ("jitter", 1, 1, new[] { 8001 }),
                ("outlier", 2, 1, new[] { 8001, 19 }),
            })
        {
            var attackerRaw = new RejectNthWordEntropy(fault == "shuffle" ? rejectAt : -1);
            var noiseRaw = new RejectNthWordEntropy(fault == "shuffle" ? -1 : rejectAt);
            var attacker = new RecordingWideEntropy(manual, attackerRaw);
            var noiseSource = new RecordingWideEntropy(manual, noiseRaw);
            var noise = new FixtureNoise("unused"u8.ToArray(), entropy: noiseSource);
            int queries = 0;
            TimingMeasurement MeasureUntilReject(byte[] _)
            {
                queries++;
                return new(false, noise.Next());
            }
            bool rejected = false;
            try
            {
                if (manual)
                    TimingAttack.RecoverSignatureNoisyManual(MeasureUntilReject,
                        samples: 1025, entropy: attacker, attempts: 1);
                else
                    TimingAttack.RecoverSignature(MeasureUntilReject,
                        samples: 1025, paired: true, entropy: attacker, attempts: 1);
            }
            catch (InvalidOperationException error) when (
                error.Message.Contains("Wide uniform sampling exhausted"))
            {
                rejected = true;
            }
            Check(rejected && queries == expectedQueries &&
                attacker.Bounds.SequenceEqual(fault == "shuffle"
                    ? new[] { 256, 255 } : Enumerable.Range(2, 255).Reverse()) &&
                noiseSource.Bounds.SequenceEqual(expectedNoise) &&
                attackerRaw.Calls == attacker.Bounds.Count &&
                noiseRaw.Calls == noiseSource.Bounds.Count,
                "Wide sampler rejection stops at its consumed source prefix");
        }
        Check(Solution4_32.Challenge32(), "5 ms model with jitter and outliers");
        var service = new HmacTimingService(Solution4_31.Key, 5000);
        var transport = new VirtualTimingTransport(service,
            noise: new FixtureNoise("Timing noise"u8.ToArray()).Next);
        byte[] recovered = TimingAttack.RecoverSignature(transport.Measure,
            samples: 65, paired: true, attempts: 2);
        Check(recovered.SequenceEqual(Convert.FromHexString("c3ee4d7eac8da094501071497c739e1be0ea192e"))
            && service.SecureVerify("foo", recovered) && transport.Queries <= 2_662_402,
            "Noisy fixture recovery within two-attempt query cap");
        Check(TimingAttack.MedianManual([9, 9, 1, 5, 8]) == 8,
            "Manual median order statistic");
        Reject(() => TimingAttack.RecoverSignature(_ => new(false, 0), samples: 2));

        byte[] exact = Enumerable.Range(0, 20).Select(i => (byte)i).ToArray();
        static TimingMeasurement PrefixMeasure(byte[] candidate, byte[] expected)
        {
            int prefix = 0;
            while (prefix < 20 && candidate[prefix] == expected[prefix]) prefix++;
            return new(candidate.SequenceEqual(expected), 10_000 + 5000 * prefix);
        }
        var identity = new IdentityOrderEntropy();
        Check(TimingAttack.RecoverSignature(candidate => PrefixMeasure(candidate, exact),
                samples: 3, paired: true, entropy: identity, attempts: 1).SequenceEqual(exact),
            "Reference paired loop matches exact-prefix model");
        Check(TimingAttack.RecoverSignatureNoisyManual(candidate => PrefixMeasure(candidate, exact),
                samples: 3, entropy: identity, attempts: 1).SequenceEqual(exact),
            "Manual paired loop matches exact-prefix model");
        foreach (bool manual in new[] { false, true })
        {
            int calls = 0;
            TimingMeasurement AcceptFirst(byte[] candidate)
            {
                calls++;
                return new(candidate.SequenceEqual(new byte[20]), 0);
            }
            byte[] first = manual
                ? TimingAttack.RecoverSignatureNoisyManual(AcceptFirst,
                    samples: 1, entropy: identity, attempts: 1)
                : TimingAttack.RecoverSignature(AcceptFirst,
                    samples: 1, paired: true, entropy: identity, attempts: 1);
            Check(first.SequenceEqual(new byte[20]) && calls == 1,
                "Early acceptance returns exact full tag");
            calls = 0;
            byte[]? lastCandidate = null;
            TimingMeasurement RejectAll(byte[] candidate)
            {
                calls++;
                lastCandidate = (byte[])candidate.Clone();
                return new(false, 0);
            }
            if (manual)
                Reject(() => TimingAttack.RecoverSignatureNoisyManual(RejectAll,
                    samples: 1, entropy: identity, attempts: 1));
            else
                Reject(() => TimingAttack.RecoverSignature(RejectAll,
                    samples: 1, paired: true, entropy: identity, attempts: 1));
            Check(calls == 20 * 256 * 2 + 1
                && lastCandidate is not null && lastCandidate.SequenceEqual(new byte[20]),
                "Failed paired pass has exact query cap and first-byte ties");
        }
        foreach (int choice in new[] { 0, 1, 2 })
        foreach (bool manual in new[] { false, true })
        {
            var calls = new List<byte[]>();
            TimingMeasurement MeasureRound(byte[] candidate)
            {
                if (calls.Count == 512) throw new EndTimingRoundException();
                calls.Add((byte[])candidate.Clone());
                return new(false, 0);
            }
            var entropy = new PatternOrderEntropy(choice);
            bool stopped = false;
            try
            {
                if (manual)
                    TimingAttack.RecoverSignatureNoisyManual(MeasureRound,
                        samples: 1, entropy: entropy, attempts: 1);
                else
                    TimingAttack.RecoverSignature(MeasureRound,
                        samples: 1, paired: true, entropy: entropy, attempts: 1);
            }
            catch (EndTimingRoundException) { stopped = true; }
            byte[] order = Enumerable.Range(0, 256).Select(i => calls[2 * i][0]).ToArray();
            Check(stopped && calls.Count == 512
                && order.Order().SequenceEqual(Enumerable.Range(0, 256).Select(i => (byte)i))
                && Enumerable.Range(0, 256).All(i => calls[2 * i + 1][0] == (byte)(order[i] ^ 128))
                && calls.All(candidate => candidate.Length == 20 && candidate.Skip(1).All(value => value == 0)),
                "Paired Fisher-Yates round visits every byte and its control exactly once");
        }
    }
    private sealed class IdentityOrderEntropy : IEntropy
    {
        public byte[] Bytes(int count) => new byte[count];
        public int Below(int bound) => bound - 1;
    }
    private sealed class ZeroWordEntropy : IEntropy
    {
        public byte[] Bytes(int count) => count == 24
            ? new byte[count] : throw new ArgumentException("Expected a 192-bit draw.");
        public int Below(int bound) => throw new InvalidOperationException("Raw bytes expected.");
    }
    private sealed class RecordingWideEntropy(bool manual, IEntropy? source = null) : IEntropy
    {
        private readonly WideEntropy192 _wide = new(source ?? new ZeroWordEntropy(), manual);
        public List<int> Bounds { get; } = [];
        public byte[] Bytes(int count) => _wide.Bytes(count);
        public int Below(int bound)
        {
            Bounds.Add(bound);
            return _wide.Below(bound);
        }
    }
    private sealed class RejectNthWordEntropy(int rejectAt) : IEntropy
    {
        public int Calls { get; private set; }
        public byte[] Bytes(int count)
        {
            if (count != 24) throw new ArgumentException("Expected a 192-bit draw.");
            Calls++;
            var bytes = new byte[count];
            if (Calls == rejectAt) Array.Fill(bytes, (byte)0xff);
            return bytes;
        }
        public int Below(int bound) => throw new InvalidOperationException("Raw bytes expected.");
    }
    private sealed class WideBlockEntropy(params System.Numerics.BigInteger[] words) : IEntropy
    {
        private int _index;
        public int Calls => _index;
        public byte[] Bytes(int count)
        {
            if (count != 24) throw new ArgumentException("Expected a 192-bit draw.");
            byte[] block = words[_index++].ToByteArray(isUnsigned: true, isBigEndian: true);
            byte[] result = new byte[count];
            block.CopyTo(result.AsSpan(count - block.Length));
            return result;
        }
        public int Below(int bound) => throw new InvalidOperationException("Raw bytes expected.");
    }
    private sealed class PatternOrderEntropy(int choice) : IEntropy
    {
        public byte[] Bytes(int count) => throw new InvalidOperationException("Bounded draw expected.");
        public int Below(int bound) => choice switch
        {
            0 => 0,
            1 => bound - 1,
            _ => (bound - 1) / 2,
        };
    }
    private sealed class EndTimingRoundException : Exception;
    private static async Task CheckHttp()
    {
        byte[] key = "HTTP fixture"u8.ToArray();
        var service = new HmacTimingService(key, delayUs: 0);
        await using var app = TimingHttp.CreateApplication(service);
        app.Urls.Add("http://127.0.0.1:0");
        await app.StartAsync();
        try
        {
            string origin = app.Urls.Single();
            using var transport = new HttpTimingTransport(origin);
            Check(transport.Measure(Hmac.Sha1(key, "foo"u8.ToArray())).Accepted, "HTTP valid 200");
            Check(!transport.Measure(new byte[20]).Accepted, "HTTP invalid 500");
            using var client = new HttpClient();
            using var bad = await client.GetAsync(origin + "/test?file=foo&signature=bad");
            Check(bad.StatusCode == System.Net.HttpStatusCode.BadRequest, "HTTP malformed 400");
        }
        finally { await app.StopAsync(); }
    }

    private static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException("Set 4 failed: " + label);
    }
    private static void Reject(Action action)
    {
        try { action(); }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException("Expected argument rejection.");
    }
}
