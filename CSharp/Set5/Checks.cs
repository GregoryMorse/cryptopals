using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Cryptopals.Set5;

internal static class Set5Checks
{
    public static void Run()
    {
        Check5_33(); Check5_34(); Check5_35(); Check5_36();
        Check5_37(); Check5_38(); Check5_39(); Check5_40();
        Console.WriteLine("Set 5: DH relays, SRP sessions, offline dictionary, RSA and broadcast recovery passed.");
    }
    private static void Check5_33()
    {
        Check(Solution5_33.Challenge33(), "DH reference vectors");
        foreach (int n in new[] { 1, 2, 37, 101 })
            for (int exponent = 0; exponent < 50; exponent++)
                for (int value = -2; value < 20; value++)
                    Check(Arithmetic.ModExp(value, exponent, n) == Arithmetic.Mod(BigInteger.ModPow(value, exponent, n), n), "Modular power");
        Reject(() => Arithmetic.ModExp(2, -1, 37));
        Reject(() => Arithmetic.ModExp(2, 3, 0));
        foreach (BigInteger value in new BigInteger[] { 0, 1, 127, 128, 255, 256, Solution5_33.P })
        {
            Check(Arithmetic.EncodeIntegerManual(value).SequenceEqual(Arithmetic.EncodeInteger(value)),
                "Manual unsigned integer encoding");
            Check(Arithmetic.DecodeIntegerManual(Arithmetic.EncodeIntegerManual(value)) == value,
                "Manual unsigned integer decoding");
        }
        foreach (BigInteger bound in new BigInteger[] { 1, 3, 37, Solution5_33.P, BigInteger.One << 1024 })
            Check(Arithmetic.RandomBelowManual(bound, new FixtureEntropy("Manual sampling"u8.ToArray()))
                == Arithmetic.RandomBelow(bound, new FixtureEntropy("Manual sampling"u8.ToArray())),
                "Manual random rejection sampling");
        var referenceAlice = new DhParticipant(privateExponent: 17, entropy: new FixtureEntropy("Alice"u8.ToArray()));
        var referenceBob = new DhParticipant(privateExponent: 29, entropy: new FixtureEntropy("Bob"u8.ToArray()));
        var manualAlice = new DhParticipant(privateExponent: 17, entropy: new FixtureEntropy("Alice"u8.ToArray()), manual: true);
        var manualBob = new DhParticipant(privateExponent: 29, entropy: new FixtureEntropy("Bob"u8.ToArray()), manual: true);
        referenceAlice.AcceptPeer(referenceBob.Public); referenceBob.AcceptPeer(referenceAlice.Public);
        manualAlice.AcceptPeer(manualBob.Public); manualBob.AcceptPeer(manualAlice.Public);
        byte[] binary = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        Packet referencePacket = referenceAlice.Seal(binary), manualPacket = manualAlice.Seal(binary);
        Check(referencePacket.IV.SequenceEqual(manualPacket.IV)
            && referencePacket.Ciphertext.SequenceEqual(manualPacket.Ciphertext), "Manual DH packet parity");
        Check(manualBob.Open(manualPacket).SequenceEqual(binary)
            && referenceBob.Open(manualPacket).SequenceEqual(binary), "Manual DH decrypt parity");
        var alice = new DhParticipant(privateExponent: 17);
        Reject(() => alice.Seal([]));
        alice.AcceptPeer(2);
        Reject(() => alice.AcceptPeer(2));
        var hardened = new DhParticipant(privateExponent: 17, hardened: true);
        Reject(() => hardened.AcceptPeer(Solution5_33.P));
    }
    private static void Check5_34()
    {
        Check(Solution5_34.Challenge34(), "Public-key substitution");
        byte[] binary = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        var result = Solution5_34.FixtureExchange(new PublicKeyMitm(), message: binary);
        Check(result.Echoed.SequenceEqual(binary) && result.Intercepted.All(data => data.SequenceEqual(binary)), "Binary payload");
        Reject(() => Solution5_34.FixtureExchange(new PublicKeyMitm(), hardened: true));
        var manual = Solution5_34.FixtureExchange(new PublicKeyMitm(manual: true),
            message: binary, manual: true);
        Check(manual.Intercepted.Length == 2 && manual.Intercepted.All(data => data.SequenceEqual(binary)),
            "Manual key-fixing relay reads both packets");
        Reject(() => Solution5_34.FixtureExchange(new PublicKeyMitm(manual: true),
            hardened: true, manual: true));
    }
    private static void Check5_35()
    {
        Check(Solution5_35.Challenge35(), "All generator parity cases");
        foreach (BigInteger generator in new BigInteger[] { 1, Solution5_33.P, Solution5_33.P - 1 })
        {
            Reject(() => Solution5_34.FixtureExchange(new GeneratorMitm(generator), hardened: true));
            Reject(() => Solution5_34.FixtureExchange(new GeneratorMitm(generator, manual: true),
                hardened: true, manual: true));
            foreach (int a in new[] { 1, 2 })
                foreach (int b in new[] { 1, 2 })
                {
                    byte[] binary = [0, 255, 128, 42];
                    var result = Solution5_34.FixtureExchange(new GeneratorMitm(generator), a, b, binary);
                    Check(result.Echoed.SequenceEqual(binary) && result.Intercepted.All(data => data.SequenceEqual(binary)), "Independent participant keys");
                    var manual = Solution5_34.FixtureExchange(
                        new GeneratorMitm(generator, new FixtureEntropy("DH relay"u8.ToArray()), manual: true),
                        a, b, binary, manual: true);
                    Check(manual.Echoed.SequenceEqual(binary) && manual.Intercepted.Length == 2
                        && manual.Intercepted.All(data => data.SequenceEqual(binary)),
                        "Manual generator relay intercepts both directions");
                }
        }
    }
    private static void Check5_36()
    {
        Check(Convert.ToHexString(Sha256Manual.Digest("abc"u8.ToArray())).ToLowerInvariant() ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "FIPS 180-4 SHA-256 abc vector");
        Check(Convert.ToHexString(Sha256Manual.HmacDigest(
            Enumerable.Repeat((byte)0x0b, 20).ToArray(), "Hi There"u8.ToArray())).ToLowerInvariant() ==
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "RFC 4231 HMAC-SHA256 case 1");
        foreach (int length in new[] { 0, 1, 3, 55, 56, 63, 64, 65, 119, 120, 256 })
        {
            byte[] message = Enumerable.Range(0, length).Select(i => (byte)(i * 37 + 11)).ToArray();
            Check(Sha256Manual.Digest(message).SequenceEqual(SHA256.HashData(message)),
                "Manual SHA-256 boundary parity");
            Check((length + Sha256Manual.Padding((ulong)length).Length) % 64 == 0,
                "Manual SHA-256 padding alignment");
        }
        foreach (int keyLength in new[] { 0, 1, 20, 64, 65, 131 })
        {
            byte[] key = Enumerable.Range(0, keyLength).Select(i => (byte)(i * 13)).ToArray();
            foreach (byte[] message in new byte[][] { [], [97], Enumerable.Range(0, 256).Select(i => (byte)i).ToArray() })
                Check(Sha256Manual.HmacDigest(key, message).SequenceEqual(HMACSHA256.HashData(key, message)),
                    "Manual HMAC-SHA256 parity");
        }
        foreach (string password in new[] { "", Solution5_36.Password, "数学 🔑", "café\0pass", new string('a', 129) })
        {
            Check(Arithmetic.EncodeUtf8Manual(password).SequenceEqual(Encoding.UTF8.GetBytes(password)),
                "Manual UTF-8 parity");
            byte[] salt = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
            Check(Solution5_36.PasswordExponentManual(salt, password)
                == Solution5_36.PasswordExponent(salt, password), "Manual SRP password exponent");
            var manualRegistration = Solution5_36.Register("education", password, salt, manual: true);
            var referenceRegistration = Solution5_36.Register("education", password, salt);
            Check(manualRegistration.Verifier == referenceRegistration.Verifier,
                "Manual SRP registration parity");
            var manualServer = new SrpServer(manualRegistration, privateExponent: 379, manual: true);
            var manualClient = new SrpClient("education", password, 271, manual: true);
            var manualSession = manualServer.Begin(manualClient.Hello);
            byte[] manualProof = manualClient.Respond(manualSession.Challenge);
            var referenceServer = new SrpServer(referenceRegistration, privateExponent: 379);
            var referenceClient = new SrpClient("education", password, 271);
            var referenceSession = referenceServer.Begin(referenceClient.Hello);
            Check(manualSession.Challenge.Public == referenceSession.Challenge.Public
                && manualSession.Challenge.Salt.SequenceEqual(referenceSession.Challenge.Salt)
                && manualProof.SequenceEqual(referenceClient.Respond(referenceSession.Challenge))
                && manualSession.Verify(manualProof) && referenceSession.Verify(manualProof)
                && !manualSession.Verify(manualProof), "Manual SRP transcript parity and replay rejection");
            var wrong = new SrpClient("education", password + "!", 271, manual: true);
            var wrongSession = manualServer.Begin(wrong.Hello);
            Check(!wrongSession.Verify(wrong.Respond(wrongSession.Challenge)), "Manual SRP wrong password");
        }
        foreach (BigInteger value in new BigInteger[] { 0, 1, 127, 128, 255, 256, Solution5_33.P })
            Check(Arithmetic.EncodeFieldsManual(value, value + 1).SequenceEqual(
                Arithmetic.EncodeFields(value, value + 1)), "Manual SRP fields parity");
        Reject(() => Arithmetic.EncodeUtf8Manual("\ud800"));
        Check(Solution5_36.Challenge36(), "SRP valid and wrong password");
        var server = Solution5_36.FixtureServer();
        var client = new SrpClient(Solution5_36.Identity, Solution5_36.Password, 271);
        var session = server.Begin(client.Hello);
        byte[] proof = client.Respond(session.Challenge);
        Check(session.Verify(proof) && !session.Verify(proof), "One-use session");
        Reject(() => client.Respond(session.Challenge));
        var failed = server.Begin(client.Hello);
        Check(!failed.Verify([]) && !failed.Verify(proof), "Failed attempt consumes session");
        Reject(() => server.Begin(new("unknown@example.test", 2)));
        var registration = Solution5_36.Register("unicode", "数学 🔑", new byte[16]);
        var unicodeServer = new SrpServer(registration, privateExponent: 379);
        var unicodeClient = new SrpClient("unicode", "数学 🔑", 271);
        var unicodeSession = unicodeServer.Begin(unicodeClient.Hello);
        Check(unicodeSession.Verify(unicodeClient.Respond(unicodeSession.Challenge)), "UTF-8 password");
    }
    private static void Check5_37()
    {
        Check(Solution5_37.Challenge37(), "Zero-key login");
        var vulnerable = Solution5_36.FixtureServer();
        foreach (BigInteger value in new BigInteger[] { 0, Solution5_33.P, 2 * Solution5_33.P, Solution5_33.P * Solution5_33.P })
        {
            Check(Solution5_37.AuthenticateWithoutPassword(vulnerable.Begin, Solution5_36.Identity, value), "Multiples of N");
            Check(Solution5_37.AuthenticateWithoutPassword(
                Solution5_36.FixtureServer(manual: true).Begin, Solution5_36.Identity, value, manual: true),
                "Manual multiples of N");
            Reject(() => Solution5_37.AuthenticateWithoutPassword(
                Solution5_36.FixtureServer(hardened: true).Begin, Solution5_36.Identity, value));
            Reject(() => Solution5_37.AuthenticateWithoutPassword(
                Solution5_36.FixtureServer(hardened: true, manual: true).Begin,
                Solution5_36.Identity, value, manual: true));
        }
        Check(!Solution5_37.AuthenticateWithoutPassword(vulnerable.Begin, Solution5_36.Identity, Solution5_33.P + 1), "Nonmultiple control");
        Check(!Solution5_37.AuthenticateWithoutPassword(
            Solution5_36.FixtureServer(manual: true).Begin, Solution5_36.Identity,
            Solution5_33.P + 1, manual: true), "Manual nonmultiple control");
    }
    private static void Check5_38()
    {
        Check(Solution5_38.Challenge38(), "Offline dictionary");
        var attacker = new DictionaryServer(7, 13, Enumerable.Range(0, 16).Select(i => (byte)i).ToArray());
        var capture = attacker.Capture(new SimpleSrpClient("dictionary", "数学 🔑", 271));
        Check(attacker.Recover(capture, ["wrong", "数学 🔑", "数学 🔑"]).SequenceEqual(["数学 🔑"]), "Chosen nontrivial challenge and deduplication");
        Check(attacker.Recover(capture, ["wrong"]).Length == 0, "Missing password");
        foreach (string password in new[] { "", Solution5_36.Password, "数学 🔑", "café\0pass" })
        {
            byte[] salt = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
            var registration = Solution5_36.Register("dictionary", password, salt);
            var manualRegistration = Solution5_36.Register("dictionary", password, salt, manual: true);
            Check(registration.Verifier == manualRegistration.Verifier, "Manual simplified SRP verifier");
            var server = new SimpleSrpServer(registration, privateExponent: 379, scrambling: 1234567);
            var manualServer = new SimpleSrpServer(manualRegistration,
                privateExponent: 379, scrambling: 1234567, manual: true);
            var client = new SimpleSrpClient("dictionary", password, 271);
            var manualClient = new SimpleSrpClient("dictionary", password, 271, manual: true);
            var session = server.Begin(client.Hello);
            var manualSession = manualServer.Begin(manualClient.Hello);
            byte[] proof = client.Respond(session.Challenge);
            Check(session.Challenge.Public == manualSession.Challenge.Public
                && session.Challenge.Scrambling == manualSession.Challenge.Scrambling
                && session.Challenge.Salt.SequenceEqual(manualSession.Challenge.Salt)
                && manualClient.Respond(manualSession.Challenge).SequenceEqual(proof)
                && session.Verify(proof) && manualSession.Verify(proof)
                && !manualSession.Verify(proof), "Manual simplified SRP transcript and one-use parity");
            foreach (var (b, u) in new (int, int)[] { (1, 1), (7, 13), (379, 1234567) })
            {
                var referenceAttacker = new DictionaryServer(b, u, salt);
                var manualAttacker = new DictionaryServer(b, u, salt, manual: true);
                var referenceCapture = referenceAttacker.Capture(new SimpleSrpClient("dictionary", password, 271));
                var manualCapture = manualAttacker.Capture(new SimpleSrpClient("dictionary", password, 271, manual: true));
                Check(referenceCapture.Hello.Public == manualCapture.Hello.Public
                    && referenceCapture.Challenge.Public == manualCapture.Challenge.Public
                    && referenceCapture.Challenge.Scrambling == manualCapture.Challenge.Scrambling
                    && referenceCapture.Proof.SequenceEqual(manualCapture.Proof),
                    "Manual dictionary public capture parity");
                string[] words = ["wrong", password, password, "also wrong"];
                Check(referenceAttacker.Recover(referenceCapture, words).SequenceEqual([password])
                    && manualAttacker.Recover(manualCapture, words).SequenceEqual([password])
                    && manualAttacker.Recover(manualCapture, ["wrong"]).Length == 0,
                    "Manual dictionary search and deduplication parity");
            }
        }
    }
    private static void Check5_39()
    {
        Check(Solution5_39.Challenge39(), "Textbook RSA");
        for (int a = -17; a < 18; a++)
            for (int b = -17; b < 18; b++)
            {
                var (g, x, y) = Arithmetic.ExtendedGcd(a, b);
                Check(g == BigInteger.GreatestCommonDivisor(a, b) && a * x + b * y == g, "Bézout identity");
            }
        Reject(() => Arithmetic.InvMod(6, 12));
        Reject(() => Arithmetic.InvMod(1, 1));
        var small = RsaPrivateKey.FromPrimes(101, 107);
        for (int message = 0; message < 10807; message++)
            Check(small.DecryptInt(small.Public.EncryptInt(message)) == message, "All RSA residues including nonunits");
        var key = Solution5_39.FixtureKey();
        var manualKey = Solution5_39.FixtureKeyManual();
        Check(manualKey.Public.Modulus == key.Public.Modulus, "Manual RSA fixture parity");
        foreach (byte[] message in new byte[][] { [], [0], [0, 0], [0, 0, 128, 255], Solution5_39.Message })
        {
            RsaCiphertext ciphertext = key.Public.EncryptBytes(message);
            RsaCiphertext manualCiphertext = manualKey.Public.EncryptBytesManual(message);
            Check(ciphertext == manualCiphertext
                && key.DecryptBytes(ciphertext).SequenceEqual(message)
                && manualKey.DecryptBytesManual(manualCiphertext).SequenceEqual(message),
                "Manual RSA byte length and leading zero parity");
        }
        Reject(() => key.Public.EncryptInt(key.Public.Modulus));
        Reject(() => key.DecryptInt(-1));
        Reject(() => key.DecryptBytes(new(0, key.Public.EncryptInt(1))));
        var generated = RsaPrivateKey.Generate(96, entropy: new FixtureEntropy("RSA generation"u8.ToArray()));
        var generatedManual = RsaPrivateKey.Generate(96,
            entropy: new FixtureEntropy("RSA generation"u8.ToArray()), manual: true);
        Check(generated.Public.Modulus.GetBitLength() == 96
            && generatedManual.Public.Modulus == generated.Public.Modulus,
            "Manual RSA prime generation parity");
        foreach (int bits in new[] { 32, 48 })
        {
            byte[] seed = [.. "RSA prime manual"u8.ToArray(), (byte)bits];
            Check(Arithmetic.GeneratePrime(bits, entropy: new FixtureEntropy(seed), manual: true)
                == Arithmetic.GeneratePrime(bits, entropy: new FixtureEntropy(seed)),
                "Manual prime sampling parity");
        }
        Check(!Arithmetic.IsProbablePrime(341550071728321) && !Arithmetic.IsProbablePrime(3825123056546413051), "Strong pseudoprimes");
        Check(Reliability.PrimalityRoundsForTests(1 << 27, 133) == Reliability.PrimalityRounds,
            "whole-challenge Miller-Rabin test budget");
        Check(!PariGpPrimality.IsPrimeProven(BigInteger.One),
            "PARI/GP exact reference rejects one without launching a process");
        string? gpExecutable = Environment.GetEnvironmentVariable("PARI_GP_EXECUTABLE");
        if (!string.IsNullOrWhiteSpace(gpExecutable))
            Check(PariGpPrimality.IsPrimeProven(101, gpExecutable)
                && !PariGpPrimality.IsPrimeProven(561, gpExecutable)
                && RsaPrivateKey.FromPrimes(101, 107,
                    proveWithPariGp: true, gpExecutable: gpExecutable).Public.Modulus == 10807,
                "PARI/GP exact reference prime/composite decisions");
        foreach (bool manual in new[] { false, true })
        {
            Check(PrimalityCertificate.VerifyLucas([101],
                [new LucasNode(101, 2, [2, 2, 5, 5])], manual),
                "generic exact Lucas primality certificate");
            Check(!PrimalityCertificate.VerifyLucas([101],
                [new LucasNode(101, 4, [2, 2, 5, 5])], manual)
                && !PrimalityCertificate.VerifyLucas([101],
                    [new LucasNode(101, 2, [2, 2, 25])], manual),
                "Lucas certificate rejects invalid order and composite factors");
        }
    }
    private static void Check5_40()
    {
        Check(Solution5_40.Challenge40(), "Broadcast recovery");
        var referenceRecords = Solution5_40.FixtureBroadcast();
        var manualRecords = Solution5_40.FixtureBroadcastManual();
        Check(referenceRecords.Length == manualRecords.Length
            && referenceRecords.Zip(manualRecords).All(pair =>
                pair.First.Public.Modulus == pair.Second.Public.Modulus
                && pair.First.Ciphertext == pair.Second.Ciphertext)
            && Solution5_40.RecoverBroadcastManual(manualRecords)
                == Solution5_40.RecoverBroadcast(referenceRecords)
            && Solution5_40.SolveManual().SequenceEqual(Solution5_40.Message),
            "Manual broadcast transcript and exact cube parity");
        for (int value = 0; value < 385; value++)
        {
            BigInteger[] residues = [value % 5, value % 7, value % 11];
            BigInteger[] moduli = [5, 7, 11];
            Check(Solution5_40.ChineseRemainder(residues, moduli) == value
                && Solution5_40.ChineseRemainderManual(residues, moduli) == value,
                "Manual CRT reconstruction");
        }
        Check(Solution5_40.ChineseRemainder([3, 1, 8], [5, 7, 11]) == 8, "Official reduction erratum");
        Check(Arithmetic.IntegerRoot(2703) == 13, "Unreduced sum is not the plaintext cube");
        Reject(() => Solution5_40.ChineseRemainder([1, 1], [6, 9]));
        Reject(() => Solution5_40.ChineseRemainder([5], [5]));
        Reject(() => Solution5_40.RecoverBroadcast([]));
        Reject(() => Solution5_40.RecoverBroadcastManual([]));
        Reject(() => Solution5_40.ChineseRemainderManual([1, 1], [6, 9]));
        Reject(() => Solution5_40.ChineseRemainderManual([5], [5]));
        Reject(() => Solution5_40.RecoverBroadcastManual(
            [new(new RsaPublicKey(5), 4), new(new RsaPublicKey(7), 2),
             new(new RsaPublicKey(11), 9)]));
        foreach (int degree in Enumerable.Range(2, 8))
            foreach (int root in Enumerable.Range(1, 50))
            {
                BigInteger power = BigInteger.Pow(root, degree);
                Check(Arithmetic.IntegerRoot(power, degree) == root, "Exact integer root");
                Check(Arithmetic.IntegerRoot(power - 1, degree) == root - 1, "Adjacent integer root");
            }
    }
    private static void Check(bool condition, string label)
    {
        if (!condition) throw new InvalidOperationException("Set 5 failed: " + label);
    }
    private static void Reject(Action action)
    {
        try { action(); }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException("Expected argument rejection.");
    }
}
