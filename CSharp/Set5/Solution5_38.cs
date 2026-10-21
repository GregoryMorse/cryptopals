using System.Numerics;
using System.Security.Cryptography;

namespace Cryptopals.Set5;

public sealed record SimpleChallenge(byte[] Salt, BigInteger Public, BigInteger Scrambling);
public sealed record DictionaryCapture(SrpHello Hello, SimpleChallenge Challenge, byte[] Proof);

public sealed class SimpleSrpClient : SrpClient
{
    public SimpleSrpClient(string identity, string password, BigInteger? privateExponent = null, IEntropy? entropy = null, bool manual = false)
        : base(identity, password, privateExponent, entropy, manual) { }

    public byte[] Respond(SimpleChallenge challenge)
    {
        if (Used) throw new ArgumentException("This client login has already produced its proof.");
        Used = true;
        if (challenge.Salt.Length != 16 || challenge.Public <= 0 || challenge.Public >= Solution5_33.P
            || challenge.Scrambling <= 0 || challenge.Scrambling >= (BigInteger.One << 128))
            throw new ArgumentException("Invalid simplified-SRP challenge.");
        BigInteger x = Manual ? Solution5_36.PasswordExponentManual(challenge.Salt, Password)
            : Solution5_36.PasswordExponent(challenge.Salt, Password);
        BigInteger secret = Arithmetic.ModExp(challenge.Public, PrivateExponent + challenge.Scrambling * x, Solution5_33.P);
        return Manual ? Solution5_36.ProofForManual(secret, challenge.Salt)
            : Solution5_36.ProofFor(secret, challenge.Salt);
    }
}

public sealed class SimpleSrpSession
{
    public SimpleChallenge Challenge { get; }
    private readonly byte[] _expected;
    private bool _used;
    private readonly bool _manual;
    public SimpleSrpSession(SimpleChallenge challenge, byte[] expected, bool manual = false)
    {
        Challenge = challenge with { Salt = (byte[])challenge.Salt.Clone() };
        _expected = (byte[])expected.Clone();
        _manual = manual;
    }
    public bool Verify(byte[] proof)
    {
        if (_used) return false;
        _used = true;
        if (!_manual) return CryptographicOperations.FixedTimeEquals(_expected, proof);
        if (_expected.Length != proof.Length) return false;
        int difference = 0;
        for (int index = 0; index < proof.Length; index++)
            difference |= _expected[index] ^ proof[index];
        return difference == 0;
    }
}

public sealed class SimpleSrpServer
{
    private readonly SrpRegistration _registration;
    private readonly IEntropy _entropy;
    private readonly BigInteger? _private, _scrambling;
    private readonly bool _manual;

    public SimpleSrpServer(SrpRegistration registration, IEntropy? entropy = null,
        BigInteger? privateExponent = null, BigInteger? scrambling = null, bool manual = false)
    {
        if (registration.Salt.Length != 16 || registration.Verifier <= 0 || registration.Verifier >= Solution5_33.P)
            throw new ArgumentException("Invalid registration.");
        if (privateExponent is not null && (privateExponent < 1 || privateExponent >= Solution5_33.P))
            throw new ArgumentException("Invalid server exponent.");
        if (scrambling is not null && (scrambling <= 0 || scrambling >= (BigInteger.One << 128)))
            throw new ArgumentException("Invalid scrambling value.");
        _registration = registration with { Salt = (byte[])registration.Salt.Clone() };
        _entropy = entropy ?? new SecureEntropy();
        _private = privateExponent;
        _scrambling = scrambling;
        _manual = manual;
    }
    public SimpleSrpSession Begin(SrpHello hello)
    {
        BigInteger n = Solution5_33.P;
        if (hello.Identity != _registration.Identity || hello.Public <= 0 || hello.Public >= n)
            throw new ArgumentException("Invalid simplified-SRP hello.");
        BigInteger b = _private ?? 1 + (_manual
            ? Arithmetic.RandomBelowManual(n - 1, _entropy) : Arithmetic.RandomBelow(n - 1, _entropy));
        BigInteger u = _scrambling ?? 1 + (_manual
            ? Arithmetic.RandomBelowManual((BigInteger.One << 128) - 1, _entropy)
            : Arithmetic.RandomBelow((BigInteger.One << 128) - 1, _entropy));
        var challenge = new SimpleChallenge(_registration.Salt, Arithmetic.ModExp(Solution5_36.G, b, n), u);
        BigInteger secret = Arithmetic.ModExp(hello.Public * Arithmetic.ModExp(_registration.Verifier, u, n), b, n);
        return new(challenge, _manual
            ? Solution5_36.ProofForManual(secret, _registration.Salt)
            : Solution5_36.ProofFor(secret, _registration.Salt), _manual);
    }
}

public sealed class DictionaryServer
{
    private readonly BigInteger _private;
    private readonly bool _manual;
    public SimpleChallenge Challenge { get; }
    public DictionaryServer(BigInteger? privateExponent = null, BigInteger? scrambling = null, byte[]? salt = null, bool manual = false)
    {
        _private = privateExponent ?? 1;
        _manual = manual;
        BigInteger u = scrambling ?? 1;
        salt = salt is null ? new byte[16] : (byte[])salt.Clone();
        if (_private < 1 || _private >= Solution5_33.P || u <= 0 || u >= (BigInteger.One << 128) || salt.Length != 16)
            throw new ArgumentException("Invalid dictionary-server parameters.");
        Challenge = new(salt, Arithmetic.ModExp(Solution5_36.G, _private, Solution5_33.P), u);
    }
    public DictionaryCapture Capture(SimpleSrpClient client) =>
        new(client.Hello, Challenge, client.Respond(Challenge));

    public string[] Recover(DictionaryCapture capture, IEnumerable<string> words)
    {
        if (capture.Challenge.Public != Challenge.Public || capture.Challenge.Scrambling != Challenge.Scrambling
            || !capture.Challenge.Salt.SequenceEqual(Challenge.Salt))
            throw new ArgumentException("Capture belongs to a different chosen server challenge.");
        var matches = new List<string>();
        var seen = new List<string>();
        foreach (string word in _manual ? words : words.Distinct(StringComparer.Ordinal))
        {
            if (_manual)
            {
                bool duplicate = false;
                foreach (string earlier in seen)
                    if (earlier == word) { duplicate = true; break; }
                if (duplicate) continue;
                seen.Add(word);
            }
            BigInteger x = _manual
                ? Solution5_36.PasswordExponentManual(capture.Challenge.Salt, word)
                : Solution5_36.PasswordExponent(capture.Challenge.Salt, word);
            BigInteger verifier = Arithmetic.ModExp(Solution5_36.G, x, Solution5_33.P);
            BigInteger secret = Arithmetic.ModExp(capture.Hello.Public
                * Arithmetic.ModExp(verifier, capture.Challenge.Scrambling, Solution5_33.P), _private, Solution5_33.P);
            byte[] expected = _manual
                ? Solution5_36.ProofForManual(secret, capture.Challenge.Salt)
                : Solution5_36.ProofFor(secret, capture.Challenge.Salt);
            bool accepted;
            if (_manual)
            {
                if (expected.Length != capture.Proof.Length) accepted = false;
                else
                {
                    int difference = 0;
                    for (int index = 0; index < expected.Length; index++)
                        difference |= expected[index] ^ capture.Proof[index];
                    accepted = difference == 0;
                }
            }
            else accepted = CryptographicOperations.FixedTimeEquals(expected, capture.Proof);
            if (accepted) matches.Add(word);
        }
        return matches.ToArray();
    }
}

public static class Solution5_38
{
    public static readonly string[] Words = ["password", "letmein", "hunter2", "cryptopals", Solution5_36.Password, "swordfish"];
    public static (bool Accepted, string[] Candidates) Solve()
    {
        var registration = Solution5_36.Register(Solution5_36.Identity, Solution5_36.Password,
            new FixtureEntropy("SRP salt"u8.ToArray()).Bytes(16));
        var server = new SimpleSrpServer(registration, privateExponent: 379, scrambling: 1234567);
        var honest = new SimpleSrpClient(Solution5_36.Identity, Solution5_36.Password, 271);
        var session = server.Begin(honest.Hello);
        bool accepted = session.Verify(honest.Respond(session.Challenge));
        var attacker = new DictionaryServer();
        var captured = attacker.Capture(new SimpleSrpClient(Solution5_36.Identity, Solution5_36.Password, 271));
        return (accepted, attacker.Recover(captured, Words));
    }
    public static (bool Accepted, string[] Candidates) SolveManual()
    {
        var registration = Solution5_36.Register(Solution5_36.Identity, Solution5_36.Password,
            new FixtureEntropy("SRP salt"u8.ToArray()).Bytes(16), manual: true);
        var server = new SimpleSrpServer(registration, privateExponent: 379,
            scrambling: 1234567, manual: true);
        var honest = new SimpleSrpClient(Solution5_36.Identity, Solution5_36.Password, 271, manual: true);
        var session = server.Begin(honest.Hello);
        bool accepted = session.Verify(honest.Respond(session.Challenge));
        var attacker = new DictionaryServer(manual: true);
        var captured = attacker.Capture(new SimpleSrpClient(
            Solution5_36.Identity, Solution5_36.Password, 271, manual: true));
        return (accepted, attacker.Recover(captured, Words));
    }
    public static bool Challenge38()
    {
        var result = Solve();
        var manual = SolveManual();
        return result.Accepted && result.Candidates.SequenceEqual([Solution5_36.Password])
            && manual.Accepted == result.Accepted
            && manual.Candidates.SequenceEqual(result.Candidates);
    }
}
