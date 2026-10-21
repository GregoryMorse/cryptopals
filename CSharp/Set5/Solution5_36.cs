using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Cryptopals.Set5;

public sealed record SrpRegistration(string Identity, byte[] Salt, BigInteger Verifier);
public sealed record SrpHello(string Identity, BigInteger Public);
public sealed record SrpChallenge(byte[] Salt, BigInteger Public);
public sealed record AuthenticationResult(bool Accepted, bool WrongPasswordRejected, byte[] Proof);

public sealed class SrpSession
{
    private readonly byte[] _expected;
    private bool _used;
    private readonly bool _manual;
    public SrpChallenge Challenge { get; }
    public SrpSession(SrpChallenge challenge, byte[] expected, bool manual = false)
    {
        _manual = manual;
        Challenge = challenge with { Salt = (byte[])challenge.Salt.Clone() };
        _expected = (byte[])expected.Clone();
    }
    public bool Verify(byte[] proof)
    {
        if (_used) return false;
        _used = true;
        if (!_manual) return CryptographicOperations.FixedTimeEquals(_expected, proof);
        if (_expected.Length != proof.Length) return false;
        int difference = 0;
        for (int index = 0; index < _expected.Length; index++)
            difference |= _expected[index] ^ proof[index];
        return difference == 0;
    }
}

public sealed class SrpServer
{
    private readonly SrpRegistration _registration;
    private readonly IEntropy _entropy;
    private readonly BigInteger? _private;
    private readonly bool _hardened;
    private readonly bool _manual;

    public SrpServer(SrpRegistration registration, IEntropy? entropy = null, BigInteger? privateExponent = null, bool hardened = false, bool manual = false)
    {
        if (registration.Salt.Length != 16 || registration.Verifier <= 0 || registration.Verifier >= Solution5_33.P)
            throw new ArgumentException("Invalid SRP registration.");
        if (privateExponent is not null && (privateExponent < 1 || privateExponent >= Solution5_33.P))
            throw new ArgumentException("Server exponent must be in 1..N-1.");
        _registration = registration with { Salt = (byte[])registration.Salt.Clone() };
        _entropy = entropy ?? new SecureEntropy();
        _private = privateExponent;
        _hardened = hardened;
        _manual = manual;
    }

    public SrpSession Begin(SrpHello hello)
    {
        BigInteger n = Solution5_33.P;
        if (hello.Identity != _registration.Identity || hello.Public < 0)
            throw new ArgumentException("Unknown identity or invalid public value.");
        if (_hardened && (hello.Public <= 0 || hello.Public >= n))
            throw new ArgumentException("Rejected zero or noncanonical SRP public value.");
        BigInteger b = _private ?? 1 + (_manual
            ? Arithmetic.RandomBelowManual(n - 1, _entropy) : Arithmetic.RandomBelow(n - 1, _entropy));
        BigInteger v = _registration.Verifier;
        byte[] salt = _registration.Salt;
        BigInteger value = (Solution5_36.KMultiplier * v + Arithmetic.ModExp(Solution5_36.G, b, n)) % n;
        BigInteger u = _manual ? Solution5_36.ScramblingManual(hello.Public, value)
            : Solution5_36.Scrambling(hello.Public, value);
        if (value == 0 || u == 0) throw new ArgumentException("Degenerate server challenge.");
        BigInteger secret = Arithmetic.ModExp(hello.Public * Arithmetic.ModExp(v, u, n), b, n);
        byte[] proof = _manual ? Solution5_36.ProofForManual(secret, salt)
            : Solution5_36.ProofFor(secret, salt);
        return new(new(salt, value), proof, _manual);
    }
}

public class SrpClient
{
    protected readonly BigInteger PrivateExponent;
    protected readonly string Password;
    protected bool Used;
    protected readonly bool Manual;
    public SrpHello Hello { get; }

    public SrpClient(string identity, string password, BigInteger? privateExponent = null, IEntropy? entropy = null, bool manual = false)
    {
        Manual = manual;
        IEntropy source = entropy ?? new SecureEntropy();
        PrivateExponent = privateExponent ?? 1 + (manual
            ? Arithmetic.RandomBelowManual(Solution5_33.P - 1, source)
            : Arithmetic.RandomBelow(Solution5_33.P - 1, source));
        if (identity.Length == 0 || PrivateExponent < 1 || PrivateExponent >= Solution5_33.P)
            throw new ArgumentException("Use an identity and a client exponent in 1..N-1.");
        Password = password;
        Hello = new(identity, Arithmetic.ModExp(Solution5_36.G, PrivateExponent, Solution5_33.P));
    }

    public byte[] Respond(SrpChallenge challenge)
    {
        if (Used) throw new ArgumentException("This client login has already produced its proof.");
        Used = true;
        BigInteger n = Solution5_33.P;
        if (challenge.Salt.Length != 16 || challenge.Public <= 0 || challenge.Public >= n)
            throw new ArgumentException("Rejected server challenge.");
        BigInteger x = Manual ? Solution5_36.PasswordExponentManual(challenge.Salt, Password)
            : Solution5_36.PasswordExponent(challenge.Salt, Password);
        BigInteger u = Manual ? Solution5_36.ScramblingManual(Hello.Public, challenge.Public)
            : Solution5_36.Scrambling(Hello.Public, challenge.Public);
        if (u == 0) throw new ArgumentException("Scrambling parameter must be nonzero.");
        BigInteger value = Arithmetic.Mod(challenge.Public - Solution5_36.KMultiplier * Arithmetic.ModExp(Solution5_36.G, x, n), n);
        BigInteger secret = Arithmetic.ModExp(value, PrivateExponent + u * x, n);
        return Manual ? Solution5_36.ProofForManual(secret, challenge.Salt)
            : Solution5_36.ProofFor(secret, challenge.Salt);
    }
}

public static class Solution5_36
{
    public const string Identity = "alice@example.test";
    public const string Password = "correct horse battery staple";
    public const int G = 2, KMultiplier = 3;

    public static BigInteger PasswordExponent(byte[] salt, string password) =>
        Arithmetic.DecodeInteger(SHA256.HashData([.. salt, .. Encoding.UTF8.GetBytes(password)]));
    public static BigInteger Scrambling(BigInteger value, BigInteger serverValue) =>
        Arithmetic.DecodeInteger(SHA256.HashData(Arithmetic.EncodeFields(value, serverValue)));
    public static byte[] ProofFor(BigInteger secret, byte[] salt) =>
        HMACSHA256.HashData(SHA256.HashData(Arithmetic.EncodeInteger(secret)), salt);

    public static BigInteger PasswordExponentManual(byte[] salt, string password) =>
        Arithmetic.DecodeIntegerManual(Sha256Manual.Digest([.. salt, .. Arithmetic.EncodeUtf8Manual(password)]));
    public static BigInteger ScramblingManual(BigInteger value, BigInteger serverValue) =>
        Arithmetic.DecodeIntegerManual(Sha256Manual.Digest(
            Arithmetic.EncodeFieldsManual(value, serverValue)));
    public static byte[] ProofForManual(BigInteger secret, byte[] salt)
    {
        byte[] key = Sha256Manual.Digest(Arithmetic.EncodeIntegerManual(secret));
        return Sha256Manual.HmacDigest(key, salt);
    }

    public static SrpRegistration Register(string identity, string password, byte[]? salt = null, IEntropy? entropy = null, bool manual = false)
    {
        salt = salt is null ? (entropy ?? new SecureEntropy()).Bytes(16) : (byte[])salt.Clone();
        if (identity.Length == 0 || salt.Length != 16)
            throw new ArgumentException("Use an identity and a 16-byte salt.");
        BigInteger x = manual ? PasswordExponentManual(salt, password)
            : PasswordExponent(salt, password);
        return new(identity, salt, Arithmetic.ModExp(G, x, Solution5_33.P));
    }
    public static SrpServer FixtureServer(bool hardened = false, bool manual = false) =>
        new(Register(Identity, Password, new FixtureEntropy("SRP salt"u8.ToArray()).Bytes(16), manual: manual),
            privateExponent: 379, hardened: hardened, manual: manual);

    public static AuthenticationResult Solve()
    {
        var server = FixtureServer();
        var client = new SrpClient(Identity, Password, 271);
        var session = server.Begin(client.Hello);
        byte[] proof = client.Respond(session.Challenge);
        var wrong = new SrpClient(Identity, Password + "!", 271);
        var wrongSession = server.Begin(wrong.Hello);
        return new(session.Verify(proof), !wrongSession.Verify(wrong.Respond(wrongSession.Challenge)), proof);
    }
    public static AuthenticationResult SolveManual()
    {
        var server = FixtureServer(manual: true);
        var client = new SrpClient(Identity, Password, 271, manual: true);
        var session = server.Begin(client.Hello);
        byte[] proof = client.Respond(session.Challenge);
        var wrong = new SrpClient(Identity, Password + "!", 271, manual: true);
        var wrongSession = server.Begin(wrong.Hello);
        return new(session.Verify(proof),
            !wrongSession.Verify(wrong.Respond(wrongSession.Challenge)), proof);
    }
    public static bool Challenge36()
    {
        var result = Solve();
        var manual = SolveManual();
        return result.Accepted && result.WrongPasswordRejected
            && manual.Accepted == result.Accepted
            && manual.WrongPasswordRejected == result.WrongPasswordRejected
            && manual.Proof.SequenceEqual(result.Proof);
    }
}
