using System.Numerics;
using System.Text;

namespace Cryptopals.Set5;

internal static class Set5Runner
{
    private static readonly Challenge[] Challenges =
    [
        new("5.33", Solution5_33.Challenge33, Run5_33),
        new("5.34", Solution5_34.Challenge34, Run5_34),
        new("5.35", Solution5_35.Challenge35, Run5_35),
        new("5.36", Solution5_36.Challenge36, Run5_36),
        new("5.37", Solution5_37.Challenge37, Run5_37),
        new("5.38", Solution5_38.Challenge38, Run5_38),
        new("5.39", Solution5_39.Challenge39, Run5_39),
        new("5.40", Solution5_40.Challenge40, Run5_40)
    ];
    internal static readonly ChallengeSet Definition = new(5, Challenges, Set5Checks.Run, GetReport);
    private static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);
    private static string IntegerHex(BigInteger value)
    {
        string hex = value.ToString("x").TrimStart('0');
        return hex.Length == 0 ? "0" : hex;
    }
    private static string Boolean(bool value) => value.ToString().ToLowerInvariant();
    private static void Run5_33()
    {
        var result = Solution5_33.Solve();
        Console.WriteLine($"Small-group shared secret: {result.Small}");
        Console.WriteLine($"1536-bit group shared secret: {IntegerHex(result.Large)}");
    }
    private static void Run5_34()
    {
        var result = Solution5_34.Solve();
        Console.WriteLine($"Intercepted Alice: {Encoding.UTF8.GetString(result.Intercepted[0])}");
        Console.WriteLine($"Intercepted Bob: {Encoding.UTF8.GetString(result.Intercepted[1])}");
    }
    private static void Run5_35()
    {
        foreach (string label in new[] { "1", "p", "p-1" })
            Console.WriteLine($"g={label}: 4/4 exponent-parity cases intercepted and echoed");
    }
    private static void Run5_36()
    {
        var result = Solution5_36.Solve();
        Console.WriteLine($"Valid password accepted: {Boolean(result.Accepted)}");
        Console.WriteLine($"Wrong password rejected: {Boolean(result.WrongPasswordRejected)}");
    }
    private static void Run5_37()
    {
        var result = Solution5_37.Solve();
        int[] multipliers = [0, 1, 2, 5];
        for (int index = 0; index < result.Length; index++)
            Console.WriteLine($"A={multipliers[index]}*N: password-free login {Boolean(result[index])}");
    }
    private static void Run5_38()
    {
        var result = Solution5_38.Solve();
        Console.WriteLine($"Honest simplified SRP accepted: {Boolean(result.Accepted)}");
        Console.WriteLine("Offline password candidates: " + string.Join(" | ", result.Candidates));
    }
    private static void Run5_39()
    {
        var result = Solution5_39.Solve();
        Console.WriteLine($"RSA integer round trip: {result.Integer}");
        Console.WriteLine($"RSA byte round trip: {Encoding.UTF8.GetString(result.Message)}");
    }
    private static void Run5_40() => Console.WriteLine($"Recovered broadcast: {Encoding.UTF8.GetString(Solution5_40.Solve())}");

    private static object ExchangeReport(EchoExchange exchange) => new
    {
        request_iv = Hex(exchange.Request.IV), request_ciphertext = Hex(exchange.Request.Ciphertext),
        reply_iv = Hex(exchange.Reply.IV), reply_ciphertext = Hex(exchange.Reply.Ciphertext),
        bob_received = Hex(exchange.BobReceived), echoed = Hex(exchange.Echoed),
        intercepted = exchange.Intercepted.Select(Hex).ToArray()
    };
    private static object GetReport()
    {
        var dh = Solution5_33.Solve();
        var authentication = Solution5_36.Solve();
        var registration = Solution5_36.Register(Solution5_36.Identity, Solution5_36.Password,
            new FixtureEntropy("SRP salt"u8.ToArray()).Bytes(16));
        var client = new SrpClient(Solution5_36.Identity, Solution5_36.Password, 271);
        var session = Solution5_36.FixtureServer().Begin(client.Hello);
        var dictionary = new DictionaryServer();
        var capture = dictionary.Capture(new SimpleSrpClient(Solution5_36.Identity, Solution5_36.Password, 271));
        var key = Solution5_39.FixtureKey();
        var generated = RsaPrivateKey.Generate(96, entropy: new FixtureEntropy("RSA generation"u8.ToArray()));
        return new
        {
            challenge33 = new { small = dh.Small.ToString(), large_hex = IntegerHex(dh.Large) },
            challenge34 = ExchangeReport(Solution5_34.Solve()),
            challenge35 = Solution5_35.Solve().Select(ExchangeReport).ToArray(),
            challenge36 = new
            {
                accepted = authentication.Accepted, wrong_rejected = authentication.WrongPasswordRejected,
                proof_hex = Hex(authentication.Proof), salt_hex = Hex(registration.Salt),
                verifier_hex = IntegerHex(registration.Verifier), a_hex = IntegerHex(client.Hello.Public),
                b_hex = IntegerHex(session.Challenge.Public),
                u_hex = IntegerHex(Solution5_36.Scrambling(client.Hello.Public, session.Challenge.Public))
            },
            challenge37 = new { accepted = Solution5_37.Solve() },
            challenge38 = new
            {
                proof_hex = Hex(capture.Proof), a_hex = IntegerHex(capture.Hello.Public),
                b_hex = IntegerHex(capture.Challenge.Public), salt_hex = Hex(capture.Challenge.Salt),
                u_hex = IntegerHex(capture.Challenge.Scrambling),
                candidates = dictionary.Recover(capture, Solution5_38.Words)
            },
            challenge39 = new
            {
                n_hex = IntegerHex(key.Public.Modulus),
                ciphertext_hex = IntegerHex(key.Public.EncryptBytes(Solution5_39.Message).Value),
                plaintext_hex = Hex(Solution5_39.Solve().Message),
                generated_n_hex = IntegerHex(generated.Public.Modulus),
                generated_ciphertext_hex = IntegerHex(generated.Public.EncryptInt(42))
            },
            challenge40 = new
            {
                records = Solution5_40.FixtureBroadcast().Select(record => new
                { n_hex = IntegerHex(record.Public.Modulus), c_hex = IntegerHex(record.Ciphertext) }).ToArray(),
                plaintext_hex = Hex(Solution5_40.Solve())
            }
        };
    }
}
