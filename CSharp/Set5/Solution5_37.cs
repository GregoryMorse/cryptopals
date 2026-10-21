using System.Numerics;

namespace Cryptopals.Set5;

public static class Solution5_37
{
    public static bool AuthenticateWithoutPassword(Func<SrpHello, SrpSession> begin, string identity, BigInteger value, bool manual = false)
    {
        var session = begin(new(identity, value));
        return session.Verify(manual
            ? Solution5_36.ProofForManual(0, session.Challenge.Salt)
            : Solution5_36.ProofFor(0, session.Challenge.Salt));
    }
    public static bool[] Solve()
    {
        var server = Solution5_36.FixtureServer();
        return new[] { 0, 1, 2, 5 }.Select(multiplier =>
            AuthenticateWithoutPassword(server.Begin, Solution5_36.Identity, multiplier * Solution5_33.P)).ToArray();
    }
    public static bool[] SolveManual()
    {
        var server = Solution5_36.FixtureServer(manual: true);
        return new[] { 0, 1, 2, 5 }.Select(multiplier =>
            AuthenticateWithoutPassword(server.Begin, Solution5_36.Identity,
                multiplier * Solution5_33.P, manual: true)).ToArray();
    }
    public static bool Challenge37()
    {
        bool[] result = Solve();
        return result.SequenceEqual(SolveManual()) && result.All(accepted => accepted);
    }
}
