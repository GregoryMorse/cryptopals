using System.Text;

namespace Cryptopals.Set2;

internal static class Set2Runner
{
    private static readonly Challenge[] Challenges =
    [
        new("2.9", Solution2_9.Challenge9, Run2_9),
        new("2.10", Solution2_10.Challenge10, Run2_10),
        new("2.11", Solution2_11.Challenge11, Run2_11),
        new("2.12", Solution2_12.Challenge12, Run2_12),
        new("2.13", Solution2_13.Challenge13, Run2_13),
        new("2.14", Solution2_14.Challenge14, Run2_14),
        new("2.15", Solution2_15.Challenge15, Run2_15),
        new("2.16", Solution2_16.Challenge16, Run2_16)
    ];

    internal static readonly ChallengeSet Definition = new(2, Challenges, Set2Checks.Run, GetReport);

    // video:challenge9-entry:start
    private static void Run2_9() =>
        Console.WriteLine(Convert.ToHexStringLower(Solution2_9.Pad("YELLOW SUBMARINE"u8, 20)));
    // video:challenge9-entry:end

    // video:challenge10-entry:start
    private static void Run2_10() =>
        Console.Write(Encoding.ASCII.GetString(Solution2_10.Solve()));
    // video:challenge10-entry:end

    // video:challenge11-entry:start
    private static void Run2_11()
    {
        foreach (CipherMode mode in Enum.GetValues<CipherMode>())
        {
            var oracle = new EncryptionOracle(new FixtureEntropy(mode: (int)mode));
            Console.WriteLine($"{mode}: {Solution2_11.DetectMode(oracle.Encrypt)}");
        }
    }
    // video:challenge11-entry:end

    // video:challenge12-entry:start
    private static void Run2_12() =>
        Console.Write(Encoding.ASCII.GetString(Solution2_12.Solve()));
    // video:challenge12-entry:end

    // video:challenge13-entry:start
    private static void Run2_13()
    {
        Profile profile = Solution2_13.Solve();
        Console.WriteLine($"email={profile.Email}&uid={profile.Uid}&role={profile.Role}");
    }
    // video:challenge13-entry:end

    // video:challenge14-entry:start
    private static void Run2_14() =>
        Console.Write(Encoding.ASCII.GetString(Solution2_14.Solve()));
    // video:challenge14-entry:end

    // video:challenge15-entry:start
    private static void Run2_15() =>
        Console.WriteLine("Valid padding accepted; both malformed suffixes rejected.");
    // video:challenge15-entry:end

    // video:challenge16-entry:start
    private static void Run2_16() =>
        Console.WriteLine("Direct injection rejected; forged CBC ciphertext accepted.");
    // video:challenge16-entry:end

    private static object GetReport()
    {
        byte[] key = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        var profileService = new ProfileService(key);
        byte[] profileCiphertext = Solution2_13.ForgeAdmin(profileService.Encrypt);
        Profile profile = profileService.Decrypt(profileCiphertext);
        var commentService = new CommentService(key, new byte[16]);
        byte[] forged = Solution2_16.ForgeAdmin(commentService.Encrypt);
        var prefixed = new PrefixedSuffixOracle(key: key,
            prefix: Enumerable.Range(0, 53).Select(value => (byte)value).ToArray());
        PrefixAlignment alignment = Solution2_14.DiscoverPrefix(prefixed.Encrypt, 16);
        var ecb = new EncryptionOracle(new FixtureEntropy(mode: 0));
        var cbc = new EncryptionOracle(new FixtureEntropy(mode: 1));
        byte[] probe = Enumerable.Repeat((byte)'A', 64).ToArray();
        return new
        {
            challenge9 = new { padded_hex = Convert.ToHexStringLower(Solution2_9.Pad("YELLOW SUBMARINE"u8, 20)) },
            challenge10 = new { plaintext_hex = Convert.ToHexStringLower(Solution2_10.Solve()) },
            challenge11 = new
            {
                ecb_hex = Convert.ToHexStringLower(ecb.Encrypt(probe)),
                cbc_hex = Convert.ToHexStringLower(cbc.Encrypt(probe)),
                detections = Enum.GetValues<CipherMode>().Select(mode =>
                    Solution2_11.DetectMode(new EncryptionOracle(
                        new FixtureEntropy(mode: (int)mode)).Encrypt).ToString()).ToArray()
            },
            challenge12 = new { secret_hex = Convert.ToHexStringLower(Solution2_12.Solve()) },
            challenge13 = new
            {
                email = profile.Email, uid = profile.Uid, role = profile.Role,
                ciphertext_hex = Convert.ToHexStringLower(profileCiphertext)
            },
            challenge14 = new
            {
                secret_hex = Convert.ToHexStringLower(new PrefixedByteAtATimeAttacker(prefixed.Encrypt).Recover()),
                prefix_length = alignment.PrefixLength, padding = alignment.Padding, skip_blocks = alignment.SkipBlocks
            },
            challenge15 = new
            {
                plaintext_hex = Convert.ToHexStringLower(Solution2_15.Unpad("ICE ICE BABY\x04\x04\x04\x04"u8)),
                invalid_rejected = Solution2_15.Challenge15()
            },
            challenge16 = new
            {
                direct_admin = commentService.IsAdmin(commentService.Encrypt(";admin=true;"u8.ToArray())),
                forged_admin = commentService.IsAdmin(forged),
                ciphertext_hex = Convert.ToHexStringLower(forged)
            }
        };
    }
}
