using System.Diagnostics;
using System.Text.Json;

namespace Cryptopals.Set7;

internal static class Benchmark56
{
    internal static int Run(string[] args)
    {
        if (args.Length != 1 || !int.TryParse(args[0], out int count) ||
            count < 1 || count > 10_000_000)
        {
            Console.Error.WriteLine("Usage: --benchmark-rc4-56 <samples: 1..10000000>");
            return 2;
        }

        // One alignment's worst-case request length is representative of the
        // full-cookie run. Include secure key generation and oracle overhead.
        var oracle = new Rc4CookieOracle();
        byte[] prefix = new byte[Solution7_56.Z16Index];
        Array.Fill(prefix, (byte)'A');
        for (int i = 0; i < Math.Min(count, 1_000); i++)
            oracle.Encrypt(prefix);

        long before = oracle.Queries;
        var timer = Stopwatch.StartNew();
        for (int i = 0; i < count; i++)
            oracle.Encrypt(prefix);
        timer.Stop();
        if (oracle.Queries - before != count)
            throw new InvalidOperationException("RC4 benchmark query count mismatch.");

        double perSecond = count / timer.Elapsed.TotalSeconds;
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            samples = count,
            elapsedSeconds = timer.Elapsed.TotalSeconds,
            queriesPerSecond = perSecond,
            conditionalReferenceQueries = 16L * Solution7_56.ReferenceConditionalSampleBudget,
            projectedDays = 16.0 * Solution7_56.ReferenceConditionalSampleBudget /
                perSecond / 86_400.0,
            includesSecureEntropy = true
        }));
        return 0;
    }
}
