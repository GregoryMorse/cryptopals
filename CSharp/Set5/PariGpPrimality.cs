using System.Diagnostics;
using System.Globalization;
using System.Numerics;

namespace Cryptopals.Set5;

/// <summary>Optional exact reference route through PARI/GP's proven isprime.</summary>
public static class PariGpPrimality
{
    public static bool IsPrimeProven(BigInteger value, string executable = "gp",
        TimeSpan? timeout = null)
    {
        if (value < 2) return false;
        TimeSpan limit = timeout ?? TimeSpan.FromMinutes(5);
        if (limit <= TimeSpan.Zero || limit.TotalMilliseconds > int.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(timeout), "Use a positive finite timeout.");

        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        start.ArgumentList.Add("-q");
        start.ArgumentList.Add("-f");
        using Process process = Process.Start(start)
            ?? throw new InvalidOperationException("PARI/GP process did not start.");
        process.StandardInput.WriteLine(
            $"print(isprime({value.ToString(CultureInfo.InvariantCulture)}, 0));");
        process.StandardInput.WriteLine("quit();");
        process.StandardInput.Close();
        if (!process.WaitForExit(checked((int)limit.TotalMilliseconds)))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("PARI/GP primality proof exceeded its time limit.");
        }
        string output = process.StandardOutput.ReadToEnd().Trim();
        if (process.ExitCode != 0 || output is not ("0" or "1"))
            throw new InvalidOperationException(
                $"PARI/GP isprime did not return a valid decision (exit {process.ExitCode}).");
        return output == "1";
    }
}
