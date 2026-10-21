using System.Diagnostics;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Cryptopals.Set4;

public sealed class HttpTimingTransport : IDisposable
{
    private readonly HttpClient _client = new();
    private readonly Uri _origin;
    private readonly string _file;
    public long Queries { get; private set; }
    public HttpTimingTransport(string origin, string file = "foo")
    {
        _origin = new Uri(origin.TrimEnd('/') + "/");
        if (_origin.Scheme != "http" || !_origin.IsLoopback || _origin.UserInfo.Length > 0
            || _origin.Query.Length > 0 || _origin.Fragment.Length > 0)
            throw new ArgumentException("The educational transport is limited to localhost HTTP.");
        _file = file; _client.Timeout = TimeSpan.FromSeconds(30);
    }
    public TimingMeasurement Measure(byte[] signature)
    {
        var target = new Uri(_origin, "/test?file=" + Uri.EscapeDataString(_file)
            + "&signature=" + Convert.ToHexStringLower(signature));
        long start = Stopwatch.GetTimestamp();
        using var response = _client.GetAsync(target).GetAwaiter().GetResult();
        response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
        if (response.StatusCode != HttpStatusCode.OK && response.StatusCode != HttpStatusCode.InternalServerError)
            throw new HttpRequestException("Timing lab returned an unexpected status.");
        Queries++;
        return new(response.StatusCode == HttpStatusCode.OK,
            (long)Stopwatch.GetElapsedTime(start).TotalMicroseconds);
    }
    public void Dispose() => _client.Dispose();
}

internal static class TimingHttp
{
    public static int Run(string[] args)
    {
        if (args.Length == 0) return Usage();
        var options = new Dictionary<string, string>();
        string? origin = null;
        int index = 1;
        if (args[0] == "--timing-attack" && args.Length > 1) { origin = args[1]; index = 2; }
        for (; index < args.Length; index += 2)
        {
            if (index + 1 >= args.Length || !options.TryAdd(args[index], args[index + 1])) return Usage();
        }
        string[] allowed = args[0] == "--timing-server" ? ["--port", "--delay-ms"] : ["--file", "--samples"];
        if (options.Keys.Any(key => !allowed.Contains(key))) return Usage();
        try
        {
            if (args[0] == "--timing-server")
            {
                int port = int.Parse(options.GetValueOrDefault("--port", "9000"));
                int delay = int.Parse(options.GetValueOrDefault("--delay-ms", "50"));
                if (port < 1 || port > 65535 || delay < 0) return Usage();
                RunServer(port, checked(delay * 1000)).GetAwaiter().GetResult();
                return 0;
            }
            if (args[0] == "--timing-attack" && origin is not null)
            {
                int samples = int.Parse(options.GetValueOrDefault("--samples", "1"));
                using var transport = new HttpTimingTransport(origin, options.GetValueOrDefault("--file", "foo"));
                byte[] signature = TimingAttack.RecoverSignature(transport.Measure, samples, samples > 1, attempts: 2);
                Console.WriteLine($"Recovered HMAC: {Convert.ToHexStringLower(signature)}");
                Console.WriteLine($"HTTP queries: {transport.Queries}");
                return 0;
            }
        }
        catch (FormatException) { return Usage(); }
        catch (OverflowException) { return Usage(); }
        return Usage();
    }
    internal static async Task RunServer(int port, int delayUs)
    {
        await using var app = CreateApplication(new HmacTimingService(delayUs: delayUs));
        Console.WriteLine($"Timing lab: http://127.0.0.1:{port}/test");
        await app.RunAsync($"http://127.0.0.1:{port}");
    }

    internal static WebApplication CreateApplication(HmacTimingService service)
    {
        var builder = WebApplication.CreateBuilder([]);
        builder.Logging.ClearProviders();
        var app = builder.Build();
        app.MapGet("/test", async (HttpContext context) =>
        {
            var query = context.Request.Query;
            if (query.Count != 2 || query["file"].Count != 1 || query["signature"].Count != 1)
                return Results.BadRequest("Supply one file and one signature.");
            string text = query["signature"][0] ?? "";
            byte[] signature;
            try { signature = Convert.FromHexString(text); }
            catch (FormatException) { return Results.BadRequest("Use a hexadecimal signature."); }
            if (text.Length != 40 || signature.Length != 20)
                return Results.BadRequest("Signature must be 40 hexadecimal characters.");
            bool accepted = await service.VerifyAsync(query["file"][0] ?? "", signature, context.RequestAborted);
            return Results.Text(accepted ? "OK\n" : "Invalid signature\n",
                statusCode: accepted ? 200 : 500);
        });
        return app;
    }

    private static int Usage()
    {
        Console.Error.WriteLine("Usage: --timing-server [--port 9000] [--delay-ms 50] | --timing-attack http://127.0.0.1:9000 [--file foo] [--samples 1]");
        return 2;
    }
}
