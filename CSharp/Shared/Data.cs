namespace Cryptopals;

internal static class ChallengeData
{
    public static string PathTo(string name) =>
        Path.Combine(AppContext.BaseDirectory, "data", name);

    public static byte[] ReadBase64(string name) =>
        ReadBase64Path(PathTo(name));

    public static byte[] ReadBase64Path(string path) =>
        Convert.FromBase64String(File.ReadAllText(path));

    public static byte[][] ReadBase64Lines(string path) =>
        File.ReadAllLines(path).Select(Convert.FromBase64String).ToArray();
}
