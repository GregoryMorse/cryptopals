namespace Cryptopals.Set4;

public sealed record Forgery(byte[] Message, byte[] Signature, int GuessedKeyLength);

public static class LengthExtension
{
    public static Forgery ForgeManual(
        HashSpec spec, byte[] message, byte[] signature, byte[] suffix,
        Func<byte[], byte[], bool> verify, IEnumerable<int>? keyLengths = null)
    {
        if (!ReferenceEquals(spec, Hashes.Sha1) && !ReferenceEquals(spec, Hashes.Md4))
            throw new ArgumentException("The manual continuation route requires SHA-1 or MD4.");
        foreach (int guess in keyLengths ?? Enumerable.Range(0, 129))
        {
            if (guess < 0) throw new ArgumentException("Key lengths must be nonnegative.");
            ulong count = (ulong)guess + (ulong)message.Length;
            byte[] padding = Hashes.GluePaddingManual(count, spec.BigEndian);
            byte[] forgedMessage = [.. message, .. padding, .. suffix];
            byte[] forgedSignature = ReferenceEquals(spec, Hashes.Sha1)
                ? Hashes.Sha1ResumeManual(suffix, signature, count + (ulong)padding.Length)
                : Hashes.Md4ResumeManual(suffix, signature, count + (ulong)padding.Length);
            if (verify(forgedMessage, forgedSignature))
                return new(forgedMessage, forgedSignature, guess);
        }
        throw new ArgumentException("No key-length candidate produced an accepted extension.");
    }

    public static Forgery Forge(
        HashSpec spec, byte[] message, byte[] signature, byte[] suffix,
        Func<byte[], byte[], bool> verify, IEnumerable<int>? keyLengths = null)
    {
        foreach (int guess in keyLengths ?? Enumerable.Range(0, 129))
        {
            if (guess < 0) throw new ArgumentException("Key lengths must be nonnegative.");
            ulong count = (ulong)guess + (ulong)message.Length;
            byte[] padding = Hashes.GluePadding(count, spec.BigEndian);
            byte[] forgedMessage = [.. message, .. padding, .. suffix];
            byte[] forgedSignature = spec.Resume(suffix, signature, count + (ulong)padding.Length);
            if (verify(forgedMessage, forgedSignature))
                return new(forgedMessage, forgedSignature, guess);
        }
        throw new ArgumentException("No key-length candidate produced an accepted extension.");
    }
}
