using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using Cryptopals.Set5;

namespace Cryptopals.Set6;

public sealed record DsaParameters(BigInteger P, BigInteger Q, BigInteger G)
{
    public void Validate()
    {
        if (Q <= 1 || Q >= P || (P - 1) % Q != 0 || G <= 1 || G >= P || Arithmetic.ModExp(G, Q, P) != 1)
            throw new ArgumentException("Invalid DSA domain parameters.");
    }
}
public sealed record DsaSignature(BigInteger R, BigInteger S);

public static class Dsa
{
    private static readonly Lazy<JsonElement> Data = new(() =>
    {
        using var data = JsonDocument.Parse(File.ReadAllText(ChallengeData.PathTo("dsa-set6-vectors.json")));
        return data.RootElement.Clone();
    });
    public static JsonElement Vectors => Data.Value;
    public static DsaParameters Standard => new(RsaEncoding.HexInteger(Vectors.GetProperty("p_hex").GetString()!),
        RsaEncoding.HexInteger(Vectors.GetProperty("q_hex").GetString()!), RsaEncoding.HexInteger(Vectors.GetProperty("g_hex").GetString()!));
    public static BigInteger HashInteger(byte[] message) => Arithmetic.DecodeInteger(SHA1.HashData(message));
    public static BigInteger PublicKey(DsaParameters parameters, BigInteger privateKey)
    {
        if (privateKey <= 0 || privateKey >= parameters.Q) throw new ArgumentException("DSA private key must be in 1..q-1.");
        return Arithmetic.ModExp(parameters.G, privateKey, parameters.P);
    }
    public static DsaSignature Sign(byte[] message, DsaParameters parameters, BigInteger privateKey,
        BigInteger? nonce = null, IEntropy? entropy = null, bool strict = true)
    {
        if (strict) parameters.Validate();
        if (privateKey <= 0 || privateKey >= parameters.Q) throw new ArgumentException("Invalid DSA private key.");
        IEntropy source = entropy ?? new SecureEntropy();
        for (int attempt = 0; attempt < Reliability.OperationRetryLimit; attempt++)
        {
            BigInteger k = nonce ?? 1 + Arithmetic.RandomBelow(parameters.Q - 1, source);
            if (k <= 0 || k >= parameters.Q) throw new ArgumentException("DSA nonce must be in 1..q-1.");
            BigInteger r = Arithmetic.ModExp(parameters.G, k, parameters.P) % parameters.Q;
            BigInteger s = Arithmetic.Mod(Arithmetic.InvMod(k, parameters.Q) * (HashInteger(message) + privateKey * r), parameters.Q);
            if (!strict || (r != 0 && s != 0)) return new(r, s);
            if (nonce is not null) throw new ArgumentException("Nonce produced a degenerate DSA signature.");
        }
        throw new InvalidOperationException("DSA signing exceeded its nonce retry budget.");
    }
    public static bool Verify(byte[] message, DsaSignature signature, DsaParameters parameters, BigInteger publicKey, bool strict = true)
    {
        if (strict)
        {
            try { parameters.Validate(); }
            catch (ArgumentException) { return false; }
            if (publicKey <= 1 || publicKey >= parameters.P || Arithmetic.ModExp(publicKey, parameters.Q, parameters.P) != 1
                || signature.R <= 0 || signature.R >= parameters.Q || signature.S <= 0 || signature.S >= parameters.Q) return false;
        }
        else if (signature.R < 0 || signature.R >= parameters.Q || signature.S <= 0 || signature.S >= parameters.Q) return false;
        BigInteger inverse;
        try { inverse = Arithmetic.InvMod(signature.S, parameters.Q); }
        catch (ArgumentException) { return false; }
        BigInteger u1 = HashInteger(message) * inverse % parameters.Q, u2 = signature.R * inverse % parameters.Q;
        BigInteger v = Arithmetic.ModExp(parameters.G, u1, parameters.P) * Arithmetic.ModExp(publicKey, u2, parameters.P) % parameters.P % parameters.Q;
        return v == signature.R;
    }
    public static DsaParameters StandardManual => new(
        RsaEncoding.HexIntegerManual(Vectors.GetProperty("p_hex").GetString()!),
        RsaEncoding.HexIntegerManual(Vectors.GetProperty("q_hex").GetString()!),
        RsaEncoding.HexIntegerManual(Vectors.GetProperty("g_hex").GetString()!));
    public static BigInteger HashIntegerManual(byte[] message) =>
        Arithmetic.DecodeIntegerManual(Cryptopals.Set4.Hashes.Sha1DigestManual(message));
    public static DsaSignature SignManual(byte[] message, DsaParameters parameters, BigInteger privateKey,
        BigInteger? nonce = null, IEntropy? entropy = null, bool strict = true)
    {
        if (strict) parameters.Validate();
        if (privateKey <= 0 || privateKey >= parameters.Q) throw new ArgumentException("Invalid DSA private key.");
        IEntropy source = entropy ?? new SecureEntropy();
        for (int attempt = 0; attempt < Reliability.OperationRetryLimit; attempt++)
        {
            BigInteger k = nonce ?? 1 + Arithmetic.RandomBelowManual(parameters.Q - 1, source);
            if (k <= 0 || k >= parameters.Q) throw new ArgumentException("DSA nonce must be in 1..q-1.");
            BigInteger r = Arithmetic.ModExp(parameters.G, k, parameters.P) % parameters.Q;
            BigInteger s = Arithmetic.Mod(Arithmetic.InvMod(k, parameters.Q)
                * (HashIntegerManual(message) + privateKey * r), parameters.Q);
            if (!strict || (r != 0 && s != 0)) return new(r, s);
            if (nonce is not null) throw new ArgumentException("Nonce produced a degenerate DSA signature.");
        }
        throw new InvalidOperationException("DSA signing exceeded its nonce retry budget.");
    }
    public static bool VerifyManual(byte[] message, DsaSignature signature, DsaParameters parameters, BigInteger publicKey, bool strict = true)
    {
        if (strict)
        {
            try { parameters.Validate(); }
            catch (ArgumentException) { return false; }
            if (publicKey <= 1 || publicKey >= parameters.P || Arithmetic.ModExp(publicKey, parameters.Q, parameters.P) != 1
                || signature.R <= 0 || signature.R >= parameters.Q || signature.S <= 0 || signature.S >= parameters.Q) return false;
        }
        else if (signature.R < 0 || signature.R >= parameters.Q || signature.S <= 0 || signature.S >= parameters.Q) return false;
        BigInteger inverse;
        try { inverse = Arithmetic.InvMod(signature.S, parameters.Q); }
        catch (ArgumentException) { return false; }
        BigInteger u1 = HashIntegerManual(message) * inverse % parameters.Q;
        BigInteger u2 = signature.R * inverse % parameters.Q;
        BigInteger v = Arithmetic.ModExp(parameters.G, u1, parameters.P)
            * Arithmetic.ModExp(publicKey, u2, parameters.P) % parameters.P % parameters.Q;
        return v == signature.R;
    }
    public static BigInteger RecoverPrivateFromNonce(BigInteger hash, DsaSignature signature, BigInteger nonce, BigInteger q) =>
        Arithmetic.Mod((signature.S * nonce - hash) * Arithmetic.InvMod(signature.R, q), q);
}
