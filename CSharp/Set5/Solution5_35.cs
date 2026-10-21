using System.Numerics;

namespace Cryptopals.Set5;

public sealed class GeneratorMitm : IDhRelay
{
    private readonly BigInteger _generator;
    private readonly IEntropy _entropy;
    private readonly bool _manual;
    private BigInteger? _modulus;
    private byte[]? _aliceKey, _bobKey;
    private readonly List<byte[]> _intercepted = [];
    public byte[][] Intercepted => _intercepted.Select(data => (byte[])data.Clone()).ToArray();

    public GeneratorMitm(BigInteger generator, IEntropy? entropy = null, bool manual = false)
    { _generator = generator; _entropy = entropy ?? new SecureEntropy(); _manual = manual; }

    public DhGroup Negotiate(DhGroup group)
    {
        if (_generator != 1 && _generator != group.Modulus && _generator != group.Modulus - 1)
            throw new ArgumentException("This attack targets g=1, g=p or g=p-1.");
        _modulus = group.Modulus;
        BigInteger secret = _generator == group.Modulus ? 0 : 1;
        _bobKey = _manual ? Solution5_33.SessionKeyManual(secret) : Solution5_33.SessionKey(secret);
        return new(group.Modulus, _generator);
    }
    public BigInteger ToBob(BigInteger value)
    {
        if (_modulus is null) throw new ArgumentException("Observe negotiation before replacing Alice's public value.");
        return _generator == _modulus ? 0 : 1;
    }
    public BigInteger ToAlice(BigInteger value) => value;

    public Packet Relay(Packet packet, bool fromAlice)
    {
        if (_modulus is null || _bobKey is null)
            throw new ArgumentException("Complete the public handshake first.");
        byte[] message, targetKey;
        if (fromAlice)
        {
            BigInteger[] secrets = _generator == _modulus ? [0]
                : _generator == _modulus - 1 ? [1, _modulus.Value - 1] : [1];
            var matches = new List<(byte[] Key, byte[] Message)>();
            foreach (BigInteger secret in secrets)
            {
                byte[] key = _manual ? Solution5_33.SessionKeyManual(secret) : Solution5_33.SessionKey(secret);
                try { matches.Add((key, _manual ? Solution5_33.OpenPacketManual(packet, key)
                    : Solution5_33.OpenPacket(packet, key))); }
                catch (ArgumentException) { }
            }
            if (matches.Count != 1)
                throw new ArgumentException("Public protocol framing did not identify a unique key.");
            (_aliceKey, message) = matches[0];
            targetKey = _bobKey;
        }
        else
        {
            if (_aliceKey is null) throw new ArgumentException("Observe Alice's request before relaying the response.");
            message = _manual ? Solution5_33.OpenPacketManual(packet, _bobKey)
                : Solution5_33.OpenPacket(packet, _bobKey);
            targetKey = _aliceKey;
        }
        _intercepted.Add(message);
        return _manual ? Solution5_33.SealPacketManual(message, targetKey, _entropy)
            : Solution5_33.SealPacket(message, targetKey, _entropy);
    }
}

public static class Solution5_35
{
    public static EchoExchange[] Solve() =>
        (from generator in new BigInteger[] { 1, Solution5_33.P, Solution5_33.P - 1 }
         from a in new[] { 1, 2 }
         from b in new[] { 1, 2 }
         select Solution5_34.FixtureExchange(
             new GeneratorMitm(generator, new FixtureEntropy("DH relay"u8.ToArray())), a, b)).ToArray();

    public static EchoExchange[] SolveManual() =>
        (from generator in new BigInteger[] { 1, Solution5_33.P, Solution5_33.P - 1 }
         from a in new[] { 1, 2 }
         from b in new[] { 1, 2 }
         select Solution5_34.FixtureExchange(
             new GeneratorMitm(generator, new FixtureEntropy("DH relay"u8.ToArray()), manual: true),
             a, b, manual: true)).ToArray();

    public static bool Challenge35()
    {
        EchoExchange[] reference = Solve(), manual = SolveManual();
        bool parity = reference.Length == manual.Length;
        for (int index = 0; index < reference.Length && parity; index++)
        {
            EchoExchange left = reference[index], right = manual[index];
            parity = left.Request.IV.SequenceEqual(right.Request.IV)
                && left.Request.Ciphertext.SequenceEqual(right.Request.Ciphertext)
                && left.Reply.IV.SequenceEqual(right.Reply.IV)
                && left.Reply.Ciphertext.SequenceEqual(right.Reply.Ciphertext)
                && left.Echoed.SequenceEqual(right.Echoed)
                && left.Intercepted.Length == right.Intercepted.Length
                && left.Intercepted.Zip(right.Intercepted)
                    .All(pair => pair.First.SequenceEqual(pair.Second));
        }
        return parity && reference.All(result =>
        result.Echoed.SequenceEqual(Solution5_34.Message) && result.BobReceived.SequenceEqual(Solution5_34.Message)
        && result.Intercepted.Length == 2 && result.Intercepted.All(data => data.SequenceEqual(Solution5_34.Message)));
    }
}
