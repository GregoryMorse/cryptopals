import Solution6_41
import RSAProductPrime

namespace Cryptopals.RSABlinding
open Cryptopals.ModularArithmetic Cryptopals.RSABroadcast Cryptopals.RSA

/-- The actual Euclidean RSA private exponent supplies both decryption
    equations needed for blinding, for every admissible original message and
    unit multiplier. -/
theorem concrete_recover (p q exponent message multiplier : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (messageInside : message < p * q) (multiplierInside : multiplier < p * q)
    (unit : Nat.Coprime multiplier (p * q))
    (exponentCoprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    let privateExponent := (inverse exponent ((p - 1) * (q - 1))).toNat
    let ciphertext := powMod message exponent (p * q)
    powMod (blind ciphertext multiplier exponent (p * q)) privateExponent (p * q) *
      inverseNat multiplier (p * q) % (p * q) = message := by
  have large : 1 < p * q := by
    have pp := hp.two_le
    have qq := hq.two_le
    nlinarith
  exact recover (powMod message exponent (p * q)) multiplier exponent
    (inverse exponent ((p - 1) * (q - 1))).toNat (p * q) message
    messageInside large unit
    (computed_rsa_roundtrip p q exponent message hp hq distinct messageInside exponentCoprime)
    (computed_rsa_roundtrip p q exponent multiplier hp hq distinct multiplierInside exponentCoprime)

/-- The manual oracle fingerprints canonical big-endian ciphertext bytes. -/
def shaFingerprint (ciphertext : Nat) : List Cryptopals.FixedXor.Byte :=
  Cryptopals.SHA256.hashBytes (Cryptopals.SRP.encodeInteger ciphertext)

def decryptOnceHashed (decrypt : Nat → Nat)
    (seen : List (List Cryptopals.FixedXor.Byte)) (ciphertext : Nat) : Option Nat :=
  if shaFingerprint ciphertext ∈ seen then none else some (decrypt ciphertext)

theorem hashed_replay_rejected (decrypt : Nat → Nat)
    (seen : List (List Cryptopals.FixedXor.Byte)) (ciphertext : Nat)
    (replayed : shaFingerprint ciphertext ∈ seen) :
    decryptOnceHashed decrypt seen ciphertext = none := by
  simp [decryptOnceHashed, replayed]

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem sample_fingerprints_differ :
    shaFingerprint (blind 3 2 3 55) ≠ shaFingerprint 3 := by decide +kernel

end Cryptopals.RSABlinding
