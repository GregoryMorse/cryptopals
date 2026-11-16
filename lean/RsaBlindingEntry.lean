import RSABlindingPrime
import RSAEntry

set_option autoImplicit false

namespace Cryptopals.RsaBlindingEntry
open FixedXor ModularArithmetic RSABlinding RSABroadcast

/-- The arithmetic client receives the optional observation, never the plaintext. -/
def readout (modulus multiplier : Nat) (observation : Option Nat) : Option Nat :=
  observation.map (fun value => value * inverseNat multiplier modulus % modulus)

def byteReadout (modulus multiplier width : Nat) (observation : Option Nat) : Option (List Byte) :=
  (readout modulus multiplier observation).map (RSAEntry.fixedBytes width)

theorem complete_observation (p q exponent message multiplier : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (messageInside : message < p * q) (multiplierInside : multiplier < p * q)
    (unit : Nat.Coprime multiplier (p * q))
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    readout (p * q) multiplier (some (powMod
      (blind (powMod message exponent (p * q)) multiplier exponent (p * q))
      (RSAEntry.privateExponent p q exponent) (p * q))) = some message := by
  dsimp only [readout, Option.map_some]
  congr 1
  exact concrete_recover p q exponent message multiplier hp hq distinct messageInside multiplierInside unit coprime

theorem complete_hashed_observation (p q exponent : Nat) (data : List Byte) (multiplier : Nat)
    (seen : List (List Byte)) (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (messageInside : SRP.decodeInteger data < p * q) (multiplierInside : multiplier < p * q)
    (unit : Nat.Coprime multiplier (p * q))
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (fresh : shaFingerprint (blind (powMod (SRP.decodeInteger data) exponent (p * q))
      multiplier exponent (p * q)) ∉ seen) :
    byteReadout (p * q) multiplier data.length
      (decryptOnceHashed (fun c => powMod c (RSAEntry.privateExponent p q exponent) (p * q)) seen
        (blind (powMod (SRP.decodeInteger data) exponent (p * q)) multiplier exponent (p * q))) = some data := by
  rw [decryptOnceHashed, ite_eq_right fresh]
  unfold byteReadout
  rw [complete_observation p q exponent _ multiplier hp hq distinct messageInside multiplierInside unit coprime,
    Option.map_some, RSAEntry.fixed_bytes_decode]

theorem rejected_observation (modulus multiplier width : Nat) :
    byteReadout modulus multiplier width none = none := rfl

theorem doubling_has_no_nonzero_fixed_point (modulus message : Nat)
    (positive : 0 < message) (inside : message < modulus) : message * 2 % modulus ≠ message := by
  intro fixed
  have congruence : Nat.ModEq modulus (message + message) (message + 0) := by
    change (message + message) % modulus = (message + 0) % modulus
    simpa only [Nat.mul_two, Nat.add_zero, Nat.mod_eq_of_lt inside] using fixed
  have canceled := Nat.ModEq.add_left_cancel' message congruence
  change message % modulus = 0 % modulus at canceled
  rw [Nat.mod_eq_of_lt inside] at canceled
  simp only [Nat.zero_mod] at canceled
  omega

theorem doubled_ciphertext_fresh (p q exponent message : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (positive : 0 < message) (inside : message < p * q) (twoInside : 2 < p * q)
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    blind (powMod message exponent (p * q)) 2 exponent (p * q) ≠
      powMod message exponent (p * q) := by
  let d := RSAEntry.privateExponent p q exponent
  have original := RSA.computed_rsa_roundtrip p q exponent message hp hq distinct inside coprime
  have twice := RSA.computed_rsa_roundtrip p q exponent 2 hp hq distinct twoInside coprime
  intro same
  have decrypted := congrArg (fun c => powMod c d (p * q)) same
  dsimp only [d, RSAEntry.privateExponent] at decrypted
  rw [blinded_decryption _ _ _ _ _ _ original twice, original] at decrypted
  exact doubling_has_no_nonzero_fixed_point (p * q) message positive inside decrypted

theorem zero_blinding_exception (multiplier exponent modulus : Nat) :
    blind 0 multiplier exponent modulus = 0 := by simp [blind]

def Bad41 (p q exponent : Nat) (data : List Byte) (multiplier : Nat) (seen : List (List Byte)) : Prop :=
  byteReadout (p * q) multiplier data.length
    (decryptOnceHashed (fun c => powMod c (RSAEntry.privateExponent p q exponent) (p * q)) seen
      (blind (powMod (SRP.decodeInteger data) exponent (p * q)) multiplier exponent (p * q))) ≠ some data

theorem no_bad_41 (p q exponent : Nat) (data : List Byte) (multiplier : Nat) (seen : List (List Byte))
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (inside : SRP.decodeInteger data < p * q) (multiplierInside : multiplier < p * q)
    (unit : Nat.Coprime multiplier (p * q))
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (fresh : shaFingerprint (blind (powMod (SRP.decodeInteger data) exponent (p * q)) multiplier exponent (p * q)) ∉ seen) :
    ¬Bad41 p q exponent data multiplier seen := by
  exact fun failure => failure (complete_hashed_observation p q exponent data multiplier seen hp hq distinct
    inside multiplierInside unit coprime fresh)

/-- Complete public-input route: the client chooses 2; no successful multiplier is an input. -/
def doubleReadout (modulus exponent ciphertext width : Nat) (observe : Nat → Option Nat) : Option (List Byte) :=
  byteReadout modulus 2 width (observe (blind ciphertext 2 exponent modulus))

def Bad41Fixed (p q exponent : Nat) (data : List Byte) : Prop :=
  let c := powMod (SRP.decodeInteger data) exponent (p * q)
  doubleReadout (p * q) exponent c data.length
    (decryptOnceHashed (fun value => powMod value (RSAEntry.privateExponent p q exponent) (p * q)) [shaFingerprint c]) ≠ some data

theorem no_bad_41_fixed (p q exponent : Nat) (data : List Byte)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q) (largeP : 2 < p) (largeQ : 2 < q)
    (inside : SRP.decodeInteger data < p * q)
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1)
    (fingerprintsSeparate : shaFingerprint (blind (powMod (SRP.decodeInteger data) exponent (p * q)) 2 exponent (p * q)) ≠
      shaFingerprint (powMod (SRP.decodeInteger data) exponent (p * q))) :
    ¬Bad41Fixed p q exponent data := by
  have copP : Nat.Coprime 2 p := ((hp.coprime_iff_not_dvd).mpr
    (fun divides => (by omega : p ≠ 2) ((Nat.prime_dvd_prime_iff_eq hp Nat.prime_two).mp divides))).symm
  have copQ : Nat.Coprime 2 q := ((hq.coprime_iff_not_dvd).mpr
    (fun divides => (by omega : q ≠ 2) ((Nat.prime_dvd_prime_iff_eq hq Nat.prime_two).mp divides))).symm
  have unit : Nat.Coprime 2 (p * q) := copP.mul_right copQ
  have twoInside : 2 < p * q := by nlinarith
  have fresh : shaFingerprint (blind (powMod (SRP.decodeInteger data) exponent (p * q)) 2 exponent (p * q)) ∉
      [shaFingerprint (powMod (SRP.decodeInteger data) exponent (p * q))] := by simpa using fingerprintsSeparate
  exact no_bad_41 p q exponent data 2 _ hp hq distinct inside twoInside unit coprime fresh

end Cryptopals.RsaBlindingEntry
