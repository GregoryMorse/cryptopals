import Mathlib.FieldTheory.Finite.Basic
import Mathlib.Data.ZMod.Basic
import Mathlib.Data.Nat.ModEq
import Solution5_39
import Solution5_36

namespace Cryptopals.RSA
open Cryptopals.ModularArithmetic

set_option linter.style.haveILetI false in
theorem prime_period (p message repetitions : Nat) (hp : p.Prime) :
    powMod message (1 + repetitions * (p - 1)) p = message % p := by
  haveI : Fact p.Prime := ⟨hp⟩
  let x : ZMod p := message
  have hpower : x ^ (1 + repetitions * (p - 1)) = x := by
    by_cases hz : x = 0
    · simp [hz, pow_add]
    · have fermat : x ^ (p - 1) = 1 := by
        simpa [ZMod.card] using FiniteField.pow_card_sub_one_eq_one x hz
      calc
        x ^ (1 + repetitions * (p - 1)) = x * (x ^ (p - 1)) ^ repetitions := by
          rw [Nat.mul_comm repetitions (p - 1), pow_add, pow_mul]
          simp
        _ = x := by simp [fermat]
  rw [powMod_eq]
  have congruent : message ^ (1 + repetitions * (p - 1)) ≡ message [MOD p] :=
    (ZMod.natCast_eq_natCast_iff _ _ p).mp (by simpa [x] using hpower)
  exact congruent

theorem prime_product_period (p q message repetitions : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q) :
    powMod message (1 + repetitions * ((p - 1) * (q - 1))) (p * q) =
      message % (p * q) := by
  have coprime : p.Coprime q :=
    (hp.coprime_iff_not_dvd).2 (fun divides =>
      distinct ((Nat.prime_dvd_prime_iff_eq hp hq).1 divides))
  have primeP := prime_period p message (repetitions * (q - 1)) hp
  have primeQ := prime_period q message (repetitions * (p - 1)) hq
  have modP : message ^ (1 + repetitions * ((p - 1) * (q - 1))) ≡ message [MOD p] := by
    change message ^ (1 + repetitions * ((p - 1) * (q - 1))) % p = message % p
    simpa only [powMod_eq, Nat.mul_assoc, Nat.mul_comm, Nat.mul_left_comm] using primeP
  have modQ : message ^ (1 + repetitions * ((p - 1) * (q - 1))) ≡ message [MOD q] := by
    change message ^ (1 + repetitions * ((p - 1) * (q - 1))) % q = message % q
    simpa only [powMod_eq, Nat.mul_assoc, Nat.mul_comm, Nat.mul_left_comm] using primeQ
  have combined := (Nat.modEq_and_modEq_iff_modEq_mul coprime).mp ⟨modP, modQ⟩
  rw [powMod_eq]
  exact combined

theorem prime_product_certificate (p q : Nat) (hp : p.Prime)
    (hq : q.Prime) (distinct : p ≠ q) :
    PeriodCertificate (p * q) ((p - 1) * (q - 1)) := by
  intro message inside
  simpa [Nat.add_comm, Nat.mod_eq_of_lt inside] using
    prime_product_period p q message 1 hp hq distinct

theorem rsa_all_residues (p q exponent inverseExponent repetitions message : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (inside : message < p * q)
    (inverseRelation : exponent * inverseExponent =
      1 + repetitions * ((p - 1) * (q - 1))) :
    powMod (powMod message exponent (p * q)) inverseExponent (p * q) = message :=
  roundtrip (p * q) ((p - 1) * (q - 1)) exponent inverseExponent repetitions
    message inside (prime_product_certificate p q hp hq distinct) inverseRelation

/-- The Euclidean inverse produces the exact exponent relation required by
    the two-prime round-trip theorem. -/
theorem computed_inverse_relation (exponent period : Nat)
    (large : 1 < period) (coprime : Nat.gcd exponent period = 1) :
    ∃ repetitions : Nat,
      exponent * (inverse exponent period).toNat = 1 + repetitions * period := by
  have nonnegative := (inverse_bounds exponent period (by omega)).1
  have inverseCast : (((inverse exponent period).toNat : Nat) : Int) =
      inverse exponent period := Int.toNat_of_nonneg nonnegative
  have congruence := inverse_correct exponent period large coprime
  have hmod : (exponent * (inverse exponent period).toNat) % period = 1 := by
    exact_mod_cast (show ((exponent * (inverse exponent period).toNat : Nat) : Int) %
      (period : Int) = 1 by simpa [Int.natCast_mul, inverseCast] using congruence)
  refine ⟨(exponent * (inverse exponent period).toNat) / period, ?_⟩
  calc
    exponent * (inverse exponent period).toNat =
        (exponent * (inverse exponent period).toNat) % period +
          period * ((exponent * (inverse exponent period).toNat) / period) :=
      (Nat.mod_add_div _ _).symm
    _ = 1 + ((exponent * (inverse exponent period).toNat) / period) * period := by
      rw [hmod, Nat.mul_comm period]

theorem computed_rsa_roundtrip (p q exponent message : Nat)
    (hp : p.Prime) (hq : q.Prime) (distinct : p ≠ q)
    (inside : message < p * q)
    (coprime : Nat.gcd exponent ((p - 1) * (q - 1)) = 1) :
    powMod (powMod message exponent (p * q))
      (inverse exponent ((p - 1) * (q - 1))).toNat (p * q) = message := by
  have large : 1 < (p - 1) * (q - 1) := by
    have pLarge := hp.two_le
    have qLarge := hq.two_le
    by_cases pTwo : p = 2
    · have qThree : 3 ≤ q := by omega
      simp [pTwo]
      omega
    · have pThree : 3 ≤ p := by omega
      have qPositive : 1 ≤ q - 1 := by omega
      have bound := Nat.mul_le_mul_left (p - 1) qPositive
      omega
  obtain ⟨repetitions, relation⟩ :=
    computed_inverse_relation exponent ((p - 1) * (q - 1)) large coprime
  exact rsa_all_residues p q exponent
    (inverse exponent ((p - 1) * (q - 1))).toNat repetitions message
    hp hq distinct inside relation

/-- A concrete 101×107 modulus used by the Python/C# exhaustive residue checks. -/
theorem teaching_key_all_residues (message : Nat) (inside : message < 10807) :
    powMod (powMod message 3 10807) (inverse 3 10600).toNat 10807 = message :=
  computed_rsa_roundtrip 101 107 3 message (by decide +kernel)
    (by decide +kernel) (by decide +kernel) inside (by decide +kernel)

/-- Repeated leading zero bytes never change the represented integer. -/
theorem decode_leading_zeros (count : Nat)
    (digits : List Cryptopals.FixedXor.Byte) :
    SRP.decodeInteger (List.replicate count 0 ++ digits) =
      SRP.decodeInteger digits := by
  induction count with
  | zero => simp
  | succ n ih =>
      simpa [List.replicate_succ, SRP.decodeInteger] using ih

/-- The manual fixed-width RSA byte envelope preserves both integer value and
    recorded length, including arbitrary leading zero bytes. -/
def encodeFixed (length value : Nat) : List Cryptopals.FixedXor.Byte :=
  List.replicate (length - (SRP.encodeInteger value).length) 0 ++
    SRP.encodeInteger value

theorem encode_fixed_value (length value : Nat) :
    SRP.decodeInteger (encodeFixed length value) = value := by
  unfold encodeFixed
  rw [decode_leading_zeros, SRP.decode_encode_integer]

theorem encode_fixed_length (length value : Nat)
    (fits : (SRP.encodeInteger value).length ≤ length) :
    (encodeFixed length value).length = length := by
  simp [encodeFixed]
  omega

end Cryptopals.RSA
