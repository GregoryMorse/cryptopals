import RSA61PrivateInverseWork
import TwoPrimePowerRoundtrip

set_option autoImplicit false
set_option Elab.async false

/-! The handwritten extended-Euclid output is itself the canonical
all-residue RSA private exponent. This connects the priced loop to
the existing prime-product power-map criterion. -/
namespace Cryptopals.RSA61ManualPrivateCorrect

open RSA61PrivateInverseWork
open Cryptopals.SubgroupArithmetic57
open Cryptopals.TwoPrimePowerRoundtrip
open Cryptopals.ModularArithmetic

theorem inverse_output_canonical (value modulus : Nat) (answer : Int)
    (modulusLarge : 1 < modulus)
    (found : inverse value modulus = some answer) :
    0 <= answer ∧ answer < (modulus : Int) := by
  change (if 1 < modulus then
    (if (inverseLoop (value % modulus) modulus 1 0).1 = 1 then
      some ((inverseLoop (value % modulus) modulus 1 0).2 % (modulus : Int))
    else none) else none) = some answer at found
  simp only [modulusLarge, ↓reduceIte] at found
  split at found
  next outputOne =>
    have same := Option.some.inj found
    subst answer
    constructor
    · exact Int.emod_nonneg _ (by omega)
    · exact Int.emod_lt_of_pos _ (by omega)
  next outputNotOne =>
    contradiction

theorem manual_private_roundtrip (p q exponent : Nat)
    (pPrime : p.Prime) (qPrime : q.Prime) (different : p ≠ q)
    (periodLarge : 1 < period p q)
    (coprime : exponent.Coprime (period p q)) :
    ∃ answer : Int,
      inverse exponent (period p q) = some answer ∧
      0 <= answer ∧ answer.toNat < period p q ∧
      ∀ value < p * q,
        powMod (powMod value exponent (p * q)) answer.toNat (p * q) = value := by
  obtain ⟨answer, found, law⟩ :=
    inverse_correct exponent (period p q) periodLarge coprime
  have canonical := inverse_output_canonical exponent (period p q) answer periodLarge found
  have answerBound : answer.toNat < period p q := by
    exact_mod_cast (show (answer.toNat : Int) < (period p q : Int) by
      simpa only [Int.toNat_of_nonneg canonical.1] using canonical.2)
  have lawNat : exponent * answer.toNat ≡ 1 [MOD period p q] :=
    (ZMod.natCast_eq_natCast_iff _ _ _).mp (by
      simpa only [Nat.cast_mul, Nat.cast_one,
        ZMod.natCast_toNat _ canonical.1] using law)
  have exponentPositive : 0 < exponent := by
    by_contra nonpositive
    have zero : exponent = 0 := by omega
    subst exponent
    have one : period p q = 1 := by
      simpa only [Nat.coprime_zero_left] using coprime
    omega
  have answerPositive : 0 < answer.toNat := by
    by_contra nonpositive
    have zero : answer.toNat = 0 := by omega
    have falseLaw : 0 = 1 := by
      simpa only [zero, Nat.mul_zero, Nat.ModEq, Nat.zero_mod,
        Nat.mod_eq_of_lt periodLarge] using lawNat
    omega
  have roundtrip := (roundtrip_iff p q exponent answer.toNat
    pPrime qPrime different exponentPositive answerPositive).mpr lawNat
  exact ⟨answer, found, canonical.1, answerBound, roundtrip⟩

end Cryptopals.RSA61ManualPrivateCorrect
