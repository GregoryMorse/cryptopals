import Solution6_45
import RSAEntry

set_option autoImplicit false

namespace Cryptopals.DsaParameterEntry
open ModularArithmetic RSABroadcast DSAParameterTampering

def magicR (p q publicKey z : Nat) : Nat := powMod publicKey z p % q
def magicS (p q publicKey z : Nat) : Nat := magicR p q publicKey z * inverseNat z q % q

def construct (p q publicKey z : Nat) : Option (Nat × Nat) :=
  let r := magicR p q publicKey z
  let s := magicS p q publicKey z
  if 1 < p ∧ 1 < q ∧ z < q ∧ Nat.Coprime z q ∧ 0 < r ∧ Nat.Coprime s q
    then some (r, s) else none

theorem magic_signed_equation (p q publicKey z : Nat) (large : 1 < q) (unit : Nat.Coprime z q) :
    magicS p q publicKey z * z % q = magicR p q publicKey z := by
  have inverse := inverse_nat_correct z q large unit
  have inside : magicR p q publicKey z < q := Nat.mod_lt (powMod publicKey z p) (by omega : 0 < q)
  calc
    _ = (magicR p q publicKey z * inverseNat z q * z) % q := by simp [magicS, Nat.mul_mod]
    _ = magicR p q publicKey z * (z * inverseNat z q) % q := by congr 1; ring
    _ = magicR p q publicKey z := by
      rw [Nat.mul_mod, inverse, Nat.mul_one, Nat.mod_mod, Nat.mod_eq_of_lt inside]

theorem magic_exponent (p q publicKey z : Nat) (large : 1 < q) (inside : z < q)
    (zUnit : Nat.Coprime z q) (sUnit : Nat.Coprime (magicS p q publicKey z) q) :
    magicR p q publicKey z * inverseNat (magicS p q publicKey z) q % q = z := by
  have equation := magic_signed_equation p q publicKey z large zUnit
  have inverse := inverse_nat_correct (magicS p q publicKey z) q large sUnit
  calc
    _ = (magicS p q publicKey z * z % q) * inverseNat (magicS p q publicKey z) q % q := by rw [equation]
    _ = (magicS p q publicKey z * z * inverseNat (magicS p q publicKey z) q) % q := by simp [Nat.mul_mod]
    _ = z * (magicS p q publicKey z * inverseNat (magicS p q publicKey z) q) % q := by congr 1; ring
    _ = z := by rw [Nat.mul_mod, inverse, Nat.mul_one, Nat.mod_mod, Nat.mod_eq_of_lt inside]

theorem complete_magic_verification (p q publicKey z hash : Nat) (largeP : 1 < p) (largeQ : 1 < q)
    (inside : z < q) (zUnit : Nat.Coprime z q) (sUnit : Nat.Coprime (magicS p q publicKey z) q) :
    verifierValue p q (p + 1) publicKey
      (hash * inverseNat (magicS p q publicKey z) q % q)
      (magicR p q publicKey z * inverseNat (magicS p q publicKey z) q % q) = magicR p q publicKey z := by
  rw [magic_exponent p q publicKey z largeQ inside zUnit sUnit,
    magic_signature_hash_independent p q publicKey _ z largeP]
  rfl

theorem construct_complete (p q publicKey z : Nat) (largeP : 1 < p) (largeQ : 1 < q)
    (inside : z < q) (zUnit : Nat.Coprime z q) (rPositive : 0 < magicR p q publicKey z)
    (sUnit : Nat.Coprime (magicS p q publicKey z) q) :
    construct p q publicKey z = some (magicR p q publicKey z, magicS p q publicKey z) :=
  ite_eq_left ⟨largeP, largeQ, inside, zUnit, rPositive, sUnit⟩

theorem returned_magic_verifies (p q publicKey z hash r s : Nat)
    (found : construct p q publicKey z = some (r, s)) :
    verifierValue p q (p + 1) publicKey (hash * inverseNat s q % q) (r * inverseNat s q % q) = r := by
  unfold construct at found
  dsimp only at found
  split at found
  · rename_i guard
    have same := Option.some.inj found
    cases same
    exact complete_magic_verification p q publicKey z hash guard.1 guard.2.1 guard.2.2.1 guard.2.2.2.1 guard.2.2.2.2.2
  · contradiction

theorem zero_case_exact (p q publicKey exponent : Nat) (largeP : 1 < p) (largeQ : 1 < q) :
    verifierValue p q 0 publicKey exponent 0 = 0 ↔ 0 < exponent := by
  constructor
  · intro accepted
    by_contra notPositive
    have zero : exponent = 0 := by omega
    subst exponent
    simp only [verifierValue, powMod_eq, pow_zero, Nat.mod_eq_of_lt largeP,
      Nat.one_mul, Nat.mod_eq_of_lt largeQ] at accepted
    omega
  · exact zero_generator_verifier p q publicKey exponent 0

theorem zero_r_strictly_rejected (q s : Nat) : ¬(0 < (0 : Nat) ∧ 0 < s ∧ s < q) := by omega

def Bad45 (p q publicKey z : Nat) : Prop :=
  construct p q publicKey z = none ∨
  ∃ hash r s, construct p q publicKey z = some (r, s) ∧
    verifierValue p q (p + 1) publicKey (hash * inverseNat s q % q) (r * inverseNat s q % q) ≠ r

theorem no_bad_45 (p q publicKey z : Nat) (largeP : 1 < p) (largeQ : 1 < q)
    (inside : z < q) (zUnit : Nat.Coprime z q) (rPositive : 0 < magicR p q publicKey z)
    (sUnit : Nat.Coprime (magicS p q publicKey z) q) : ¬Bad45 p q publicKey z := by
  rintro (absent | ⟨hash, r, s, found, wrong⟩)
  · rw [construct_complete p q publicKey z largeP largeQ inside zUnit rPositive sUnit] at absent
    contradiction
  · exact wrong (returned_magic_verifies p q publicKey z hash r s found)

end Cryptopals.DsaParameterEntry
