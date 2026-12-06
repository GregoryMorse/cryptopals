import ManualInverseWitness
import ConcreteDuplicateECDSA61Arithmetic

set_option autoImplicit false
set_option Elab.async false

/-! Exact handwritten inverse results used by the fixed ECDSA signing,
verification, and changed-generator construction. Repeated verification
reuses the same certified inverse of `s`. -/
namespace Cryptopals.ConcreteECDSA61ManualInverses

open Cryptopals.ConcreteDuplicateECDSA61Arithmetic
open Cryptopals.SubgroupArithmetic57

abbrev sInverse : Nat := 14167495477607054922942541080734358180
abbrev nonceInverse : Nat := 3910224530471037802176379798151957395

private theorem exact (value candidate : Nat)
    (bounded : candidate < order)
    (law : value * candidate % order = 1 % order) :
    inverse value order = some (candidate : Int) := by
  have coprime : value.Coprime order :=
    Nat.coprime_of_mul_modEq_one candidate
      (show value * candidate ≡ 1 [MOD order] from law)
  exact Cryptopals.ManualInverseWitness.exact_result value order candidate
    (by decide) coprime bounded law

theorem s_inverse : inverse s order = some (sInverse : Int) := by
  apply exact s sInverse (by decide)
  decide +kernel

theorem nonce_inverse : inverse nonce order = some (nonceInverse : Int) := by
  apply exact nonce nonceInverse (by decide)
  decide +kernel

theorem coefficient_inverse :
    inverse coefficient order = some (inverseCoefficient : Int) := by
  apply exact coefficient inverseCoefficient (by decide)
  simpa only [Nat.mod_eq_of_lt (by decide : 1 < order)] using
    new_coefficient_and_inverse.2

theorem signing_formula :
    (hash + secret * r) * nonceInverse % order = s := by decide +kernel

theorem verification_coefficients_exact :
    hash * sInverse % order = u₁ ∧
    r * sInverse % order = u₂ := by decide +kernel

theorem all_manual_inverse_outputs :
    inverse nonce order = some (nonceInverse : Int) ∧
    inverse s order = some (sInverse : Int) ∧
    inverse coefficient order = some (inverseCoefficient : Int) :=
  ⟨nonce_inverse, s_inverse, coefficient_inverse⟩
end Cryptopals.ConcreteECDSA61ManualInverses