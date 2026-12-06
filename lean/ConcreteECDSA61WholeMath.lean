import ConcreteECDSA61ManualRoute
import ConcreteAffineCurveOrder61

set_option autoImplicit false
set_option Elab.async false

/-! One fixed-input mathematical certificate for the ECDSA portion of
Challenge 61. The manual coordinate program, order checks, scalar inverse,
and unchanged verification coordinate hold simultaneously. -/
namespace Cryptopals.ConcreteECDSA61WholeMath

open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteDuplicateECDSA61Arithmetic
open Cryptopals.ConcreteDuplicateECDSA61
open Cryptopals.ConcreteAffineCurveOrder61
open Cryptopals.ConcreteECDSA61ManualRoute
open Cryptopals.AffineCanonicalCoordinates

private abbrev field : Nat := 233970423115425145524320034830162017933
private local instance : Fact (Nat.Prime field) :=
  ⟨Cryptopals.PrattField.published_field_prime_literal⟩

theorem original_public_exact_order :
    addOrderOf originalPublic = order := by
  have baseOrder : addOrderOf challenge60BasePoint = order := by
    simpa only [order, challenge60Order] using challenge60_base_exact_order
  have coprime : (addOrderOf challenge60BasePoint).Coprime secret := by
    rw [baseOrder]
    decide +kernel
  rw [originalPublic, coprime.addOrderOf_nsmul, baseOrder]

theorem nonce_point_nonzero : noncePoint ≠ 0 := by
  intro zero
  have exactOrder : addOrderOf noncePoint = order := by
    rw [← verification_point_has_signature_x.1]
    exact verification_point_exact_order
  rw [zero] at exactOrder
  simp only [addOrderOf_zero] at exactOrder
  have large : 1 < order := by decide
  omega

def Conditions : Prop :=
    0 < r ∧ r < order ∧ 0 < s ∧ s < order ∧
    coefficient ≠ 0 ∧ coefficient * inverseCoefficient % order = 1 ∧
    addOrderOf challenge60BasePoint = order ∧
    addOrderOf originalPublic = order ∧
    addOrderOf forgedBase = order ∧
    addOrderOf forgedPublic = order ∧
    noncePoint ≠ 0 ∧
    fullManualRun = .ok (pointCoordinates field noncePoint) ∧
    106562880298193415723938295415884019181 % order = r

theorem fixed_ecdsa_math : Conditions := by
  unfold Conditions
  have baseOrder : addOrderOf challenge60BasePoint = order := by
    simpa only [order, challenge60Order] using challenge60_base_exact_order
  exact ⟨by decide, by decide, by decide, by decide,
    by decide, new_coefficient_and_inverse.2,
    baseOrder, original_public_exact_order,
    selected_generator_exact_order, selected_public_point_exact_order,
    nonce_point_nonzero, full_manual_run_exact,
    duplicated_signature_has_same_x.2⟩

end Cryptopals.ConcreteECDSA61WholeMath