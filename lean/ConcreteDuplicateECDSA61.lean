import ConcreteChallenge60Base
import ConcreteDuplicateECDSA61Arithmetic
import DuplicateSignatureECDSA

/-! Concrete scalar certificate for Challenge 61's duplicated ECDSA domain.
The prime-order base and its elliptic-curve group law are proved in
`ConcreteChallenge60Base`. All scalars below are the literal Python/C# outputs.
The group equalities avoid recomputing large scalar multiplications: they use
the established exact order of the base and kernel-checked modular arithmetic. -/
namespace Cryptopals.ConcreteDuplicateECDSA61

open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteDuplicateECDSA61Arithmetic

private abbrev Point := (curve 11279326).Point
private abbrev base : Point := challenge60BasePoint

private theorem scalar_mod (n : Nat) : (n % order) • base = n • base := by
  have h := mod_addOrderOf_nsmul challenge60BasePoint n
  rw [challenge60_base_exact_order] at h
  exact h

private theorem scalar_injective :
    Set.InjOn (fun n : Nat => n • base) (Set.Iio order) := by
  change Set.InjOn (fun n : Nat => n • challenge60BasePoint)
    (Set.Iio challenge60Order)
  simpa [challenge60_base_exact_order] using
    (nsmul_injOn_Iio_addOrderOf (x := challenge60BasePoint))

private theorem smul_comm (a b : Nat) (point : Point) :
    a • b • point = b • a • point := by
  rw [← mul_nsmul, ← mul_nsmul, Nat.mul_comm]

def originalPublic : Point := secret • base
def verificationPoint : Point := u₁ • base + u₂ • originalPublic
def forgedBase : Point := inverseCoefficient • verificationPoint
def forgedPublic : Point := chosen • forgedBase

theorem original_verification_point : verificationPoint = nonce • base := by
  calc
    verificationPoint = (u₁ + u₂ * secret) • base := by
      simp only [verificationPoint, originalPublic, add_nsmul, mul_nsmul]
      exact congrArg (fun point => u₁ • base + point) (smul_comm u₂ secret base)
    _ = nonce • base := by
      rw [← scalar_mod (u₁ + u₂ * secret), old_scalar_is_nonce]

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def noncePoint : Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 106562880298193415723938295415884019181
    89989072254627482147760495428729389869
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff
        106562880298193415723938295415884019181
        89989072254627482147760495428729389869).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem nonce_point : nonce • base = noncePoint := by decide +kernel

theorem verification_point_has_signature_x :
    verificationPoint = noncePoint ∧
    106562880298193415723938295415884019181 % order = r := by
  exact ⟨original_verification_point.trans nonce_point,
    Cryptopals.ConcreteDuplicateECDSA61Arithmetic.signature_x_coordinate⟩

theorem forged_base_scalar : forgedBase = forgedScalar • base := by
  calc
    forgedBase = (inverseCoefficient * nonce) • base := by
      rw [forgedBase, original_verification_point, mul_nsmul]
      exact smul_comm inverseCoefficient nonce base
    _ = forgedScalar • base := by
      rw [← scalar_mod (inverseCoefficient * nonce)]
      rw [Cryptopals.ConcreteDuplicateECDSA61Arithmetic.forged_base_scalar]

theorem forged_public_scalar : forgedPublic = forgedPublicScalar • base := by
  calc
    forgedPublic = (chosen * forgedScalar) • base := by
      rw [forgedPublic, forged_base_scalar, mul_nsmul]
      exact smul_comm chosen forgedScalar base
    _ = forgedPublicScalar • base := by
      rw [← scalar_mod (chosen * forgedScalar)]
      rw [Cryptopals.ConcreteDuplicateECDSA61Arithmetic.forged_public_scalar]

/-- The changed generator and public key reproduce the very same nonzero
ECDSA verification point. -/
theorem duplicated_domain_verification :
    u₁ • forgedBase + u₂ • forgedPublic = verificationPoint := by
  calc
    u₁ • forgedBase + u₂ • forgedPublic =
        (u₁ + u₂ * chosen) • forgedBase := by
      simp only [forgedPublic, add_nsmul, mul_nsmul]
      exact congrArg (fun point => u₁ • forgedBase + point)
        (smul_comm u₂ chosen forgedBase)
    _ = ((u₁ + u₂ * chosen) * forgedScalar) • base := by
      rw [forged_base_scalar, mul_nsmul]
      exact smul_comm (u₁ + u₂ * chosen) forgedScalar base
    _ = nonce • base := by
      rw [← scalar_mod ((u₁ + u₂ * chosen) * forgedScalar)]
      rw [new_scalar_is_nonce]
    _ = verificationPoint := original_verification_point.symm

theorem forged_base_differs : forgedBase ≠ base := by
  rw [forged_base_scalar]
  intro equal
  have scalarEqual : forgedScalar = 1 := scalar_injective
    (by decide) (by decide) (by simpa using equal)
  exact (by decide : forgedScalar ≠ 1) scalarEqual

theorem forged_public_differs : forgedPublic ≠ originalPublic := by
  rw [forged_public_scalar]
  unfold originalPublic
  intro equal
  have scalarEqual : forgedPublicScalar = secret := scalar_injective
    (by decide) (by decide) equal
  exact (by decide : forgedPublicScalar ≠ secret) scalarEqual

theorem duplicated_signature_has_same_x :
    u₁ • forgedBase + u₂ • forgedPublic = noncePoint ∧
    106562880298193415723938295415884019181 % order = r := by
  rw [duplicated_domain_verification]
  exact verification_point_has_signature_x

end Cryptopals.ConcreteDuplicateECDSA61
