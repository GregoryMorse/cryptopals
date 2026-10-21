import Mathlib.Algebra.Field.ZMod
import Mathlib.Algebra.Module.Basic

set_option autoImplicit false

/-! The elliptic-curve part of Challenge 61 is a change of generator in
the same prime-order subgroup. The statement uses the verification point
itself, so any signature predicate determined by that point is preserved. -/
namespace Cryptopals.DuplicateSignatureECDSA

variable {q : Nat} [Fact (Nat.Prime q)]
variable {G : Type*} [AddCommGroup G] [Module (ZMod q) G]

def verificationPoint (h r s : ZMod q) (base publicPoint : G) : G :=
  (h * s⁻¹) • base + (r * s⁻¹) • publicPoint

/-- The host computes the old verification point `R`, selects a new
private scalar `chosen`, and divides `R` by the scalar that verification
will apply to the new base point. The new pair reproduces `R` exactly. -/
theorem selected_domain_recreates_verification_point
    (h r s chosen : ZMod q) (R : G)
    (coefficientNonzero : h * s⁻¹ + r * s⁻¹ * chosen ≠ 0) :
    let coefficient := h * s⁻¹ + r * s⁻¹ * chosen
    let newBase := coefficient⁻¹ • R
    let newPublic := chosen • newBase
    verificationPoint h r s newBase newPublic = R := by
  dsimp [verificationPoint]
  calc
    (h * s⁻¹) • ((h * s⁻¹ + r * s⁻¹ * chosen)⁻¹ • R) +
        (r * s⁻¹) • (chosen •
          ((h * s⁻¹ + r * s⁻¹ * chosen)⁻¹ • R)) =
        (h * s⁻¹ + r * s⁻¹ * chosen) •
          ((h * s⁻¹ + r * s⁻¹ * chosen)⁻¹ • R) := by
            simp only [add_smul, mul_smul]
    _ = R := by rw [← mul_smul]; simp [coefficientNonzero]

/-- A nonidentity original verification point yields a nonidentity new
base. Multiplying that base by the nonzero coefficient recovers `R`. -/
theorem selected_base_nonzero
    (h r s chosen : ZMod q) (R : G)
    (coefficientNonzero : h * s⁻¹ + r * s⁻¹ * chosen ≠ 0)
    (pointNonzero : R ≠ 0) :
    (h * s⁻¹ + r * s⁻¹ * chosen)⁻¹ • R ≠ 0 := by
  intro zeroBase
  have recover : (h * s⁻¹ + r * s⁻¹ * chosen) •
      ((h * s⁻¹ + r * s⁻¹ * chosen)⁻¹ • R) = R := by
    rw [← mul_smul]
    simp [coefficientNonzero]
  rw [zeroBase, smul_zero] at recover
  exact pointNonzero recover.symm

end Cryptopals.DuplicateSignatureECDSA
