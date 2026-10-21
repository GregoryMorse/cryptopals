import SchoofPsi13ScanCubicUnit
import SchoofPsi13ScanHUnit
import SchoofPsi13ScanTotalZUnit
import SchoofPsi13ScanData
import SchoofPsi13AddData
import SchoofPsi13FastPair

/-! Checked quotient inverses keep the curve and Jacobian branches finite. -/
namespace Cryptopals.SchoofPsi13ScanUnitMeaning

open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntegerCertificate

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem nonzero_of_checked_inverse
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (value inverse : List Int)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (checked : Cryptopals.SchoofPsi13FastProof.mulMod value inverse = [1]) :
    Cryptopals.SchoofPsi13PowerCompute.denote hom x value ≠ 0 := by
  have product := Cryptopals.SchoofPsi13FastProof.mulMod_at_root
    hom x value inverse root
  rw [checked] at product
  have one : Cryptopals.SchoofPsi13PowerCompute.denote hom x [1] = 1 := by
    simp [Cryptopals.SchoofPsi13PowerCompute.denote,
      castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
  rw [one] at product
  intro zero
  rw [zero, zero_mul] at product
  exact one_ne_zero product

theorem cubic_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi13PowerCompute.denote hom x
      Cryptopals.SchoofPsi13ScanCubicUnit.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi13ScanCubicUnit.checked

theorem h_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi13PowerCompute.denote hom x
      Cryptopals.SchoofPsi13ScanHUnit.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi13ScanHUnit.checked

theorem total_z_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi13PowerCompute.denote hom x
      Cryptopals.SchoofPsi13ScanTotalZUnit.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi13ScanTotalZUnit.checked

theorem h_matches : Cryptopals.SchoofPsi13AddData.h =
    ⟨Cryptopals.SchoofPsi13ScanHUnit.value, []⟩ := by rfl

theorem total_z_matches : Cryptopals.SchoofPsi13ScanData.totalZ =
    ⟨Cryptopals.SchoofPsi13ScanTotalZUnit.value, []⟩ := by rfl

theorem y_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x) :
    y ≠ 0 := by
  have cubicNonzero := cubic_value_nonzero hom x root
  change (fromCoefficients (castCoefficients field
    Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x ≠ 0 at cubicNonzero
  rw [← curve] at cubicNonzero
  intro zero
  exact cubicNonzero (by rw [zero, zero_mul])

theorem h_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi13AddData.h ≠ 0 := by
  rw [h_matches]
  simpa [integerPairAt, Cryptopals.SchoofPsi13PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using
    h_value_nonzero hom x root

theorem total_z_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi13ScanData.totalZ ≠ 0 := by
  rw [total_z_matches]
  simpa [integerPairAt, Cryptopals.SchoofPsi13PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using
    total_z_value_nonzero hom x root

end Cryptopals.SchoofPsi13ScanUnitMeaning
