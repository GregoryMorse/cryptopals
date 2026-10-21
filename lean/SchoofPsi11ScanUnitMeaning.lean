import SchoofPsi11ScanUnitCertificate
import SchoofPsi11ScanData
import SchoofPsi11FastPair
import SchoofPsi11SourceData

/-! The kernel-checked quotient inverses make the scan's projective
    denominators nonzero at every eleventh-division root. -/
namespace Cryptopals.SchoofPsi11ScanUnitMeaning

open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntegerCertificate

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem nonzero_of_checked_inverse
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (value inverse : List Int)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (checked : Cryptopals.SchoofPsi11FastProof.mulMod value inverse = [1]) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x value ≠ 0 := by
  have product := Cryptopals.SchoofPsi11FastProof.mulMod_at_root
    hom x value inverse root
  rw [checked] at product
  have one : Cryptopals.SchoofPsi11PowerCompute.denote hom x [1] = 1 := by
    simp [Cryptopals.SchoofPsi11PowerCompute.denote,
      castCoefficients, fromCoefficients_cons,
      fromCoefficients_empty]
  rw [one] at product
  intro zero
  rw [zero, zero_mul] at product
  exact one_ne_zero product

theorem target_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanTargetUnitData.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi11ScanUnitCertificate.target_checked

theorem candidate_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanCandidateUnitData.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi11ScanUnitCertificate.candidate_checked

theorem cubic_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanCubicUnitData.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi11ScanUnitCertificate.cubic_checked

theorem candidate_h_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanCandidateHUnitData.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi11ScanUnitCertificate.candidate_h_checked

theorem first_double_z_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanFirstDoubleZUnitData.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi11ScanUnitCertificate.first_double_z_checked

theorem three_z_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanThreeZUnitData.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi11ScanUnitCertificate.three_z_checked

theorem four_z_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanFourZUnitData.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi11ScanUnitCertificate.four_z_checked

theorem seven_z_value_nonzero
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanSevenZUnitData.value ≠ 0 :=
  nonzero_of_checked_inverse hom x _ _ root
    Cryptopals.SchoofPsi11ScanUnitCertificate.seven_z_checked

theorem y_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        Cryptopals.SchoofPsi11FastPair.cubic)).eval₂ hom x) :
    y ≠ 0 := by
  have cubicNonzero := cubic_value_nonzero hom x root
  change (fromCoefficients (castCoefficients field
    Cryptopals.SchoofPsi11FastPair.cubic)).eval₂ hom x ≠ 0 at cubicNonzero
  rw [← curve] at cubicNonzero
  intro zero
  exact cubicNonzero (by rw [zero, zero_mul])

theorem target_z_matches :
    Cryptopals.SchoofPsi11ScanData.targetZ =
      ⟨Cryptopals.SchoofPsi11ScanTargetUnitData.value, []⟩ := by
  rfl

theorem candidate_z_matches :
    Cryptopals.SchoofPsi11ScanData.candidateZ =
      ⟨[], Cryptopals.SchoofPsi11ScanCandidateUnitData.value⟩ := by
  rfl

theorem candidate_h_matches :
    Cryptopals.SchoofPsi11SourceData.candidateH =
      ⟨Cryptopals.SchoofPsi11ScanCandidateHUnitData.value, []⟩ := by
  rfl

theorem first_double_z_matches :
    Cryptopals.SchoofPsi11SourceData.firstDoubleZ =
      ⟨[], Cryptopals.SchoofPsi11ScanFirstDoubleZUnitData.value⟩ := by
  rfl

theorem three_z_matches :
    Cryptopals.SchoofPsi11SourceData.threeZ =
      ⟨[], Cryptopals.SchoofPsi11ScanThreeZUnitData.value⟩ := by
  rfl

theorem four_z_matches :
    Cryptopals.SchoofPsi11SourceData.fourZ =
      ⟨[], Cryptopals.SchoofPsi11ScanFourZUnitData.value⟩ := by
  rfl

theorem seven_z_matches :
    Cryptopals.SchoofPsi11ScanData.sevenZ =
      ⟨Cryptopals.SchoofPsi11ScanSevenZUnitData.value, []⟩ := by
  rfl

theorem candidate_h_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi11SourceData.candidateH ≠ 0 := by
  rw [candidate_h_matches]
  simpa [integerPairAt, Cryptopals.SchoofPsi11PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using
    candidate_h_value_nonzero hom x root

theorem first_double_z_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (y_nonzero : y ≠ 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi11SourceData.firstDoubleZ ≠ 0 := by
  rw [first_double_z_matches]
  simpa [integerPairAt, Cryptopals.SchoofPsi11PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using
    mul_ne_zero (first_double_z_value_nonzero hom x root) y_nonzero

theorem target_z_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi11ScanData.targetZ ≠ 0 := by
  rw [target_z_matches]
  simpa [integerPairAt, Cryptopals.SchoofPsi11PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using
    target_value_nonzero hom x root

theorem candidate_z_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (y_nonzero : y ≠ 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi11ScanData.candidateZ ≠ 0 := by
  rw [candidate_z_matches]
  simpa [integerPairAt, Cryptopals.SchoofPsi11PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using
    mul_ne_zero (candidate_value_nonzero hom x root) y_nonzero

theorem three_z_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (y_nonzero : y ≠ 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi11SourceData.threeZ ≠ 0 := by
  rw [three_z_matches]
  simpa [integerPairAt, Cryptopals.SchoofPsi11PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using
    mul_ne_zero (three_z_value_nonzero hom x root) y_nonzero

theorem four_z_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (y_nonzero : y ≠ 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi11SourceData.fourZ ≠ 0 := by
  rw [four_z_matches]
  simpa [integerPairAt, Cryptopals.SchoofPsi11PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using
    mul_ne_zero (four_z_value_nonzero hom x root) y_nonzero

theorem seven_z_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0) :
    integerPairAt field hom x y Cryptopals.SchoofPsi11ScanData.sevenZ ≠ 0 := by
  rw [seven_z_matches]
  simpa [integerPairAt, Cryptopals.SchoofPsi11PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using
    seven_z_value_nonzero hom x root

end Cryptopals.SchoofPsi11ScanUnitMeaning
