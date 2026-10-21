import SchoofPsi13ScalarData
import SchoofPsi13ScalarThreeZUnit
import SchoofPsi13ScalarFourZUnit
import SchoofPsi13ScalarSixZUnit
import SchoofPsi13ScalarSevenZUnit
import SchoofPsi13ScanUnitMeaning
import SchoofPsi13JacobianMeaning

/-! Checked scalar-path denominators are nonzero at every Psi-13 root. -/
namespace Cryptopals.SchoofPsi13ScalarUnitMeaning

open Cryptopals.SchoofPsi13ScalarData
open Cryptopals.SchoofPsi13JacobianMeaning
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing

private abbrev field : ℕ := 233970423115425145524320034830162017933

private theorem times_y_nonzero
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x)
    (value inverse : List Int)
    (checked : Cryptopals.SchoofPsi13FastProof.mulMod value inverse = [1]) :
    denotePair hom x y ⟨[], value⟩ ≠ 0 := by
  have hv := Cryptopals.SchoofPsi13ScanUnitMeaning.nonzero_of_checked_inverse
    hom x value inverse root checked
  have hy := Cryptopals.SchoofPsi13ScanUnitMeaning.y_nonzero_at_root
    hom x y root curve
  simpa [denotePair, Cryptopals.SchoofIntegerCertificate.integerPairAt,
    Cryptopals.SchoofPsi13PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using mul_ne_zero hv hy

theorem three_z_nonzero
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x) :
    (denotePoint hom x y three).z ≠ 0 := by
  change denotePair hom x y
    ⟨[], Cryptopals.SchoofPsi13ScalarThreeZUnit.value⟩ ≠ 0
  exact times_y_nonzero hom x y root curve _ _
    Cryptopals.SchoofPsi13ScalarThreeZUnit.checked

theorem four_z_nonzero
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x) :
    (denotePoint hom x y four).z ≠ 0 := by
  change denotePair hom x y
    ⟨[], Cryptopals.SchoofPsi13ScalarFourZUnit.value⟩ ≠ 0
  exact times_y_nonzero hom x y root curve _ _
    Cryptopals.SchoofPsi13ScalarFourZUnit.checked

theorem six_z_nonzero
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x) :
    (denotePoint hom x y six).z ≠ 0 := by
  change denotePair hom x y
    ⟨[], Cryptopals.SchoofPsi13ScalarSixZUnit.value⟩ ≠ 0
  exact times_y_nonzero hom x y root curve _ _
    Cryptopals.SchoofPsi13ScalarSixZUnit.checked

theorem seven_z_nonzero
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0) :
    (denotePoint hom x y seven).z ≠ 0 := by
  change denotePair hom x y
    ⟨Cryptopals.SchoofPsi13ScalarSevenZUnit.value, []⟩ ≠ 0
  have hv := Cryptopals.SchoofPsi13ScanUnitMeaning.nonzero_of_checked_inverse
    hom x _ _ root Cryptopals.SchoofPsi13ScalarSevenZUnit.checked
  simpa [denotePair, Cryptopals.SchoofIntegerCertificate.integerPairAt,
    Cryptopals.SchoofPsi13PowerCompute.denote,
    castCoefficients, fromCoefficients_empty] using hv

end Cryptopals.SchoofPsi13ScalarUnitMeaning
