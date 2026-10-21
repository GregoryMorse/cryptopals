import SchoofPsi11SourceCandidateAdd
import SchoofPsi11JacobianMeaning
import SchoofPsi11ScanUnitMeaning

/-! The source candidate is actual host addition, with all exceptional
    branches excluded by its independently checked nonzero Z coordinate. -/
namespace Cryptopals.SchoofPsi11CandidateHost

open Cryptopals.SchoofPsi11JacobianSource
open Cryptopals.SchoofPsi11JacobianMeaning
open Cryptopals.SchoofProjective

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem candidate_is_host_add_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi11FastPair.cubic)).eval₂ hom x) :
    denotePoint hom x y candidate =
      addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y first)
        (denotePoint hom x y firstDoubled) := by
  let left := denotePoint hom x y first
  let right := denotePoint hom x y firstDoubled
  have sourceMeaning := source_add_distinct_at_root
    hom x y root curve first firstDoubled
  rw [Cryptopals.SchoofPsi11SourceCandidateAdd.matches_scan] at sourceMeaning
  have y_nonzero :=
    Cryptopals.SchoofPsi11ScanUnitMeaning.y_nonzero_at_root
      hom x y root curve
  have candidate_finite :=
    Cryptopals.SchoofPsi11ScanUnitMeaning.candidate_z_nonzero_at_root
      hom x y root y_nonzero
  have result_finite : (addDistinct left right).z ≠ 0 := by
    rw [← sourceMeaning]
    exact candidate_finite
  have left_finite : left.z ≠ 0 := by
    intro zero
    apply result_finite
    simp [addDistinct, zero, left]
  have right_finite : right.z ≠ 0 := by
    intro zero
    apply result_finite
    simp [addDistinct, zero, right]
  have distinct : crossX left right ≠ 0 := by
    intro zero
    apply result_finite
    simp [addDistinct, zero]
  have host_eq : addHost (hom (-95051 : ZMod field)) left right =
      addDistinct left right := by
    simp [addHost, left_finite, right_finite, distinct]
  change denotePoint hom x y candidate =
    addHost (hom (-95051 : ZMod field)) left right
  rw [host_eq]
  exact sourceMeaning

end Cryptopals.SchoofPsi11CandidateHost
