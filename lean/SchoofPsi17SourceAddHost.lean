import SchoofPsi17JacobianMeaning

/-! A certified source distinct-addition result with nonzero Z must use
    the same branch as the full host addition, including infinity cases. -/
namespace Cryptopals.SchoofPsi17SourceAddHost

open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofPsi17JacobianMeaning
open Cryptopals.SchoofProjective

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem checked_add_is_host_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x)
    (left right result : SourcePoint)
    (checked : sourceAddDistinct left right = result)
    (finite : (denotePoint hom x y result).z ≠ 0) :
    denotePoint hom x y result =
      addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y left) (denotePoint hom x y right) := by
  let l := denotePoint hom x y left
  let r := denotePoint hom x y right
  have sourceMeaning := source_add_distinct_at_root
    hom x y root curve left right
  rw [checked] at sourceMeaning
  have result_finite : (addDistinct l r).z ≠ 0 := by
    rw [← sourceMeaning]
    exact finite
  have left_finite : l.z ≠ 0 := by
    intro zero
    apply result_finite
    simp [addDistinct, zero, l]
  have right_finite : r.z ≠ 0 := by
    intro zero
    apply result_finite
    simp [addDistinct, zero, r]
  have distinct : crossX l r ≠ 0 := by
    intro zero
    apply result_finite
    simp [addDistinct, zero]
  have host_eq : addHost (hom (-95051 : ZMod field)) l r =
      addDistinct l r := by
    simp [addHost, left_finite, right_finite, distinct]
  change denotePoint hom x y result =
    addHost (hom (-95051 : ZMod field)) l r
  rw [host_eq]
  exact sourceMeaning

end Cryptopals.SchoofPsi17SourceAddHost
