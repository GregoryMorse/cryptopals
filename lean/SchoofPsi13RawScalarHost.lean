import SchoofPsi13RawMeaning

/-! The unreduced source operations agree with the complete host group
    operation whenever their output is finite. -/
namespace Cryptopals.SchoofPsi13RawScalarHost

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint denotePair)
open Cryptopals.SchoofProjective

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem checked_double_is_host
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x)
    (input output : SourcePoint)
    (checked : sourceDouble curveA input = output)
    (finite : (denotePoint hom x y output).z ≠ 0) :
    denotePoint hom x y output =
      doubleHost (hom (-95051 : ZMod field))
        (denotePoint hom x y input) := by
  let p := denotePoint hom x y input
  have meaning := Cryptopals.SchoofPsi13RawMeaning.source_double_at_curve
    hom x y (by simpa [Cryptopals.SchoofPsi13FastPair.cubic] using curve)
    curveA input
  rw [checked] at meaning
  have a : denotePair hom x y curveA = hom (-95051 : ZMod field) := by
    simpa [curveA] using
      Cryptopals.SchoofPsi13JacobianMeaning.scalar_at_root hom x y (-95051)
  rw [a] at meaning
  have output_finite : (double (hom (-95051 : ZMod field)) p).z ≠ 0 := by
    rw [← meaning]
    exact finite
  have input_z : p.z ≠ 0 := by
    intro zero
    apply output_finite
    simp [double, zero]
  have input_y : p.y ≠ 0 := by
    intro zero
    apply output_finite
    simp [double, zero]
  rw [show doubleHost (hom (-95051 : ZMod field)) p =
      double (hom (-95051 : ZMod field)) p by
        simp [doubleHost, input_z, input_y]]
  exact meaning

theorem checked_add_is_host
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x)
    (left right result : SourcePoint)
    (checked : sourceAddDistinct left right = result)
    (finite : (denotePoint hom x y result).z ≠ 0) :
    denotePoint hom x y result =
      addHost (hom (-95051 : ZMod field))
        (denotePoint hom x y left) (denotePoint hom x y right) := by
  let l := denotePoint hom x y left
  let r := denotePoint hom x y right
  have meaning := Cryptopals.SchoofPsi13RawMeaning.source_add_distinct_at_curve
    hom x y (by simpa [Cryptopals.SchoofPsi13FastPair.cubic] using curve)
    left right
  rw [checked] at meaning
  have result_finite : (addDistinct l r).z ≠ 0 := by
    rw [← meaning]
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
  exact meaning

end Cryptopals.SchoofPsi13RawScalarHost
