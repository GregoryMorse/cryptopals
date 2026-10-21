import SchoofPsi13RawSource
import SchoofPsi13JacobianMeaning

/-! Unreduced source arithmetic denotes the genuine Jacobian formulas
    at every point of the published curve, without a Ψ₁₃ root premise. -/
namespace Cryptopals.SchoofPsi13RawMeaning

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePair denotePoint)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem pair_add_at_curve {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (left right : Coordinate) :
    denotePair hom x y (pairAdd left right) =
      denotePair hom x y left + denotePair hom x y right := by
  simp only [denotePair,
    Cryptopals.SchoofIntegerCertificate.integerPairAt, pairAdd,
    sourceIntegerAdd_correct, Polynomial.eval₂_add]
  ring

theorem pair_neg_at_curve {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (value : Coordinate) :
    denotePair hom x y (pairNeg value) =
      -denotePair hom x y value := by
  simp only [denotePair,
    Cryptopals.SchoofIntegerCertificate.integerPairAt, pairNeg,
    sourceIntegerNeg_correct, Polynomial.eval₂_neg]
  ring

theorem pair_sub_at_curve {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (left right : Coordinate) :
    denotePair hom x y (pairSub left right) =
      denotePair hom x y left - denotePair hom x y right := by
  rw [pairSub, pair_add_at_curve, pair_neg_at_curve, sub_eq_add_neg]

theorem pair_mul_at_curve {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        [11279326, -95051, 0, 1])).eval₂ hom x)
    (left right : Coordinate) :
    denotePair hom x y (pairMul left right) =
      denotePair hom x y left * denotePair hom x y right := by
  exact Cryptopals.SchoofIntegerCertificate.integerPairMulWith_at_root
    field hom x y id [11279326, -95051, 0, 1] left right
    (by intro values; rfl) curve

theorem pair_scale_at_curve {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        [11279326, -95051, 0, 1])).eval₂ hom x)
    (scalar : Int) (value : Coordinate) :
    denotePair hom x y (pairScale scalar value) =
      hom (scalar : ZMod field) * denotePair hom x y value := by
  rw [pairScale, pair_mul_at_curve hom x y curve]
  exact congrArg (· * denotePair hom x y value)
    (Cryptopals.SchoofPsi13JacobianMeaning.scalar_at_root hom x y scalar)

theorem source_double_at_curve {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        [11279326, -95051, 0, 1])).eval₂ hom x)
    (a : Coordinate) (point : SourcePoint) :
    denotePoint hom x y (sourceDouble a point) =
      Cryptopals.SchoofProjective.double
        (denotePair hom x y a) (denotePoint hom x y point) := by
  apply Cryptopals.SchoofProjective.Point.ext
  · simp only [denotePoint, sourceDouble, Id.run, pure,
      pair_sub_at_curve hom x y, pair_add_at_curve hom x y,
      pair_mul_at_curve hom x y curve,
      pair_scale_at_curve hom x y curve,
      Cryptopals.SchoofProjective.double]
    try simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceDouble, Id.run, pure,
      pair_sub_at_curve hom x y, pair_add_at_curve hom x y,
      pair_mul_at_curve hom x y curve,
      pair_scale_at_curve hom x y curve,
      Cryptopals.SchoofProjective.double]
    try simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceDouble, Id.run, pure,
      pair_mul_at_curve hom x y curve,
      pair_scale_at_curve hom x y curve,
      Cryptopals.SchoofProjective.double]
    try simp only [map_intCast]
    ring

theorem source_add_distinct_at_curve {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (fromCoefficients (castCoefficients field
        [11279326, -95051, 0, 1])).eval₂ hom x)
    (left right : SourcePoint) :
    denotePoint hom x y (sourceAddDistinct left right) =
      Cryptopals.SchoofProjective.addDistinct
        (denotePoint hom x y left) (denotePoint hom x y right) := by
  apply Cryptopals.SchoofProjective.Point.ext
  · simp only [denotePoint, sourceAddDistinct, Id.run, pure,
      pair_sub_at_curve hom x y, pair_mul_at_curve hom x y curve,
      pair_scale_at_curve hom x y curve,
      Cryptopals.SchoofProjective.addDistinct,
      Cryptopals.SchoofProjective.crossX,
      Cryptopals.SchoofProjective.crossY]
    try simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceAddDistinct, Id.run, pure,
      pair_sub_at_curve hom x y, pair_mul_at_curve hom x y curve,
      pair_scale_at_curve hom x y curve,
      Cryptopals.SchoofProjective.addDistinct,
      Cryptopals.SchoofProjective.crossX,
      Cryptopals.SchoofProjective.crossY]
    try simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceAddDistinct, Id.run, pure,
      pair_sub_at_curve hom x y, pair_mul_at_curve hom x y curve,
      Cryptopals.SchoofProjective.addDistinct,
      Cryptopals.SchoofProjective.crossX]
    try simp only [map_intCast]
    ring

end Cryptopals.SchoofPsi13RawMeaning
