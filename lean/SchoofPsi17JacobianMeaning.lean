import SchoofPsi17JacobianSource

/-! The source-shaped seventeenth-torsion Jacobian operations denote the
    corresponding field operations at every division root. -/
namespace Cryptopals.SchoofPsi17JacobianMeaning

open Cryptopals.SchoofPsi17JacobianSource
open Cryptopals.SchoofTorsionRing

private abbrev field : ℕ := 233970423115425145524320034830162017933

noncomputable abbrev denotePair {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (value : Coordinate) : K :=
  Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y value

theorem pair_add_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (left right : Coordinate) :
    denotePair hom x y (pairAdd left right) =
      denotePair hom x y left + denotePair hom x y right := by
  simp only [denotePair,
    Cryptopals.SchoofIntegerCertificate.integerPairAt, pairAdd,
    Cryptopals.SchoofPsi17FastPair.add,
    Cryptopals.SchoofIntBridge.normalizeFieldArray_polynomial,
    Cryptopals.SchoofIntBridge.sourceIntegerAdd_correct,
    Polynomial.eval₂_add]
  ring

theorem pair_neg_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (value : Coordinate) :
    denotePair hom x y (pairNeg value) =
      -denotePair hom x y value := by
  simp only [denotePair,
    Cryptopals.SchoofIntegerCertificate.integerPairAt, pairNeg,
    Cryptopals.SchoofIntBridge.normalizeFieldArray_polynomial,
    Cryptopals.SchoofIntBridge.sourceIntegerNeg_correct,
    Polynomial.eval₂_neg]
  ring

theorem pair_sub_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (left right : Coordinate) :
    denotePair hom x y (pairSub left right) =
      denotePair hom x y left - denotePair hom x y right := by
  rw [pairSub, pair_add_at_root, pair_neg_at_root, sub_eq_add_neg]

theorem pair_mul_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (Cryptopals.SchoofIntBridge.castCoefficients field
        Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x)
    (left right : Coordinate) :
    denotePair hom x y (pairMul left right) =
      denotePair hom x y left * denotePair hom x y right :=
  Cryptopals.SchoofPsi17FastPair.pairMul_at_root hom x y
    left right root curve

theorem scalar_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (scalar : Int) :
    denotePair hom x y ⟨[scalar], []⟩ = hom (scalar : ZMod field) := by
  simp [denotePair, Cryptopals.SchoofIntegerCertificate.integerPairAt,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  rw [← Polynomial.C_eq_intCast (R := ZMod field) scalar,
    Polynomial.eval₂_C, map_intCast]

theorem pair_scale_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (Cryptopals.SchoofIntBridge.castCoefficients field
        Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x)
    (scalar : Int) (value : Coordinate) :
    denotePair hom x y (pairScale scalar value) =
      hom (scalar : ZMod field) * denotePair hom x y value := by
  rw [pairScale, pair_mul_at_root hom x y root curve, scalar_at_root]

noncomputable def denotePoint {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (point : SourcePoint) :
    Cryptopals.SchoofProjective.Point K :=
  ⟨denotePair hom x y point.x, denotePair hom x y point.y,
    denotePair hom x y point.z⟩

theorem source_double_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (Cryptopals.SchoofIntBridge.castCoefficients field
        Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x)
    (a : Coordinate) (point : SourcePoint) :
    denotePoint hom x y (sourceDouble a point) =
      Cryptopals.SchoofProjective.double
        (denotePair hom x y a) (denotePoint hom x y point) := by
  apply Cryptopals.SchoofProjective.Point.ext
  · simp only [denotePoint, sourceDouble, Id.run, pure,
      pair_sub_at_root hom x y, pair_add_at_root hom x y,
      pair_mul_at_root hom x y root curve,
      pair_scale_at_root hom x y root curve,
      Cryptopals.SchoofProjective.double]
    try simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceDouble, Id.run, pure,
      pair_sub_at_root hom x y, pair_add_at_root hom x y,
      pair_mul_at_root hom x y root curve,
      pair_scale_at_root hom x y root curve,
      Cryptopals.SchoofProjective.double]
    try simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceDouble, Id.run, pure,
      pair_mul_at_root hom x y root curve,
      pair_scale_at_root hom x y root curve,
      Cryptopals.SchoofProjective.double]
    try simp only [map_intCast]
    ring

theorem source_add_distinct_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (Cryptopals.SchoofIntBridge.castCoefficients field
        Cryptopals.SchoofPsi17FastPair.cubic)).eval₂ hom x)
    (left right : SourcePoint) :
    denotePoint hom x y (sourceAddDistinct left right) =
      Cryptopals.SchoofProjective.addDistinct
        (denotePoint hom x y left) (denotePoint hom x y right) := by
  apply Cryptopals.SchoofProjective.Point.ext
  · simp only [denotePoint, sourceAddDistinct, Id.run, pure,
      pair_sub_at_root hom x y, pair_mul_at_root hom x y root curve,
      pair_scale_at_root hom x y root curve,
      Cryptopals.SchoofProjective.addDistinct,
      Cryptopals.SchoofProjective.crossX,
      Cryptopals.SchoofProjective.crossY]
    try simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceAddDistinct, Id.run, pure,
      pair_sub_at_root hom x y, pair_mul_at_root hom x y root curve,
      pair_scale_at_root hom x y root curve,
      Cryptopals.SchoofProjective.addDistinct,
      Cryptopals.SchoofProjective.crossX,
      Cryptopals.SchoofProjective.crossY]
    try simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceAddDistinct, Id.run, pure,
      pair_sub_at_root hom x y, pair_mul_at_root hom x y root curve,
      pair_scale_at_root hom x y root curve,
      Cryptopals.SchoofProjective.addDistinct,
      Cryptopals.SchoofProjective.crossX,
      Cryptopals.SchoofProjective.crossY]
    try simp only [map_intCast]
    ring

end Cryptopals.SchoofPsi17JacobianMeaning
