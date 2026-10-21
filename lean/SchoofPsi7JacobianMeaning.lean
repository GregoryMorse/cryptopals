import SchoofPsi7SourceScan
import SchoofPsi7SquareBridge

/-! Rootwise meaning of the manual seventh-torsion Jacobian arithmetic.
    These lemmas identify each source pair operation with its field
    counterpart before any exceptional-branch argument. -/
namespace Cryptopals.SchoofPsi7JacobianMeaning

open Cryptopals.SchoofPsi7JacobianSource
open Cryptopals.SchoofTorsionRing

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

noncomputable abbrev denotePair {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (value : Coordinate) : K :=
  Cryptopals.SchoofIntegerCertificate.integerPairAt field hom x y value

theorem constant_pair_meaning {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (value : List ℤ) :
    denotePair hom x y ⟨value, []⟩ =
      Cryptopals.SchoofPsi7PowerCompute.denote hom x value := by
  simp [denotePair, Cryptopals.SchoofIntegerCertificate.integerPairAt,
    Cryptopals.SchoofPsi7PowerCompute.denote,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]

theorem times_y_pair_meaning {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (value : List ℤ) :
    denotePair hom x y ⟨[], value⟩ =
      y * Cryptopals.SchoofPsi7PowerCompute.denote hom x value := by
  simp [denotePair, Cryptopals.SchoofIntegerCertificate.integerPairAt,
    Cryptopals.SchoofPsi7PowerCompute.denote,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  ring

theorem pair_add_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (left right : Coordinate) :
    denotePair hom x y (pairAdd left right) =
      denotePair hom x y left + denotePair hom x y right := by
  simp only [denotePair,
    Cryptopals.SchoofIntegerCertificate.integerPairAt, pairAdd,
    Cryptopals.SchoofIntBridge.sourceIntegerAdd_correct,
    Polynomial.eval₂_add]
  ring

theorem pair_neg_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (value : Coordinate) :
    denotePair hom x y (pairNeg value) =
      -denotePair hom x y value := by
  simp only [denotePair,
    Cryptopals.SchoofIntegerCertificate.integerPairAt, pairNeg,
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
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y * y = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field))
    (left right : Coordinate) :
    denotePair hom x y (pairMul left right) =
      denotePair hom x y left * denotePair hom x y right := by
  exact Cryptopals.SchoofIntegerCertificate.pythonIntegerPairMul_at_root
    field hom Cryptopals.SchoofPsi7PowerCompute.initial
      [11279326, -95051, 0, 1] 7
    Cryptopals.SchoofPsi7PowerCompute.inverseLead x y left right
    Cryptopals.SchoofPsi7PowerCompute.inverse_lead_mod_field
    (Cryptopals.SchoofPsi7PowerBridge.normalized_source_root_of_classical
      hom x root)
    (by
      change y * y = Cryptopals.SchoofPsi7PowerCompute.denote hom x
        [11279326, -95051, 0, 1]
      rw [Cryptopals.SchoofPsi7PowerBridge.cubic_denotation]
      exact curve)

theorem scalar_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (scalar : ℤ) :
    denotePair hom x y ⟨[scalar], []⟩ = hom (scalar : ZMod field) := by
  simp [denotePair, Cryptopals.SchoofIntegerCertificate.integerPairAt,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  rw [← Polynomial.C_eq_intCast (R := ZMod field) scalar,
    Polynomial.eval₂_C, map_intCast]

theorem pair_scale_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y * y = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field))
    (scalar : ℤ) (value : Coordinate) :
    denotePair hom x y (pairScale scalar value) =
      hom (scalar : ZMod field) * denotePair hom x y value := by
  rw [pairScale, pair_mul_at_root hom x y root curve,
    scalar_at_root]

noncomputable def denotePoint {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (point : SourcePoint) :
    Cryptopals.SchoofProjective.Point K :=
  ⟨denotePair hom x y point.x, denotePair hom x y point.y,
    denotePair hom x y point.z⟩

theorem source_double_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y * y = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field))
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
    simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceDouble, Id.run, pure,
      pair_sub_at_root hom x y, pair_add_at_root hom x y,
      pair_mul_at_root hom x y root curve,
      pair_scale_at_root hom x y root curve,
      Cryptopals.SchoofProjective.double]
    simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceDouble, Id.run, pure,
      pair_mul_at_root hom x y root curve,
      pair_scale_at_root hom x y root curve,
      Cryptopals.SchoofProjective.double]
    simp only [map_intCast]
    ring

theorem source_add_distinct_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y * y = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field))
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
    simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceAddDistinct, Id.run, pure,
      pair_sub_at_root hom x y, pair_mul_at_root hom x y root curve,
      pair_scale_at_root hom x y root curve,
      Cryptopals.SchoofProjective.addDistinct,
      Cryptopals.SchoofProjective.crossX,
      Cryptopals.SchoofProjective.crossY]
    simp only [map_intCast]
    ring
  · simp only [denotePoint, sourceAddDistinct, Id.run, pure,
      pair_sub_at_root hom x y, pair_mul_at_root hom x y root curve,
      pair_scale_at_root hom x y root curve,
      Cryptopals.SchoofProjective.addDistinct,
      Cryptopals.SchoofProjective.crossX,
      Cryptopals.SchoofProjective.crossY]
    ring

theorem scan_cross_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y * y = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    let target := denotePoint hom x y
      Cryptopals.SchoofPsi7SourceScan.target
    let candidate := denotePoint hom x y
      Cryptopals.SchoofPsi7SourceScan.candidate
    target.x * candidate.z ^ 2 = candidate.x * target.z ^ 2 ∧
      target.y * candidate.z ^ 3 = candidate.y * target.z ^ 3 := by
  obtain ⟨hx, hy⟩ :=
    Cryptopals.SchoofPsi7SourceScan.exact_source_scan
  have xEqual := congrArg (denotePair hom x y) hx
  have yEqual := congrArg (denotePair hom x y) hy
  simp only [pair_mul_at_root hom x y root curve] at xEqual yEqual
  dsimp only
  constructor
  · simpa only [denotePoint, pow_two] using xEqual
  · simpa only [denotePoint, pow_three] using yEqual

theorem source_first_point_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    denotePoint hom x y first = ⟨x ^ field, y ^ field, 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext
  · change denotePair hom x y ⟨Cryptopals.SchoofPsi7ScanData.firstX, []⟩ = _
    rw [constant_pair_meaning,
      Cryptopals.SchoofPsi7ScanCross.first_x_matches_checked_ladder]
    exact Cryptopals.SchoofPsi7PowerBridge.x_frobenius_at_classical_root
      hom x root
  · change denotePair hom x y
      ⟨[], Cryptopals.SchoofPsi7ScanData.firstYRatio⟩ = _
    rw [times_y_pair_meaning,
      Cryptopals.SchoofPsi7ScanCross.first_yratio_matches_checked_ladder]
    exact (Cryptopals.SchoofPsi7PowerBridge.frobenius_coordinates_at_classical_root
      hom x y root curve).2
  · change denotePair hom x y ⟨[1], []⟩ = 1
    rw [scalar_at_root]
    simp

theorem source_second_point_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    denotePoint hom x y second =
      ⟨x ^ (field * field), y ^ (field * field), 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext
  · change denotePair hom x y ⟨Cryptopals.SchoofPsi7ScanData.secondX, []⟩ = _
    rw [constant_pair_meaning]
    exact Cryptopals.SchoofPsi7SquareBridge.scan_second_x_at_classical_root
      hom x root
  · change denotePair hom x y
      ⟨[], Cryptopals.SchoofPsi7ScanData.secondYRatio⟩ = _
    rw [times_y_pair_meaning]
    exact Cryptopals.SchoofPsi7SquareBridge.scan_second_y_at_classical_root
      hom x y root curve
  · change denotePair hom x y ⟨[1], []⟩ = 1
    rw [scalar_at_root]
    simp

theorem source_origin_point_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :
    denotePoint hom x y origin = ⟨x, y, 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext
  · change denotePair hom x y ⟨[0, 1], []⟩ = x
    rw [constant_pair_meaning]
    exact Cryptopals.SchoofPsi7PowerCompute.denote_x hom x
  · change denotePair hom x y ⟨[], [1]⟩ = y
    rw [times_y_pair_meaning]
    simp [Cryptopals.SchoofPsi7PowerCompute.denote,
      Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  · change denotePair hom x y ⟨[1], []⟩ = 1
    rw [scalar_at_root]
    simp

theorem source_curve_a_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :
    denotePair hom x y curveA = hom (-95051 : ZMod field) := by
  change denotePair hom x y ⟨[-95051], []⟩ = _
  exact scalar_at_root hom x y (-95051)

theorem source_candidate_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    denotePoint hom x y Cryptopals.SchoofPsi7SourceScan.candidate =
      Cryptopals.SchoofProjective.double
        (hom (-95051 : ZMod field))
        (Cryptopals.SchoofProjective.double
          (hom (-95051 : ZMod field))
          ⟨x ^ field, y ^ field, 1⟩) := by
  rw [Cryptopals.SchoofPsi7SourceScan.candidate,
    source_double_at_root hom x y root (by simpa only [pow_two] using curve),
    source_double_at_root hom x y root (by simpa only [pow_two] using curve),
    source_curve_a_at_root,
    source_first_point_at_root hom x y root curve]

theorem source_target_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    denotePoint hom x y Cryptopals.SchoofPsi7SourceScan.target =
      Cryptopals.SchoofProjective.addDistinct
        ⟨x ^ (field * field), y ^ (field * field), 1⟩ ⟨x, y, 1⟩ := by
  rw [Cryptopals.SchoofPsi7SourceScan.target,
    source_add_distinct_at_root hom x y root
      (by simpa only [pow_two] using curve),
    source_second_point_at_root hom x y root curve,
    source_origin_point_at_root]

/-- The nonexceptional Jacobian formulas for `π²(P)+P` and `[4]π(P)`
    have equal projective cross-products at every classical seventh root.
    Exceptional-branch exclusion is the remaining group-law obligation. -/
theorem published_formula_cross_at_root {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    let target := Cryptopals.SchoofProjective.addDistinct
      ⟨x ^ (field * field), y ^ (field * field), 1⟩ ⟨x, y, 1⟩
    let candidate := Cryptopals.SchoofProjective.double
      (hom (-95051 : ZMod field))
      (Cryptopals.SchoofProjective.double
        (hom (-95051 : ZMod field)) ⟨x ^ field, y ^ field, 1⟩)
    target.x * candidate.z ^ 2 = candidate.x * target.z ^ 2 ∧
      target.y * candidate.z ^ 3 = candidate.y * target.z ^ 3 := by
  have result := scan_cross_at_root hom x y root
    (by simpa only [pow_two] using curve)
  dsimp only at result ⊢
  rw [source_target_at_root hom x y root curve,
    source_candidate_at_root hom x y root curve] at result
  exact result

end Cryptopals.SchoofPsi7JacobianMeaning
