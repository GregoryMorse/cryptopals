import SchoofPsi7BranchData
import SchoofPsi7JacobianMeaning

/-! The seventh-division addition branch has a checked quotient inverse,
    so its denominator is nonzero at every classical root. -/
namespace Cryptopals.SchoofPsi7BranchBridge

open Cryptopals.SchoofPsi7JacobianMeaning
open Cryptopals.SchoofPsi7JacobianSource

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem pair_nonzero_of_checked_inverse
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field))
    (value inverse : Coordinate)
    (certificate : pairMul value inverse = ⟨[1], []⟩) :
    denotePair hom x y value ≠ 0 := by
  have product := pair_mul_at_root hom x y root
    (by simpa only [pow_two] using curve) value inverse
  rw [certificate, scalar_at_root] at product
  simp only [Int.cast_one, map_one] at product
  intro zero
  rw [zero, zero_mul] at product
  exact one_ne_zero product

theorem first_y_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    denotePair hom x y first.y ≠ 0 :=
  pair_nonzero_of_checked_inverse hom x y root curve first.y
    Cryptopals.SchoofPsi7BranchData.firstYInverse
    Cryptopals.SchoofPsi7BranchData.first_y_inverse_checked

theorem doubled_y_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    denotePair hom x y doubled.y ≠ 0 :=
  pair_nonzero_of_checked_inverse hom x y root curve doubled.y
    Cryptopals.SchoofPsi7BranchData.doubledYInverse
    Cryptopals.SchoofPsi7BranchData.doubled_y_inverse_checked

theorem candidate_z_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    denotePair hom x y Cryptopals.SchoofPsi7ScanData.candidateZ ≠ 0 :=
  pair_nonzero_of_checked_inverse hom x y root curve
    Cryptopals.SchoofPsi7ScanData.candidateZ
    Cryptopals.SchoofPsi7BranchData.candidateZInverse
    Cryptopals.SchoofPsi7BranchData.candidate_z_inverse_checked

theorem add_h_polynomial_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi7PowerCompute.denote hom x
      Cryptopals.SchoofPsi7ScanData.addH.constant ≠ 0 := by
  have normalized :=
    Cryptopals.SchoofPsi7PowerBridge.normalized_source_root_of_classical
      hom x root
  have product := Cryptopals.SchoofPsi7PowerCompute.mulMod_at_root
    hom x Cryptopals.SchoofPsi7ScanData.addH.constant
    Cryptopals.SchoofPsi7BranchData.addHInverse normalized
  rw [Cryptopals.SchoofPsi7BranchData.add_h_inverse_checked] at product
  have one : Cryptopals.SchoofPsi7PowerCompute.denote hom x [1] = 1 := by
    simp [Cryptopals.SchoofPsi7PowerCompute.denote,
      Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  rw [one] at product
  intro zero
  rw [zero, zero_mul] at product
  exact one_ne_zero product

theorem add_h_pair_nonzero_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0) :
    denotePair hom x y Cryptopals.SchoofPsi7ScanData.addH ≠ 0 := by
  change denotePair hom x y
    ⟨Cryptopals.SchoofPsi7ScanData.addH.constant,
      Cryptopals.SchoofPsi7ScanData.addH.timesY⟩ ≠ 0
  rw [Cryptopals.SchoofPsi7BranchData.add_h_pure,
    constant_pair_meaning]
  exact add_h_polynomial_nonzero_at_root hom x root

theorem frobenius_square_x_ne_original
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    x ^ (field * field) ≠ x := by
  have nonzero := add_h_pair_nonzero_at_root hom x y root
  rw [← Cryptopals.SchoofPsi7BranchData.add_h_is_simple_difference,
    pair_sub_at_root] at nonzero
  have originX := congrArg Cryptopals.SchoofProjective.Point.x
    (source_origin_point_at_root hom x y)
  have secondX := congrArg Cryptopals.SchoofProjective.Point.x
    (source_second_point_at_root hom x y root curve)
  change denotePair hom x y origin.x = x at originX
  change denotePair hom x y second.x = x ^ (field * field) at secondX
  rw [originX, secondX] at nonzero
  exact Ne.symm (sub_ne_zero.mp nonzero)

theorem published_addition_uses_distinct_branch
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    Cryptopals.SchoofProjective.addHost
      (hom (-95051 : ZMod field))
      ⟨x ^ (field * field), y ^ (field * field), 1⟩ ⟨x, y, 1⟩ =
    Cryptopals.SchoofProjective.addDistinct
      ⟨x ^ (field * field), y ^ (field * field), 1⟩ ⟨x, y, 1⟩ := by
  have distinct := frobenius_square_x_ne_original hom x y root curve
  have cross : Cryptopals.SchoofProjective.crossX
      (⟨x ^ (field * field), y ^ (field * field), 1⟩ :
        Cryptopals.SchoofProjective.Point K) ⟨x, y, 1⟩ ≠ 0 := by
    simpa [Cryptopals.SchoofProjective.crossX] using
      (sub_ne_zero.mpr (Ne.symm distinct))
  simp [Cryptopals.SchoofProjective.addHost, cross]

theorem published_addition_z_nonzero
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    (Cryptopals.SchoofProjective.addDistinct
      (⟨x ^ (field * field), y ^ (field * field), 1⟩ :
        Cryptopals.SchoofProjective.Point K) ⟨x, y, 1⟩).z ≠ 0 := by
  have distinct := frobenius_square_x_ne_original hom x y root curve
  simpa [Cryptopals.SchoofProjective.addDistinct,
    Cryptopals.SchoofProjective.crossX] using
      (sub_ne_zero.mpr (Ne.symm distinct))

theorem published_candidate_z_nonzero
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    (Cryptopals.SchoofProjective.double
      (hom (-95051 : ZMod field))
      (Cryptopals.SchoofProjective.double
        (hom (-95051 : ZMod field))
        (⟨x ^ field, y ^ field, 1⟩ :
          Cryptopals.SchoofProjective.Point K))).z ≠ 0 := by
  have nonzero := candidate_z_nonzero_at_root hom x y root curve
  have meaning := source_candidate_at_root hom x y root curve
  rw [Cryptopals.SchoofPsi7SourceScan.candidate_matches_data] at meaning
  have zMeaning := congrArg Cryptopals.SchoofProjective.Point.z meaning
  change denotePair hom x y Cryptopals.SchoofPsi7ScanData.candidateZ = _
    at zMeaning
  rw [zMeaning] at nonzero
  exact nonzero

theorem published_middle_z_nonzero
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    (Cryptopals.SchoofProjective.double
      (hom (-95051 : ZMod field))
      (⟨x ^ field, y ^ field, 1⟩ :
        Cryptopals.SchoofProjective.Point K)).z ≠ 0 := by
  have candidate := published_candidate_z_nonzero hom x y root curve
  intro zero
  apply candidate
  change (2 : K) *
    (Cryptopals.SchoofProjective.double
      (hom (-95051 : ZMod field))
      (⟨x ^ field, y ^ field, 1⟩ :
        Cryptopals.SchoofProjective.Point K)).y *
    (Cryptopals.SchoofProjective.double
      (hom (-95051 : ZMod field))
      (⟨x ^ field, y ^ field, 1⟩ :
        Cryptopals.SchoofProjective.Point K)).z = 0
  rw [zero]
  ring

theorem published_first_y_nonzero
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    y ^ field ≠ 0 := by
  have nonzero := first_y_nonzero_at_root hom x y root curve
  have meaning := congrArg Cryptopals.SchoofProjective.Point.y
    (source_first_point_at_root hom x y root curve)
  change denotePair hom x y first.y = y ^ field at meaning
  rw [meaning] at nonzero
  exact nonzero

theorem published_projective_scan_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    Cryptopals.SchoofProjective.samePoint
      (Cryptopals.SchoofProjective.addDistinct
        ⟨x ^ (field * field), y ^ (field * field), 1⟩ ⟨x, y, 1⟩)
      (Cryptopals.SchoofProjective.double
        (hom (-95051 : ZMod field))
        (Cryptopals.SchoofProjective.double
          (hom (-95051 : ZMod field))
          ⟨x ^ field, y ^ field, 1⟩)) := by
  have targetZ := published_addition_z_nonzero hom x y root curve
  have candidateZ := published_candidate_z_nonzero hom x y root curve
  have cross :=
    Cryptopals.SchoofPsi7JacobianMeaning.published_formula_cross_at_root
      hom x y root curve
  dsimp only at cross
  unfold Cryptopals.SchoofProjective.samePoint
  split_ifs with zero
  · rcases zero with zero | zero
    · exact (targetZ zero).elim
    · exact (candidateZ zero).elim
  · exact cross

theorem published_doublings_use_finite_branch
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    let a := hom (-95051 : ZMod field)
    let point : Cryptopals.SchoofProjective.Point K :=
      ⟨x ^ field, y ^ field, 1⟩
    Cryptopals.SchoofProjective.doubleHost a
      (Cryptopals.SchoofProjective.doubleHost a point) =
        Cryptopals.SchoofProjective.double a
          (Cryptopals.SchoofProjective.double a point) := by
  let a := hom (-95051 : ZMod field)
  let point : Cryptopals.SchoofProjective.Point K :=
    ⟨x ^ field, y ^ field, 1⟩
  let doubled := Cryptopals.SchoofProjective.double a point
  have firstY : point.y ≠ 0 :=
    published_first_y_nonzero hom x y root curve
  have firstZ : point.z ≠ 0 := by simp [point]
  have first : Cryptopals.SchoofProjective.doubleHost a point = doubled := by
    simp [Cryptopals.SchoofProjective.doubleHost, firstY, firstZ, doubled]
  have candidateZ := published_candidate_z_nonzero hom x y root curve
  have doubleY : doubled.y ≠ 0 := by
    intro zero
    apply candidateZ
    change (2 : K) * doubled.y * doubled.z = 0
    rw [zero]
    ring
  have doubleZ : doubled.z ≠ 0 := by
    intro zero
    apply candidateZ
    change (2 : K) * doubled.y * doubled.z = 0
    rw [zero]
    ring
  dsimp only
  rw [first]
  simp [Cryptopals.SchoofProjective.doubleHost, doubleY, doubleZ,
    doubled]
  simp [a, point]

theorem published_host_scan_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (7 : ℤ)).map hom).eval x = 0)
    (curve : y ^ 2 = x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field)) :
    Cryptopals.SchoofProjective.samePoint
      (Cryptopals.SchoofProjective.addHost
        (hom (-95051 : ZMod field))
        ⟨x ^ (field * field), y ^ (field * field), 1⟩ ⟨x, y, 1⟩)
      (Cryptopals.SchoofProjective.doubleHost
        (hom (-95051 : ZMod field))
        (Cryptopals.SchoofProjective.doubleHost
          (hom (-95051 : ZMod field))
          ⟨x ^ field, y ^ field, 1⟩)) := by
  rw [published_addition_uses_distinct_branch hom x y root curve,
    published_doublings_use_finite_branch hom x y root curve]
  exact published_projective_scan_at_root hom x y root curve

end Cryptopals.SchoofPsi7BranchBridge
