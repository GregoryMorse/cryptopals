import SchoofProjectiveScanGroup
import SchoofPsi7BranchBridge
import SchoofFrobeniusPoint
import SchoofFrobeniusMatrix

/-! Transport the certified seventh-division host scan to the genuine
    group law on the published elliptic curve. -/
namespace Cryptopals.SchoofPsi7GeometricScan

set_option maxHeartbeats 1000000

open Cryptopals.SchoofProjective
open Cryptopals.SchoofProjectiveGroup
open Cryptopals.QuadraticTwistCount

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem geometric_scan_on_classical_root
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (point : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Nonsingular x y)
    (root : ((W.preΨ (7 : ℤ)).map
      (algebraMap (ZMod field) K)).eval x = 0)
    (curve : y ^ 2 = x ^ 3 +
      (algebraMap (ZMod field) K) (-95051 : ZMod field) * x +
      (algebraMap (ZMod field) K) (11279326 : ZMod field)) :
    ∃ first : (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Nonsingular (x ^ field) (y ^ field),
      ∃ second : (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Nonsingular
          (x ^ (field * field)) (y ^ (field * field)),
        WeierstrassCurve.Affine.Point.some
            (x ^ (field * field)) (y ^ (field * field)) second +
          WeierstrassCurve.Affine.Point.some x y point =
            4 • WeierstrassCurve.Affine.Point.some
              (x ^ field) (y ^ field) first := by
  let hom := algebraMap (ZMod field) K
  have aEq : hom (-95051 : ZMod field) = ((-95051 : ℤ) : K) := by
    simpa only [Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  have bEq : hom (11279326 : ZMod field) = ((11279326 : ℤ) : K) := by
    simpa only [Int.cast_ofNat] using
      (map_intCast hom (11279326 : ℤ))
  obtain ⟨first, _⟩ :=
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
      (-95051) 11279326 field x y point
  obtain ⟨secondRaw, _⟩ :=
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
      (-95051) 11279326 field (x ^ field) (y ^ field) first
  have second : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Nonsingular
        (x ^ (field * field)) (y ^ (field * field)) := by
    simpa only [pow_mul] using secondRaw
  refine ⟨first, second, ?_⟩
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  have aSource : a = hom (-95051 : ZMod field) := aEq.symm
  let left : Point K := ⟨x ^ (field * field), y ^ (field * field), 1⟩
  let right : Point K := ⟨x, y, 1⟩
  let image : Point K := ⟨x ^ field, y ^ field, 1⟩
  have twoNonzero : (2 : K) ≠ 0 :=
    Cryptopals.SchoofPsi5Published.published_two_nonzero
  have imageFinite : image.z ≠ 0 := by simp [image]
  have imageOnCurve : ∀ _h : image.z ≠ 0,
      (shortCurve a b).Nonsingular
        (image.x / image.z ^ 2) (image.y / image.z ^ 3) := by
    intro _
    simpa [a, b, image] using first
  have leftOnCurve : ∀ _h : left.z ≠ 0,
      (shortCurve a b).Nonsingular
        (left.x / left.z ^ 2) (left.y / left.z ^ 3) := by
    intro _
    simpa [a, b, left] using second
  have rightOnCurve : ∀ _h : right.z ≠ 0,
      (shortCurve a b).Nonsingular
        (right.x / right.z ^ 2) (right.y / right.z ^ 3) := by
    intro _
    simpa [a, b, right] using point
  have middleFinite : (doubleHost a image).z ≠ 0 := by
    have firstY :=
      Cryptopals.SchoofPsi7BranchBridge.published_first_y_nonzero
        hom x y root curve
    have formula :=
      Cryptopals.SchoofPsi7BranchBridge.published_middle_z_nonzero
        hom x y root curve
    simpa [doubleHost, aSource, image, firstY] using formula
  have targetFinite : (addHost a left right).z ≠ 0 := by
    rw [show addHost a left right = addDistinct left right by
      simpa [aSource, left, right] using
        (Cryptopals.SchoofPsi7BranchBridge.published_addition_uses_distinct_branch
          hom x y root curve)]
    simpa [left, right] using
      (Cryptopals.SchoofPsi7BranchBridge.published_addition_z_nonzero
        hom x y root curve)
  have candidateFinite : (doubleHost a (doubleHost a image)).z ≠ 0 := by
    rw [show doubleHost a (doubleHost a image) =
        double a (double a image) by
      simpa [aSource, image] using
        (Cryptopals.SchoofPsi7BranchBridge.published_doublings_use_finite_branch
          hom x y root curve)]
    simpa [aSource, image] using
      (Cryptopals.SchoofPsi7BranchBridge.published_candidate_z_nonzero
        hom x y root curve)
  have hostScan : samePoint (addHost a left right)
      (doubleHost a (doubleHost a image)) :=
    by simpa [aSource, left, right, image] using
      (Cryptopals.SchoofPsi7BranchBridge.published_host_scan_at_root
        hom x y root curve)
  have groupScan :=
    Cryptopals.SchoofProjectiveScanGroup.host_scan_implies_group_equation
      a b left right image twoNonzero imageFinite
      leftOnCurve rightOnCurve imageOnCurve middleFinite targetFinite
      candidateFinite hostScan
  simp [decode, left, right, image] at groupScan
  exact groupScan

theorem group_scan_on_seven_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (point : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Point)
    (killed : 7 • point = 0) :
    let frobenius := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
      (K := K) (-95051) 11279326 field
    frobenius (frobenius point) + point = 4 • frobenius point := by
  let frobenius := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
    (K := K) (-95051) 11279326 field
  cases point with
  | zero =>
      change frobenius (frobenius 0) + 0 = 4 • frobenius 0
      simp
  | some x y onCurve =>
      let hom := algebraMap (ZMod field) K
      obtain ⟨root, curve⟩ :=
        Cryptopals.SchoofPsi7PowerBridge.published_seven_torsion_root_and_curve
          x y onCurve killed
      obtain ⟨first, second, scan⟩ :=
        geometric_scan_on_classical_root x y onCurve root curve
      obtain ⟨firstRaw, firstStep⟩ :=
        Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
          (-95051) 11279326 field x y onCurve
      have firstEq : frobenius
          (WeierstrassCurve.Affine.Point.some x y onCurve) =
          WeierstrassCurve.Affine.Point.some
            (x ^ field) (y ^ field) first := by
        simpa only [frobenius] using firstStep
      obtain ⟨secondRaw, secondStep⟩ :=
        Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
          (-95051) 11279326 field (x ^ field) (y ^ field) first
      have secondEq : frobenius
          (frobenius (WeierstrassCurve.Affine.Point.some x y onCurve)) =
          WeierstrassCurve.Affine.Point.some
            (x ^ (field * field)) (y ^ (field * field)) second := by
        rw [firstEq]
        simpa only [frobenius, pow_mul] using secondStep
      dsimp only
      rw [secondEq, firstEq]
      exact scan

/-- The published Ψ₇ certificate now proves the scan equation for the
    actual Frobenius endomorphism on all 49 seven-torsion points. -/
theorem published_seven_torsion_scan
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic] :
    ∀ point : AddSubgroup.torsionBy
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point 7,
      let frobenius :=
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) field (-95051) 11279326 7
      frobenius (frobenius point) + point = 4 • frobenius point := by
  intro point
  have killed : 7 • (point :
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point) = 0 :=
    AddSubgroup.torsionBy.nsmul_iff.mp point.property
  have groupScan := group_scan_on_seven_torsion
    (point : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Point) killed
  apply Subtype.ext
  simpa only [Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius_apply,
    AddSubgroup.coe_add, AddSubgroup.coe_nsmul] using groupScan

end Cryptopals.SchoofPsi7GeometricScan
