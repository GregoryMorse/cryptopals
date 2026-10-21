import SchoofPsi17GeometricScan
import SchoofPsi17PublishedConverse
import SchoofPsi17TorsionCount
import SchoofFrobeniusMatrix

/-! The certified Ψ₁₇ scan applies to every point of the full geometric
    seventeen-torsion subgroup, not merely to selected roots. -/
namespace Cryptopals.SchoofPsi17FullScan

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

set_option maxHeartbeats 0

private theorem transport_killed
    {K : Type*} [Field K] [DecidableEq K]
    {C D : WeierstrassCurve.Affine K} [C.IsElliptic] [D.IsElliptic]
    (same : C = D) (x y : K)
    (first : C.Nonsingular x y) (second : D.Nonsingular x y)
    (killed : 17 • (WeierstrassCurve.Affine.Point.some x y first : C.Point) = 0) :
    17 • (WeierstrassCurve.Affine.Point.some x y second : D.Point) = 0 := by
  subst D
  simpa only [Subsingleton.elim first second] using killed

theorem group_scan_on_seventeen_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (point : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Point)
    (killed : 17 • point = 0) :
    let frobenius := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
      (K := K) (-95051) 11279326 field
    frobenius (frobenius point) + 10 • point = 13 • frobenius point := by
  let frobenius := Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
    (K := K) (-95051) 11279326 field
  cases point with
  | zero =>
      change frobenius (frobenius 0) + 10 • (0 : (shortCurve ((-95051 : ℤ) : K)
          ((11279326 : ℤ) : K)).Point) =
        13 • frobenius 0
      simp
  | some x y onCurve =>
      let hom := algebraMap (ZMod field) K
      let a : K := ((-95051 : ℤ) : K)
      let b : K := ((11279326 : ℤ) : K)
      have ha : hom (-95051 : ZMod field) = a := by
        change hom (-95051 : ZMod field) = ((-95051 : ℤ) : K)
        simpa only [Int.cast_neg, Int.cast_ofNat] using
          (map_intCast hom (-95051 : ℤ))
      have hb : hom (11279326 : ZMod field) = b := by
        change hom (11279326 : ZMod field) = ((11279326 : ℤ) : K)
        simpa only [Int.cast_ofNat] using
          (map_intCast hom (11279326 : ℤ))
      have curveMap : W.map hom =
          Cryptopals.SchoofTorsionRing.shortCurve a b := by
        ext <;> simp [W, Cryptopals.SchoofTorsionRing.shortCurve, ha, hb]
      have psiMap : (W.preΨ (17 : ℤ)).map hom =
          (Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
            (17 : ℤ) := by
        rw [← WeierstrassCurve.map_preΨ, curveMap]
      haveI : (shortCurve (hom (-95051 : ZMod field))
          (hom (11279326 : ZMod field))).IsElliptic := by
        rw [ha, hb]
        infer_instance
      have onCurveHom : (shortCurve (hom (-95051 : ZMod field))
          (hom (11279326 : ZMod field))).Nonsingular x y := by
        simpa only [ha, hb] using onCurve
      have curveEq : shortCurve a b =
          shortCurve (hom (-95051 : ZMod field))
            (hom (11279326 : ZMod field)) := by
        rw [ha, hb]
      have killedHom : 17 • (WeierstrassCurve.Affine.Point.some
          x y onCurveHom : (shortCurve (hom (-95051 : ZMod field))
            (hom (11279326 : ZMod field))).Point) = 0 := by
        exact transport_killed curveEq x y onCurve onCurveHom killed
      have rootBase :=
        Cryptopals.SchoofPsi17PublishedConverse.seventeen_torsion_implies_published_root
          x y onCurveHom killedHom
      have root : ((W.preΨ (17 : ℤ)).map hom).eval x = 0 := by
        rw [Polynomial.eval_map]
        exact rootBase
      have curve : y ^ 2 = x ^ 3 + a * x + b := by
        have h := onCurve.1
        rw [(shortCurve a b).equation_iff] at h
        simpa [shortCurve, a, b] using h
      have curveBase : y ^ 2 = x ^ 3 +
          hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field) := by
        rw [ha, hb]
        exact curve
      obtain ⟨first, second, scan⟩ :=
        Cryptopals.SchoofPsi17GeometricScan.geometric_scan_on_classical_root
          x y onCurve root curveBase
      obtain ⟨_, firstStep⟩ :=
        Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
          (-95051) 11279326 field x y onCurve
      have firstEq : frobenius
          (WeierstrassCurve.Affine.Point.some x y onCurve) =
          WeierstrassCurve.Affine.Point.some
            (x ^ field) (y ^ field) first := by
        simpa only [frobenius] using firstStep
      obtain ⟨_, secondStep⟩ :=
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

theorem published_seventeen_torsion_scan
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic] :
    ∀ point : AddSubgroup.torsionBy
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point 17,
      let frobenius :=
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) field (-95051) 11279326 17
      frobenius (frobenius point) + 10 • point = 13 • frobenius point := by
  intro point
  have killed : 17 • (point :
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point) = 0 :=
    AddSubgroup.torsionBy.nsmul_iff.mp point.property
  have scan := group_scan_on_seventeen_torsion
    (point : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Point) killed
  apply Subtype.ext
  simpa only [Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius_apply,
    AddSubgroup.coe_add, AddSubgroup.coe_nsmul] using scan

end Cryptopals.SchoofPsi17FullScan
