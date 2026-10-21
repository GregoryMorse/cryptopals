import SchoofPsi13PublishedConverse

/-! Every genuine thirteen-torsion x coordinate lies in the published
    Ψ₁₃ root set, completing the root/torsion correspondence. -/
namespace Cryptopals.SchoofPsi13PublishedVanishing

open Cryptopals.SchoofTorsionFibers
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

private theorem transport_killed
    {K : Type*} [Field K] [DecidableEq K]
    {C D : WeierstrassCurve.Affine K} [C.IsElliptic] [D.IsElliptic]
    (same : C = D) (x y : K)
    (first : C.Nonsingular x y) (second : D.Nonsingular x y)
    (killed : 13 • (WeierstrassCurve.Affine.Point.some x y first : C.Point) = 0) :
    13 • (WeierstrassCurve.Affine.Point.some x y second : D.Point) = 0 := by
  subst D
  simpa only [Subsingleton.elim first second] using killed

theorem published_thirteen_torsion_vanishes
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point)
    (pointNonzero : point ≠ 0) (torsion : 13 • point = 0) :
    xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point ∈
      (W.preΨ (13 : ℤ)).rootSet K := by
  let hom := algebraMap (ZMod field) K
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  have ha : hom (-95051 : ZMod field) = a := by
    simpa only [a, Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  have hb : hom (11279326 : ZMod field) = b := by
    simpa only [b, Int.cast_ofNat] using
      (map_intCast hom (11279326 : ℤ))
  have curveEq : Cryptopals.QuadraticTwistCount.shortCurve a b =
      Cryptopals.QuadraticTwistCount.shortCurve
        (hom (-95051 : ZMod field)) (hom (11279326 : ZMod field)) := by
    rw [ha, hb]
  haveI : (Cryptopals.QuadraticTwistCount.shortCurve
      (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic := by
    rw [ha, hb]
    infer_instance
  have thirteenBase : (13 : ZMod field) ≠ 0 := by decide
  have nonzero : W.preΨ (13 : ℤ) ≠ 0 :=
    W.preΨ_ne_zero (by exact_mod_cast thirteenBase)
  cases point with
  | zero => exact False.elim (pointNonzero rfl)
  | some x y onCurve =>
      have onCurveHom : (Cryptopals.QuadraticTwistCount.shortCurve
          (hom (-95051 : ZMod field))
          (hom (11279326 : ZMod field))).Nonsingular x y := by
        simpa only [ha, hb] using onCurve
      have killedHom := transport_killed curveEq x y
        onCurve onCurveHom torsion
      have root :=
        Cryptopals.SchoofPsi13PublishedConverse.thirteen_torsion_implies_published_root
          x y onCurveHom killedHom
      change x ∈ (W.preΨ (13 : ℤ)).rootSet K
      exact (Polynomial.mem_rootSet_of_ne nonzero).mpr root

end Cryptopals.SchoofPsi13PublishedVanishing
