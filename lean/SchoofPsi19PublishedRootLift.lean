import SchoofPsi19RootTorsion
import SchoofPsi19GeometricRoot

/-! Every published geometric Ψ₁₉ root yields a nonidentity
nineteenth-torsion point over an algebraic closure. -/
namespace Cryptopals.SchoofPsi19PublishedRootLift

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers
open Cryptopals.SchoofProjectiveGroup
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
    (killed : 19 • (WeierstrassCurve.Affine.Point.some x y first : C.Point) = 0) :
    19 • (WeierstrassCurve.Affine.Point.some x y second : D.Point) = 0 := by
  subst D
  simpa only [Subsingleton.elim first second] using killed

theorem published_psi19_roots_lift_to_torsion
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (x : K) (root : x ∈ (W.preΨ (19 : ℤ)).rootSet K) :
    ∃ point : (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point,
      point ≠ 0 ∧ 19 • point = 0 ∧
        xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point = x := by
  let hom := algebraMap (ZMod field) K
  have ha : hom (-95051 : ZMod field) = ((-95051 : ℤ) : K) := by
    simpa only [Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  have hb : hom (11279326 : ZMod field) = ((11279326 : ℤ) : K) := by
    simpa only [Int.cast_ofNat] using
      (map_intCast hom (11279326 : ℤ))
  have baseRoot : (W.preΨ (19 : ℤ)).eval₂ hom x = 0 := by
    simpa [W, hom, Polynomial.aeval_def] using
      (Polynomial.aeval_eq_zero_of_mem_rootSet root)
  obtain ⟨y, onCurve, _, _, _⟩ :=
    Cryptopals.SchoofPsi19GeometricRoot.root_lifts_with_valid_nine_ten_fractions
      x root
  have onCurveHom : (shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y := by
    simpa only [ha, hb] using onCurve
  haveI : (shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic := by
    rw [ha, hb]
    infer_instance
  have killedHom :=
    Cryptopals.SchoofPsi19RootTorsion.published_psi19_root_implies_nineteen_torsion
      x y onCurveHom baseRoot
  have curveEq : shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field)) =
      shortCurve ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) := by
    rw [ha, hb]
  have killed : 19 • (WeierstrassCurve.Affine.Point.some x y onCurve :
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point) = 0 := by
    exact transport_killed curveEq x y onCurveHom onCurve killedHom
  refine ⟨WeierstrassCurve.Affine.Point.some x y onCurve, ?_, killed, ?_⟩
  · simp
  · simp [xCoord, pointX, groupAffine]

end Cryptopals.SchoofPsi19PublishedRootLift
