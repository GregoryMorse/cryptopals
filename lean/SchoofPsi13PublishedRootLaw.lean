import SchoofPsi13ScalarGroup
import SchoofPsi13RootBridge
import SchoofPsi13Count

/-! Every geometric root of the published classical Psi-13 polynomial
    lifts to a genuine nonzero 13-torsion point. -/
namespace Cryptopals.SchoofPsi13PublishedRootLaw
set_option maxHeartbeats 0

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
    (killed : 13 • (WeierstrassCurve.Affine.Point.some x y first : C.Point) = 0) :
    13 • (WeierstrassCurve.Affine.Point.some x y second : D.Point) = 0 := by
  subst D
  simpa only [Subsingleton.elim first second] using killed

theorem published_psi13_roots_lift_to_torsion
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (x : K) (root : x ∈ (W.preΨ (13 : ℤ)).rootSet K) :
    ∃ point : (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point,
      point ≠ 0 ∧ 13 • point = 0 ∧
        xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) point = x := by
  let hom := algebraMap (ZMod field) K
  have ha : hom (-95051 : ZMod field) = ((-95051 : ℤ) : K) := by
    simpa only [Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  have hb : hom (11279326 : ZMod field) = ((11279326 : ℤ) : K) := by
    simpa only [Int.cast_ofNat] using
      (map_intCast hom (11279326 : ℤ))
  have fastRoot :
      Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0 := by
    apply Cryptopals.SchoofPsi13RootBridge.fast_root_of_classical
    simpa [W, hom, Polynomial.aeval_def] using
      (Polynomial.aeval_eq_zero_of_mem_rootSet root)
  obtain ⟨y, square⟩ :=
    IsAlgClosed.exists_pow_nat_eq
      (x ^ 3 + ((-95051 : ℤ) : K) * x + ((11279326 : ℤ) : K))
      (by decide : 0 < 2)
  have onCurve : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Nonsingular x y := by
    apply (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).equation_iff_nonsingular.mp
    rw [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).equation_iff]
    simpa [shortCurve] using square
  have onCurveHom : (shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).Nonsingular x y := by
    simpa only [ha, hb] using onCurve
  haveI : (shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field))).IsElliptic := by
    rw [ha, hb]
    infer_instance
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have curvePolynomial : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x := by
    change y * y = Cryptopals.SchoofPsi13PowerCompute.denote hom x
      [11279326, -95051, 0, 1]
    rw [Cryptopals.SchoofPsi13PowerBridge.cubic_denotation]
    simpa only [ha, hb, pow_two] using square
  have killedHom :=
    Cryptopals.SchoofPsi13ScalarGroup.fast_root_implies_thirteen_torsion
      hom x y onCurveHom twoNonzero fastRoot curvePolynomial
  have curveEq : shortCurve (hom (-95051 : ZMod field))
      (hom (11279326 : ZMod field)) =
      shortCurve ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) := by
    rw [ha, hb]
  have killed : 13 • (WeierstrassCurve.Affine.Point.some x y onCurve :
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point) = 0 := by
    exact transport_killed curveEq x y onCurveHom onCurve killedHom
  refine ⟨WeierstrassCurve.Affine.Point.some x y onCurve, ?_, killed, ?_⟩
  · simp
  · simp [xCoord, pointX, groupAffine]

end Cryptopals.SchoofPsi13PublishedRootLaw
