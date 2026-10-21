import SchoofPsi19NineMeaning
import SchoofPsi19TenClassicalMeaning
import SchoofPsi19Initial

/-! A root of the published Ψ₁₉ is genuine nineteenth torsion. Both
consecutive coordinates are certified source computations. -/
namespace Cryptopals.SchoofPsi19RootTorsion

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

set_option maxHeartbeats 0

theorem published_psi19_root_implies_nineteen_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).IsElliptic]
    (x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Nonsingular x y)
    (root : (W.preΨ (19 : ℤ)).eval₂
      (algebraMap (ZMod field) K) x = 0) :
    19 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 := by
  let hom := algebraMap (ZMod field) K
  let a : K := hom (-95051 : ZMod field)
  let b : K := hom (11279326 : ZMod field)
  let WK := Cryptopals.SchoofTorsionRing.shortCurve a b
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have curveMap : W.map hom = WK := by
    ext <;> simp [W, WK, Cryptopals.SchoofTorsionRing.shortCurve, a, b]
  have phi9Map : (W.Φ (9 : ℤ)).map hom = WK.Φ (9 : ℤ) := by
    rw [← WeierstrassCurve.map_Φ, curveMap]
  have psi9Map : (W.ΨSq (9 : ℤ)).map hom = WK.ΨSq (9 : ℤ) := by
    rw [← WeierstrassCurve.map_ΨSq, curveMap]
  have phi10Map : (W.Φ (10 : ℤ)).map hom = WK.Φ (10 : ℤ) := by
    rw [← WeierstrassCurve.map_Φ, curveMap]
  have psi10Map : (W.ΨSq (10 : ℤ)).map hom = WK.ΨSq (10 : ℤ) := by
    rw [← WeierstrassCurve.map_ΨSq, curveMap]
  have psi19Map : (W.preΨ (19 : ℤ)).map hom = WK.preΨ (19 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have rootK : (WK.preΨ (19 : ℤ)).eval x = 0 := by
    change (W.preΨ (19 : ℤ)).eval₂ hom x = 0 at root
    rw [← Polynomial.eval_map, psi19Map] at root
    exact root
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have yNonzero :=
    Cryptopals.SchoofPsi19Exceptional.psi19_root_nonvertical
      a b x y onCurve rootK
  have square : y ^ 2 = x ^ 3 + a * x + b := by
    have h := (Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff_nonsingular.mpr onCurve
    rw [(Cryptopals.QuadraticTwistCount.shortCurve a b).equation_iff] at h
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using h
  have curvePolynomial : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x := by
    change y * y = Cryptopals.SchoofPsi13PowerCompute.denote hom x
      [11279326, -95051, 0, 1]
    rw [Cryptopals.SchoofPsi13PowerBridge.cubic_denotation]
    simpa only [a, b, pow_two] using square
  have ninthBase :=
    Cryptopals.SchoofPsi19NineMeaning.ninth_classical_x_at_root
      hom x y onCurve twoNonzero yNonzero root curvePolynomial
  have tenthBase :=
    Cryptopals.SchoofPsi19TenClassicalMeaning.tenth_classical_x_at_root
      hom x y onCurve twoNonzero yNonzero root curvePolynomial
  have factors :=
    Cryptopals.SchoofPsi19LowerRoot.lower_factors_nonzero_at_root
      hom x root
  have ninthDenominator : (WK.ΨSq (9 : ℤ)).eval x ≠ 0 := by
    rw [← psi9Map, Polynomial.eval_map]
    simp only [WeierstrassCurve.ΨSq,
      show ¬ Even (9 : ℤ) by decide, ↓reduceIte,
      eval₂_pow, _root_.mul_one]
    exact pow_ne_zero 2 factors.1
  have psi2Nonzero : W.Ψ₂Sq.eval₂ hom x ≠ 0 := by
    rw [← Cryptopals.SchoofPsi7PublishedBase.psi2_represents,
      Cryptopals.SchoofPsi17EightXMeaning.psi2_at_curve
        hom x y curvePolynomial]
    rw [show (4 : K) * y ^ 2 = (2 * y) ^ 2 by ring]
    exact pow_ne_zero 2 (mul_ne_zero twoNonzero yNonzero)
  have tenthDenominator : (WK.ΨSq (10 : ℤ)).eval x ≠ 0 := by
    rw [← psi10Map, Polynomial.eval_map]
    simp only [WeierstrassCurve.ΨSq,
      show Even (10 : ℤ) by decide, ↓reduceIte,
      eval₂_mul, eval₂_pow]
    exact mul_ne_zero (pow_ne_zero 2 factors.2) psi2Nonzero
  have ninthX : xCoord a b (9 • P) =
      (WK.Φ (9 : ℤ)).eval x / (WK.ΨSq (9 : ℤ)).eval x := by
    rw [← Polynomial.eval_map, ← Polynomial.eval_map] at ninthBase
    rw [phi9Map, psi9Map] at ninthBase
    exact ninthBase.1
  have tenthX : xCoord a b (10 • P) =
      (WK.Φ (10 : ℤ)).eval x / (WK.ΨSq (10 : ℤ)).eval x := by
    rw [← Polynomial.eval_map, ← Polynomial.eval_map] at tenthBase
    rw [phi10Map, psi10Map] at tenthBase
    exact tenthBase.1
  have nonzero : P ≠ 0 := by simp [P]
  exact Cryptopals.SchoofPsi19Initial.psi19_root_implies_nineteen_torsion_of_coordinate_formulas
    a b x P nonzero ninthBase.2 tenthBase.2
    ninthDenominator tenthDenominator ninthX tenthX rootK

end Cryptopals.SchoofPsi19RootTorsion
