import SchoofPsi17NineFractionMeaning
import SchoofPsi17NineGroup
import SchoofPsi17Initial

/-! A root of the published Ψ₁₇ is actual 17-torsion: the checked
    source computations represent the genuine 8P and 9P group points. -/
namespace Cryptopals.SchoofPsi17PublishedRootLaw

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

theorem published_psi17_root_implies_seventeen_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).IsElliptic]
    (x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Nonsingular x y)
    (root : (W.preΨ (17 : ℤ)).eval₂
      (algebraMap (ZMod field) K) x = 0) :
    17 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 := by
  let hom := algebraMap (ZMod field) K
  let a : K := hom (-95051 : ZMod field)
  let b : K := hom (11279326 : ZMod field)
  let WK := Cryptopals.SchoofTorsionRing.shortCurve a b
  let P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have curveMap : W.map hom = WK := by
    ext <;> simp [W, WK, Cryptopals.SchoofTorsionRing.shortCurve, a, b]
  have phi8Map : (W.Φ (8 : ℤ)).map hom = WK.Φ (8 : ℤ) := by
    rw [← WeierstrassCurve.map_Φ, curveMap]
  have psi8Map : (W.ΨSq (8 : ℤ)).map hom = WK.ΨSq (8 : ℤ) := by
    rw [← WeierstrassCurve.map_ΨSq, curveMap]
  have phi9Map : (W.Φ (9 : ℤ)).map hom = WK.Φ (9 : ℤ) := by
    rw [← WeierstrassCurve.map_Φ, curveMap]
  have psi9Map : (W.ΨSq (9 : ℤ)).map hom = WK.ΨSq (9 : ℤ) := by
    rw [← WeierstrassCurve.map_ΨSq, curveMap]
  have psi17Map : (W.preΨ (17 : ℤ)).map hom = WK.preΨ (17 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have rootK : (WK.preΨ (17 : ℤ)).eval x = 0 := by
    change (W.preΨ (17 : ℤ)).eval₂ hom x = 0 at root
    rw [← Polynomial.eval_map, psi17Map] at root
    exact root
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have yNonzero :=
    Cryptopals.SchoofPsi17Exceptional.psi17_root_nonvertical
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
  have eighthBase :=
    Cryptopals.SchoofPsi17EightGroup.eighth_classical_x_at_root
      hom x y onCurve twoNonzero yNonzero root curvePolynomial
  have ninthData :=
    Cryptopals.SchoofPsi17NineGroup.ninth_source_data_at_root
      hom x y onCurve twoNonzero yNonzero root curvePolynomial
  have ninthFraction :=
    Cryptopals.SchoofPsi17NineFractionMeaning.source_ninth_classical_fraction_at_root
      hom x y curvePolynomial root twoNonzero yNonzero
  have ninthBase : xCoord a b (9 • P) =
      (W.Φ (9 : ℤ)).eval₂ hom x /
        (W.ΨSq (9 : ℤ)).eval₂ hom x :=
    ninthData.1.trans ninthFraction
  have eighthDenominator : (WK.ΨSq (8 : ℤ)).eval x ≠ 0 := by
    have finite := Cryptopals.SchoofPsi17EightZ.source_eighth_finite_at_root
      hom x y root twoNonzero yNonzero
    have squared :=
      Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
        hom x y curvePolynomial
    rw [← psi8Map, Polynomial.eval_map]
    rw [← squared]
    exact pow_ne_zero 2 finite
  have ninthDenominator : (WK.ΨSq (9 : ℤ)).eval x ≠ 0 := by
    have ninth :=
      (Cryptopals.SchoofPsi17LowerRoot.lower_factors_nonzero_at_root
        hom x root).2
    rw [← psi9Map, Polynomial.eval_map]
    simp only [WeierstrassCurve.ΨSq,
      show ¬ Even (9 : ℤ) by decide, ↓reduceIte,
      eval₂_pow, _root_.mul_one]
    exact pow_ne_zero 2 ninth
  have eighthX : xCoord a b (8 • P) =
      (WK.Φ (8 : ℤ)).eval x / (WK.ΨSq (8 : ℤ)).eval x := by
    rw [← Polynomial.eval_map, ← Polynomial.eval_map] at eighthBase
    rw [phi8Map, psi8Map] at eighthBase
    exact eighthBase
  have ninthX : xCoord a b (9 • P) =
      (WK.Φ (9 : ℤ)).eval x / (WK.ΨSq (9 : ℤ)).eval x := by
    rw [← Polynomial.eval_map, ← Polynomial.eval_map] at ninthBase
    rw [phi9Map, psi9Map] at ninthBase
    exact ninthBase
  have nonzero : P ≠ 0 := by simp [P]
  exact Cryptopals.SchoofPsi17Initial.psi17_root_implies_seventeen_torsion_of_coordinate_formulas
    a b x P nonzero ninthData.2.1 ninthData.2.2
    eighthDenominator ninthDenominator eighthX ninthX rootK

end Cryptopals.SchoofPsi17PublishedRootLaw
