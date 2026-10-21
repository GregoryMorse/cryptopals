import SchoofPsi17ConverseNine
import SchoofPsi17Initial

/-! Every nonidentity point killed by 17 has an x-coordinate at a root of
the published degree-144 classical division polynomial. -/
namespace Cryptopals.SchoofPsi17PublishedConverse

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (four)
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

set_option maxHeartbeats 0

theorem seventeen_torsion_implies_published_root
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).IsElliptic]
    (x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Nonsingular x y)
    (killed : 17 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    (W.preΨ (17 : ℤ)).eval₂ (algebraMap (ZMod field) K) x = 0 := by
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
  have psi4Map : W.preΨ₄.map hom = WK.preΨ₄ := by
    rw [← WeierstrassCurve.map_preΨ₄, curveMap]
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have psi4K :=
    Cryptopals.SchoofPsi17ConverseLower.seventeen_torsion_psi4_nonzero
      a b x y onCurve twoNonzero killed
  have psi4Base : W.preΨ₄.eval₂ hom x ≠ 0 := by
    rw [← Polynomial.eval_map, psi4Map]
    exact psi4K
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
    Cryptopals.SchoofPsi17ConverseEight.eighth_classical_x_of_torsion
      hom x y onCurve twoNonzero killed curvePolynomial psi4Base
  have ninthBase :=
    Cryptopals.SchoofPsi17ConverseNine.ninth_classical_x_of_torsion
      hom x y onCurve twoNonzero killed curvePolynomial psi4Base
  have eighthData :=
    Cryptopals.SchoofPsi17ConverseEight.eighth_source_data_of_torsion
      hom x y onCurve twoNonzero killed curvePolynomial psi4Base
  have eighthDenominatorBase : (W.ΨSq (8 : ℤ)).eval₂ hom x ≠ 0 := by
    have squared :=
      Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
        hom x y curvePolynomial
    exact squared.symm ▸ pow_ne_zero 2 eighthData.1
  have ninthData :=
    Cryptopals.SchoofPsi17ConverseNine.ninth_source_data_of_torsion
      hom x y onCurve twoNonzero killed curvePolynomial psi4Base
  have ninthDenominatorBase : (W.ΨSq (9 : ℤ)).eval₂ hom x ≠ 0 := by
    have squared :=
      Cryptopals.SchoofPsi17NineZSquare.source_ninth_squared_z_at_curve
        hom x y curvePolynomial
    have productNonzero := pow_ne_zero 2 ninthData.1
    rw [squared] at productNonzero
    have pre9 : (W.preΨ (9 : ℤ)).eval₂ hom x ≠ 0 := by
      intro zero
      apply productNonzero
      rw [zero]
      ring
    simp only [WeierstrassCurve.ΨSq,
      show ¬ Even (9 : ℤ) by decide, ↓reduceIte,
      eval₂_pow, _root_.mul_one]
    exact pow_ne_zero 2 pre9
  have eighthDenominator : (WK.ΨSq (8 : ℤ)).eval x ≠ 0 := by
    rw [← psi8Map, Polynomial.eval_map]
    exact eighthDenominatorBase
  have ninthDenominator : (WK.ΨSq (9 : ℤ)).eval x ≠ 0 := by
    rw [← psi9Map, Polynomial.eval_map]
    exact ninthDenominatorBase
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
  have sumZero : 8 • P + 9 • P = 0 := by
    calc
      8 • P + 9 • P = 17 • P := by
        rw [← add_nsmul]
      _ = 0 := killed
  have negNine : (9 • P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point) =
      -(8 • P) :=
    eq_neg_of_add_eq_zero_right sumZero
  have sameX : xCoord a b (8 • P) = xCoord a b (9 • P) := by
    rw [negNine, xCoord_neg]
  have rootK : (WK.preΨ (17 : ℤ)).eval x = 0 :=
    (Cryptopals.SchoofPsi17Initial.classical_psi17_root_iff_eight_nine_x
      a b x eighthDenominator ninthDenominator).2
      (by rw [← eighthX, ← ninthX]; exact sameX)
  rw [← Polynomial.eval_map, psi17Map]
  exact rootK

end Cryptopals.SchoofPsi17PublishedConverse
