import SchoofPsi19ConverseNine
import SchoofPsi19ConverseTen
import SchoofPsi19ConverseInitial
import SchoofPsi19RootTorsion

/-! Every nonidentity point killed by nineteen has an abscissa at a
root of the published classical division polynomial. -/
namespace Cryptopals.SchoofPsi19PublishedConverse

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

theorem nineteen_torsion_implies_published_root
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).IsElliptic]
    (x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Nonsingular x y)
    (killed : 19 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    (W.preΨ (19 : ℤ)).eval₂ (algebraMap (ZMod field) K) x = 0 := by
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
  have psi4Map : W.preΨ₄.map hom = WK.preΨ₄ := by
    rw [← WeierstrassCurve.map_preΨ₄, curveMap]
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have psi4K := Cryptopals.SchoofPsi19ConverseLower.nineteen_torsion_psi4_nonzero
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
  have ninthBase := Cryptopals.SchoofPsi19ConverseNine.ninth_classical_x_of_torsion
    hom x y onCurve twoNonzero killed curvePolynomial psi4Base
  have tenthBase := Cryptopals.SchoofPsi19ConverseTen.tenth_classical_x_of_torsion
    hom x y onCurve twoNonzero killed curvePolynomial psi4Base
  have ninthData := Cryptopals.SchoofPsi19ConverseNine.ninth_source_data_of_torsion
    hom x y onCurve twoNonzero killed curvePolynomial psi4Base
  have pre9Nonzero : (W.preΨ (9 : ℤ)).eval₂ hom x ≠ 0 := by
    intro zero
    apply ninthData.1
    rw [Cryptopals.SchoofPsi17NineZ.source_ninth_z_at_curve
      hom x y curvePolynomial, zero]
    ring
  have ninthDenominator : (WK.ΨSq (9 : ℤ)).eval x ≠ 0 := by
    rw [← psi9Map, Polynomial.eval_map]
    simpa only [WeierstrassCurve.ΨSq, show ¬ Even (9 : ℤ) by decide,
      ↓reduceIte, eval₂_pow, _root_.mul_one] using pow_ne_zero 2 pre9Nonzero
  have tenthDenominator : (WK.ΨSq (10 : ℤ)).eval x ≠ 0 := by
    rw [← psi10Map, Polynomial.eval_map]
    exact tenthBase.2
  have ninthX : xCoord a b (9 • P) =
      (WK.Φ (9 : ℤ)).eval x / (WK.ΨSq (9 : ℤ)).eval x := by
    rw [← Polynomial.eval_map, ← Polynomial.eval_map] at ninthBase
    rw [phi9Map, psi9Map] at ninthBase
    exact ninthBase
  have tenthX : xCoord a b (10 • P) =
      (WK.Φ (10 : ℤ)).eval x / (WK.ΨSq (10 : ℤ)).eval x := by
    have fraction := tenthBase.1
    rw [← Polynomial.eval_map, ← Polynomial.eval_map] at fraction
    rw [phi10Map, psi10Map] at fraction
    exact fraction
  have rootK :=
    Cryptopals.SchoofPsi19ConverseInitial.nineteen_torsion_implies_root_of_coordinate_formulas
      a b x P ninthDenominator tenthDenominator ninthX tenthX killed
  rw [← Polynomial.eval_map, psi19Map]
  exact rootK

theorem published_root_iff_nineteen_torsion
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).IsElliptic]
    (x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Nonsingular x y) :
    (W.preΨ (19 : ℤ)).eval₂ (algebraMap (ZMod field) K) x = 0 ↔
      19 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 :=
  ⟨Cryptopals.SchoofPsi19RootTorsion.published_psi19_root_implies_nineteen_torsion
      x y onCurve,
    nineteen_torsion_implies_published_root x y onCurve⟩

end Cryptopals.SchoofPsi19PublishedConverse
