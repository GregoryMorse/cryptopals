import SchoofPsi13RawScalarGroup
import SchoofPsi13PublishedRootLaw

/-! A nonzero point killed by thirteen has a root of the published
    thirteenth division polynomial as its x coordinate. -/
namespace Cryptopals.SchoofPsi13PublishedConverse

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

set_option maxHeartbeats 0

theorem thirteen_torsion_implies_published_root
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(shortCurve ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).IsElliptic]
    (x y : K)
    (onCurve : (shortCurve
      ((algebraMap (ZMod field) K) (-95051 : ZMod field))
      ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Nonsingular x y)
    (killed : 13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    (W.preΨ (13 : ℤ)).eval₂ (algebraMap (ZMod field) K) x = 0 := by
  let hom := algebraMap (ZMod field) K
  let a : K := hom (-95051 : ZMod field)
  let b : K := hom (11279326 : ZMod field)
  let WK := Cryptopals.SchoofTorsionRing.shortCurve a b
  have curveMap : W.map hom = WK := by
    ext <;> simp [W, WK, Cryptopals.SchoofTorsionRing.shortCurve, a, b]
  have psi3Map : W.Ψ₃.map hom = WK.Ψ₃ := by
    rw [← WeierstrassCurve.map_Ψ₃, curveMap]
  have psi4Map : W.preΨ₄.map hom = WK.preΨ₄ := by
    rw [← WeierstrassCurve.map_preΨ₄, curveMap]
  have psi7Map : (W.preΨ (7 : ℤ)).map hom = WK.preΨ (7 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have psi13Map : (W.preΨ (13 : ℤ)).map hom = WK.preΨ (13 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have phi7Map : (W.Φ (7 : ℤ)).map hom = WK.Φ (7 : ℤ) := by
    rw [← WeierstrassCurve.map_Φ, curveMap]
  have psiSq7Map : (W.ΨSq (7 : ℤ)).map hom = WK.ΨSq (7 : ℤ) := by
    rw [← WeierstrassCurve.map_ΨSq, curveMap]
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have yNonzero :=
    Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_nonvertical
      a b x y onCurve killed
  have psi3K :=
    Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_psi3_nonzero
      a b x y onCurve twoNonzero killed
  have psi4K :=
    Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_psi4_nonzero
      a b x y onCurve twoNonzero killed
  have psi7K :=
    Cryptopals.SchoofPsi13ConverseLower.thirteen_torsion_psi7_nonzero
      a b x y onCurve twoNonzero killed
  have psi3Nonzero : W.Ψ₃.eval₂ hom x ≠ 0 := by
    rw [← Polynomial.eval_map, psi3Map]
    exact psi3K
  have psi4Nonzero : W.preΨ₄.eval₂ hom x ≠ 0 := by
    rw [← Polynomial.eval_map, psi4Map]
    exact psi4K
  have psi7Nonzero : (W.preΨ (7 : ℤ)).eval₂ hom x ≠ 0 := by
    rw [← Polynomial.eval_map, psi7Map]
    exact psi7K
  have square : y ^ 2 = x ^ 3 + a * x + b := by
    have h := (shortCurve a b).equation_iff_nonsingular.mpr onCurve
    rw [(shortCurve a b).equation_iff] at h
    simpa [shortCurve] using h
  have curvePolynomial : y * y =
      (Cryptopals.SchoofPsi7PublishedBase.denote
        Cryptopals.SchoofPsi13FastPair.cubic).eval₂ hom x := by
    change y * y = Cryptopals.SchoofPsi13PowerCompute.denote hom x
      [11279326, -95051, 0, 1]
    rw [Cryptopals.SchoofPsi13PowerBridge.cubic_denotation]
    simpa only [a, b, pow_two] using square
  have seventhBase :=
    Cryptopals.SchoofPsi13RawScalarGroup.seventh_classical_x
      hom x y onCurve twoNonzero yNonzero
      psi3Nonzero psi4Nonzero psi7Nonzero curvePolynomial
  have seventhX : xCoord a b
      (7 • WeierstrassCurve.Affine.Point.some x y onCurve) =
      (WK.Φ (7 : ℤ)).eval x / (WK.ΨSq (7 : ℤ)).eval x := by
    simpa only [← Polynomial.eval_map, phi7Map, psiSq7Map]
      using seventhBase
  have root :=
    Cryptopals.SchoofPsi13ConverseGate.thirteen_torsion_implies_psi13_root_of_seventh_formula
      a b x y onCurve twoNonzero killed seventhX
  rw [← Polynomial.eval_map, psi13Map]
  exact root

end Cryptopals.SchoofPsi13PublishedConverse
