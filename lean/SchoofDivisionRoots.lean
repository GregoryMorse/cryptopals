import SchoofSourceGeometry
import TauCeti.AlgebraicGeometry.EllipticCurve.DivisionPolynomial.ZSMul

/-! General odd division-polynomial root law, using the independently
proved universal scalar-multiplication coordinates. This bridge has no
per-index numerical certificate or assumed root-to-torsion callback. -/
namespace Cryptopals.SchoofDivisionRoots

open Polynomial

variable {K : Type} [Field K] [DecidableEq K]

theorem odd_root_iff_torsion (a b : K)
    [(QuadraticTwistCount.shortCurve a b).IsElliptic]
    (ell : Nat) (odd : ell % 2 = 1) (x y : K)
    (point : (QuadraticTwistCount.shortCurve a b).Nonsingular x y) :
    ((SchoofTorsionRing.shortCurve a b).preΨ (ell : Int)).eval x = 0 ↔
      ell • WeierstrassCurve.Affine.Point.some x y point = 0 := by
  let W := SchoofTorsionRing.shortCurve a b
  have oddInt : ¬ Even (ell : Int) := by rintro ⟨m, equal⟩; omega
  have equation : W.toAffine.Equation x y := point.1
  constructor
  · intro root
    apply (WeierstrassCurve.zsmul_fromAffine_eq_zero_iff (E := W)).mp
    apply WeierstrassCurve.zsmul_eq_zero_of_evalEval_ψ_eq_zero W point (ell : Int)
    rw [WeierstrassCurve.evalEval_ψ_eq_evalEval_Ψ W equation,
      WeierstrassCurve.evalEval_Ψ_odd W (ell : Int) oddInt]
    exact root
  · intro killed
    have jacobian := (WeierstrassCurve.zsmul_fromAffine_eq_zero_iff (E := W)).mpr killed
    have vanished := WeierstrassCurve.evalEval_ψ_eq_zero_of_zsmul_eq_zero W point (ell : Int) jacobian
    rwa [WeierstrassCurve.evalEval_ψ_eq_evalEval_Ψ W equation,
      WeierstrassCurve.evalEval_Ψ_odd W (ell : Int) oddInt] at vanished

theorem integer_odd_root_iff_torsion (p : Nat) [Fact (Nat.Prime p)]
    (hom : ZMod p →+* K) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (ell : Nat) (odd : ell % 2 = 1) (x y : K)
    (point : (QuadraticTwistCount.shortCurve (a : K) (b : K)).Nonsingular x y) :
    ((SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)).eval₂ hom x = 0 ↔
      ell • WeierstrassCurve.Affine.Point.some x y point = 0 := by
  have curveMap : (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).map hom =
      SchoofTorsionRing.shortCurve (a : K) (b : K) := by
    ext <;> simp [SchoofTorsionRing.shortCurve]
  have mapped : ((SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)).map hom =
      (SchoofTorsionRing.shortCurve (a : K) (b : K)).preΨ (ell : Int) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  rw [Polynomial.eval₂_eq_eval_map, mapped]
  exact odd_root_iff_torsion (a : K) (b : K) ell odd x y point

theorem geometry_from_group_scan (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (hom : ZMod p →+* K) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (ell actual : Nat) (auxiliaryPrime : Nat.Prime ell) (odd : ell % 2 = 1)
    (groupScan : ∀ point : (QuadraticTwistCount.shortCurve (a : K) (b : K)).Point,
      ell • point = 0 →
      let frobenius := SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
      frobenius (frobenius point) + (p % ell) • point = actual • frobenius point) :
    SchoofSourceRetry.Geometry p hom
      ((SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int))
      (SchoofOddSourceRetry.baseCurve a b) a b ell actual := by
  apply SchoofSourceGeometry.geometry_of_root_law p hom a b _ ell actual auxiliaryPrime
  · intro x y point root
    exact (integer_odd_root_iff_torsion p hom a b ell odd x y point).mp root
  · exact groupScan

end Cryptopals.SchoofDivisionRoots
