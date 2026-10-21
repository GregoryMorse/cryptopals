import SchoofDivisionRoots
import SchoofTraceReduction
import SchoofFrobeniusTransport
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Frobenius.Charpoly
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Frobenius.Torsion
import TauCeti.AlgebraicGeometry.EllipticCurve.HasseBound

/-! General characteristic equation on the exact point type used by the
source scan. The trace is the actual cardinality defect, never a proposed
order supplied to a program. The attributed foundational sources are pinned in TauCeti/UPSTREAM.json. -/
namespace Cryptopals.SchoofGeneralFrobenius

open WeierstrassCurve WeierstrassCurve.Affine
open TauCeti.Isogeny
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofFrobeniusTransport

theorem coordinate_characteristic {F K : Type*} [Field F] [Fintype F]
    [Field K] [Algebra F K] [DecidableEq K]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (point : (W.baseChange K).Point) :
    Point.map (FiniteField.frobeniusAlgHom F K)
        (Point.map (FiniteField.frobeniusAlgHom F K) point) +
      (Nat.card F) • point = W.frobeniusTrace •
        Point.map (FiniteField.frobeniusAlgHom F K) point := by
  have transported := congrArg (fun morphism => Hom.map morphism (algebraMap F K))
    (ofIsogeny_frobeniusIsogeny_comp_ofIsogeny_frobeniusIsogeny W)
  simp only [Hom.map_sub, Hom.map_zsmul, Hom.map_nsmul, Hom.comp_map,
    Hom.id_map, Hom.ofIsogeny_map] at transported
  have evaluated := congrArg (fun morphism => Hom.pointMap morphism point) transported
  rw [← baseChangeFrobenius_def] at evaluated
  let pi := Hom.ofIsogeny (baseChangeFrobenius K W)
  change (pi.comp pi).pointMap point =
    (W.frobeniusTrace • pi - Nat.card F • Hom.id (W.baseChange K)).pointMap point at evaluated
  rw [Hom.comp_pointMap pi pi point,
    Hom.sub_pointMap (W.frobeniusTrace • pi) (Nat.card F • Hom.id (W.baseChange K)) point,
    Hom.zsmul_pointMap, Hom.nsmul_pointMap, Hom.id_pointMap] at evaluated
  simp only [pi, Hom.pointMap_ofIsogeny_baseChangeFrobenius] at evaluated
  exact (eq_sub_iff_add_eq).mp evaluated

noncomputable def actualTrace (p : Nat) [Fact (Nat.Prime p)] (a b : Int) : Int :=
  (p : Int) + 1 - Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point

theorem short_curve_characteristic (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [Algebra (ZMod p) K] [DecidableEq K] [CharP K p]
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (point : (shortCurve (a : K) (b : K)).Point) :
    let frobenius := SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
    frobenius (frobenius point) + p • point = actualTrace p a b • frobenius point := by
  have equation := coordinate_characteristic (shortCurve (a : ZMod p) (b : ZMod p))
    ((shortEquiv p a b).symm point)
  have transported := congrArg (shortEquiv p a b) equation
  simp only [_root_.map_add, _root_.map_nsmul, _root_.map_zsmul, frobenius_commutes,
    AddEquiv.apply_symm_apply, Nat.card_eq_fintype_card, ZMod.card,
    WeierstrassCurve.frobeniusTrace_eq_card_point] at transported
  exact transported

theorem actual_trace_hasse (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic] :
    actualTrace p a b ^ 2 ≤ 4 * (p : Int) := by
  have bound := (shortCurve (a : ZMod p) (b : ZMod p)).frobeniusTrace_sq_le_four_mul_card
  simpa only [actualTrace, WeierstrassCurve.frobeniusTrace_eq_card_point,
    Nat.card_eq_fintype_card, ZMod.card] using bound

theorem actual_group_scan (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    {K : Type*} [Field K] [Algebra (ZMod p) K] [DecidableEq K] [CharP K p]
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (ell : Nat) (positive : 0 < ell)
    (point : (shortCurve (a : K) (b : K)).Point) (killed : ell • point = 0) :
    let frobenius := SchoofFrobeniusPoint.shortCurveFrobenius (K := K) a b p
    frobenius (frobenius point) + (p % ell) • point =
      ((actualTrace p a b % (ell : Int)).toNat) • frobenius point := by
  exact SchoofTraceReduction.trace_equation_modulo
    (SchoofFrobeniusPoint.shortCurveFrobenius a b p) p ell positive
    (actualTrace p a b) point killed (short_curve_characteristic p a b point)

end Cryptopals.SchoofGeneralFrobenius
