import SchoofGeneralFrobenius
import Mathlib.GroupTheory.OrderOfElement

/-! General-prime Elkies trace recovery, with the signed eigenvalue.
The final theorem uses the actual curve cardinality and Frobenius map.
Constructing the kernel and proving the coordinate eigenvalue test are
separate obligations; neither is assumed to follow from x coordinates alone.
Source: Schoof, JTNB 7 (1995), section 7, pages 242-243. -/
namespace Cryptopals.SEAElkiesEigenvalue

theorem eigenvalue_polynomial {G : Type*} [AddCommGroup G]
    (frobenius : G →+ G) (point : G) (ell p : Nat) (trace eigenvalue : Int)
    (order : addOrderOf point = ell)
    (eigen : frobenius point = eigenvalue • point)
    (characteristic : frobenius (frobenius point) + p • point =
      trace • frobenius point) :
    (eigenvalue : ZMod ell) ^ 2 + (p : ZMod ell) -
      (trace : ZMod ell) * (eigenvalue : ZMod ell) = 0 := by
  have twice : frobenius (frobenius point) = (eigenvalue * eigenvalue) • point := by
    rw [eigen, map_zsmul, eigen, mul_zsmul]
  have scalar : (eigenvalue * eigenvalue + (p : Int) - trace * eigenvalue) • point = 0 := by
    rw [sub_zsmul, add_zsmul, natCast_zsmul, ← twice, mul_zsmul, ← eigen]
    simpa only [sub_eq_add_neg] using sub_eq_zero.mpr characteristic
  have divides : (ell : Int) ∣ eigenvalue * eigenvalue + (p : Int) - trace * eigenvalue := by
    rw [← order, addOrderOf_dvd_iff_zsmul_eq_zero]
    exact scalar
  have cast := (ZMod.intCast_zmod_eq_zero_iff_dvd
    (eigenvalue * eigenvalue + (p : Int) - trace * eigenvalue) ell).mpr divides
  push_cast at cast
  simpa only [pow_two] using cast

theorem trace_from_signed_eigenvalue {G : Type*} [AddCommGroup G]
    (frobenius : G →+ G) (point : G) (ell p : Nat) [Fact (Nat.Prime ell)]
    (trace eigenvalue : Int) (order : addOrderOf point = ell)
    (eigen : frobenius point = eigenvalue • point)
    (characteristic : frobenius (frobenius point) + p • point =
      trace • frobenius point)
    (distinct : (p : ZMod ell) ≠ 0) :
    (trace : ZMod ell) = (eigenvalue : ZMod ell) +
      (p : ZMod ell) / (eigenvalue : ZMod ell) := by
  have polynomial := eigenvalue_polynomial frobenius point ell p trace eigenvalue
    order eigen characteristic
  have nonzero : (eigenvalue : ZMod ell) ≠ 0 := by
    intro zero
    simp only [zero, zero_pow (by decide : 2 ≠ 0), zero_add, mul_zero, sub_zero] at polynomial
    exact distinct polynomial
  apply (mul_right_cancel₀ nonzero)
  rw [add_mul, div_mul_cancel₀ _ nonzero]
  simpa only [pow_two] using (sub_eq_zero.mp polynomial).symm

theorem short_curve_trace_from_signed_eigenvalue
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] (a b : Int)
    {K : Type*} [Field K] [Algebra (ZMod p) K] [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).Point)
    (eigenvalue : Int) (order : addOrderOf point = ell)
    (eigen : SchoofFrobeniusPoint.shortCurveFrobenius a b p point = eigenvalue • point)
    (distinct : (p : ZMod ell) ≠ 0) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) =
      (eigenvalue : ZMod ell) + (p : ZMod ell) / (eigenvalue : ZMod ell) := by
  exact trace_from_signed_eigenvalue
    (SchoofFrobeniusPoint.shortCurveFrobenius a b p) point ell p
    (SchoofGeneralFrobenius.actualTrace p a b) eigenvalue order eigen
    (SchoofGeneralFrobenius.short_curve_characteristic p a b point) distinct

end Cryptopals.SEAElkiesEigenvalue
