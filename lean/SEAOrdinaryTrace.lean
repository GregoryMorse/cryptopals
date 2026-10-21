import SchoofGeneralFrobenius

/-! Arithmetic behind the controller's ordinary-reduction gate. A proved
nonzero auxiliary residue and Hasse imply that the actual trace is nonzero
modulo the characteristic. Identifying that criterion with ordinary geometry
remains a separate theorem; no arbitrary Boolean witness is accepted here.
-/
namespace Cryptopals.SEAOrdinaryTrace

theorem hasse_abs_lt_characteristic (p : Nat) (large : 4 < p) (trace : Int)
    (hasse : trace^2 ≤ 4*(p : Int)) : trace.natAbs < p := by
  have square : (trace.natAbs : Int)^2 = trace^2 := by simp
  have primeLower : (4 : Int) < p := by exact_mod_cast large
  by_contra failed
  have bound : (p : Int) ≤ trace.natAbs := by exact_mod_cast Nat.le_of_not_gt failed
  have first := mul_nonneg (show 0 ≤ (p : Int) by positivity) (sub_nonneg.mpr bound)
  have second := mul_nonneg (show 0 ≤ (trace.natAbs : Int) by positivity) (sub_nonneg.mpr bound)
  nlinarith

theorem nonzero_residue_prime_to_characteristic (p ell : Nat) (large : 4 < p)
    (trace : Int) (hasse : trace^2 ≤ 4*(p : Int))
    (nonzero : (trace : ZMod ell) ≠ 0) : (trace : ZMod p) ≠ 0 := by
  intro zero
  have divides := (ZMod.intCast_zmod_eq_zero_iff_dvd trace p).mp zero
  have small := hasse_abs_lt_characteristic p large trace hasse
  have actualZero : trace = 0 := Int.eq_zero_of_dvd_of_natAbs_lt_natAbs divides (by simpa using small)
  apply nonzero
  rw [actualZero, Int.cast_zero]

theorem actual_trace_prime_to_characteristic (p ell : Nat) [Fact (Nat.Prime p)]
    (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (large : 4 < p) (nonzero : (SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) ≠ 0) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod p) ≠ 0 := by
  exact nonzero_residue_prime_to_characteristic p ell large _
    (SchoofGeneralFrobenius.actual_trace_hasse p a b) nonzero

end Cryptopals.SEAOrdinaryTrace
