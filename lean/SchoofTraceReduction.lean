import SchoofFrobeniusPoint
import Mathlib.Data.Nat.Sqrt

/-! The signed trace and integer square-root bounds used by the source
counter. The first two lemmas apply to arbitrary finite-exponent groups;
the characteristic equation remains a mathematical hypothesis here. -/
namespace Cryptopals.SchoofTraceReduction

theorem zsmul_emod_of_killed {G : Type*} [AddCommGroup G]
    (ell : Nat) (point : G) (killed : ell • point = 0) (scalar : Int) :
    (scalar % (ell : Int)) • point = scalar • point := by
  have killedInt : (ell : Int) • point = 0 := by simpa only [natCast_zsmul] using killed
  have decomposition := congrArg (fun value : Int => value • point)
    (Int.emod_add_ediv_mul scalar (ell : Int))
  simpa only [add_zsmul, mul_zsmul, killedInt, zsmul_zero, add_zero] using decomposition

theorem trace_equation_modulo {G : Type*} [AddCommGroup G]
    (frobenius : G →+ G) (p ell : Nat) (positive : 0 < ell) (trace : Int) (point : G)
    (killed : ell • point = 0)
    (characteristic : frobenius (frobenius point) + p • point = trace • frobenius point) :
    frobenius (frobenius point) + (p % ell) • point =
      (trace % (ell : Int)).toNat • frobenius point := by
  have imageKilled : ell • frobenius point = 0 := by
    rw [← map_nsmul, killed, map_zero]
  have pReduction := zsmul_emod_of_killed ell point killed (p : Int)
  have traceReduction := zsmul_emod_of_killed ell (frobenius point) imageKilled trace
  have nonnegative : 0 ≤ trace % (ell : Int) := Int.emod_nonneg _ (by omega)
  have pReduction' : (p % ell) • point = p • point := by
    simpa only [← Int.natCast_emod, natCast_zsmul] using pReduction
  have traceReduction' : (trace % (ell : Int)).toNat • frobenius point =
      trace • frobenius point := by
    rw [← natCast_zsmul, Int.toNat_of_nonneg nonnegative]
    exact traceReduction
  rw [pReduction', traceReduction']
  exact characteristic

theorem hasse_integer_sqrt_bound (p : Nat) (trace : Int)
    (hasse : trace ^ 2 ≤ 4 * (p : Int)) :
    trace.natAbs ≤ 2 * p.sqrt + 1 := by
  have sqrtUpper : p < (p.sqrt + 1) ^ 2 := Nat.lt_succ_sqrt' p
  have absSquare : (trace.natAbs : Int) ^ 2 = trace ^ 2 := by simp
  have upperCast : (p : Int) < ((p.sqrt : Int) + 1) ^ 2 := by exact_mod_cast sqrtUpper
  have nonnegative : (0 : Int) ≤ trace.natAbs := Int.natCast_nonneg _
  have result : (trace.natAbs : Int) ≤ 2 * (p.sqrt : Int) + 1 := by nlinarith
  exact_mod_cast result

theorem hasse_stopping_interval (p : Nat) (trace : Int)
    (hasse : trace ^ 2 ≤ 4 * (p : Int)) :
    -(2 * (p.sqrt : Int) + 2) ≤ trace ∧ trace ≤ 2 * (p.sqrt : Int) + 2 := by
  have bound := hasse_integer_sqrt_bound p trace hasse
  have lower : -trace ≤ ((-trace).natAbs : Int) := Int.le_natAbs
  simp only [Int.natAbs_neg] at lower
  have upper : trace ≤ (trace.natAbs : Int) := Int.le_natAbs
  omega

end Cryptopals.SchoofTraceReduction
