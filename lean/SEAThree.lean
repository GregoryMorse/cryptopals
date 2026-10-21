import Mathlib.Data.ZMod.Basic
import Mathlib.Tactic

/-! The algebraic level-three Elkies branch used by both host counters.
    `SchoofPsi3Determinant3` supplies the geometric Frobenius-fixed-root
    trace bridge and verifies the Euler-selected residue for any rational
    three-division root. The Python/C# gcd implementation remains to be
    refined to that theorem. -/
namespace Cryptopals.SEAThree

theorem nonzero_eigenvalue_square_one
    (lambda : ZMod 3) (nonzero : lambda ≠ 0) : lambda ^ 2 = 1 := by
  have finite_check : ∀ value : ZMod 3, value ≠ 0 → value ^ 2 = 1 := by decide
  exact finite_check lambda nonzero

theorem determinant_recovers_other_eigenvalue
    (lambda other p : ZMod 3) (nonzero : lambda ≠ 0)
    (determinant : lambda * other = p) :
    other = lambda * p := by
  have square := nonzero_eigenvalue_square_one lambda nonzero
  calc
    other = (lambda ^ 2) * other := by rw [square]; ring
    _ = lambda * (lambda * other) := by ring
    _ = lambda * p := by rw [determinant]

theorem elkies_trace_from_kernel_sign
    (lambda other p trace : ZMod 3) (nonzero : lambda ≠ 0)
    (determinant : lambda * other = p)
    (trace_eq : trace = lambda + other) :
    trace = lambda * (1 + p) := by
  rw [trace_eq, determinant_recovers_other_eigenvalue lambda other p nonzero determinant]
  ring

end Cryptopals.SEAThree
