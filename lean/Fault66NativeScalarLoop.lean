import Mathlib.Algebra.Group.Defs
import Lean.Elab.Tactic.Omega
import Mathlib.Tactic.Abel

set_option autoImplicit false
set_option Elab.async false

/-! The low-bit-first doubling and conditional-addition loop used by both
Python and C# for scalar candidate points. The final base doubling is kept,
matching their source loops. -/
namespace Cryptopals.Fault66NativeScalarLoop

def binaryScaleLoop {G : Type*} [AddCommGroup G]
    (scalar : Nat) (result addend : G) : G :=
  if scalar = 0 then result
  else
    binaryScaleLoop (scalar / 2)
      (if scalar % 2 = 1 then result + addend else result)
      (addend + addend)
termination_by scalar
decreasing_by omega

theorem binary_scale_loop_meaning {G : Type*} [AddCommGroup G]
    (scalar : Nat) (result addend : G) :
    binaryScaleLoop scalar result addend = result + scalar • addend := by
  induction scalar using Nat.strong_induction_on generalizing result addend with
  | h scalar ih =>
      by_cases empty : scalar = 0
      · subst scalar
        simp [binaryScaleLoop]
      · have smaller : scalar / 2 < scalar := by omega
        rw [binaryScaleLoop]
        simp only [empty, ↓reduceIte]
        rw [ih (scalar / 2) smaller]
        have doubled : (scalar / 2) • (addend + addend) =
            (2 * (scalar / 2)) • addend := by
          rw [nsmul_add, two_mul, add_nsmul]
        rw [doubled]
        by_cases odd : scalar % 2 = 1
        · have split : scalar = 2 * (scalar / 2) + 1 := by omega
          simp only [odd, ↓reduceIte]
          have scalarSmul : scalar • addend =
              (2 * (scalar / 2)) • addend + addend := by
            calc
              scalar • addend =
                  (2 * (scalar / 2) + 1) • addend :=
                congrArg (· • addend) split
              _ = _ := by rw [add_nsmul, one_nsmul]
          rw [scalarSmul]
          abel
        · have split : scalar = 2 * (scalar / 2) := by omega
          simp only [odd, ↓reduceIte]
          rw [congrArg (· • addend) split]

def binaryScale {G : Type*} [AddCommGroup G]
    (base : G) (scalar : Nat) : G :=
  binaryScaleLoop scalar 0 base

theorem binary_scale_meaning {G : Type*} [AddCommGroup G]
    (base : G) (scalar : Nat) :
    binaryScale base scalar = scalar • base := by
  simpa [binaryScale] using
    binary_scale_loop_meaning scalar (0 : G) base

end Cryptopals.Fault66NativeScalarLoop
