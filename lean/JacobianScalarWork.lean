import JacobianScalarBits
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

/-! Exact outer-loop call counts, for any state and arithmetic step.
An add call may itself take its doubling branch; that internal work is
not counted again as an outer-loop double. -/
namespace Cryptopals.JacobianScalarWork

def additions : List Nat → Nat
  | [] => 0
  | bit :: rest => (if bit = 0 then 0 else 1) + additions rest

def measuredStep {V : Type*} (step : V → Nat → V)
    (state : V × Nat × Nat) (bit : Nat) : V × Nat × Nat :=
  (step state.1 bit, state.2.1 + 1, state.2.2 + if bit = 0 then 0 else 1)

def measured {V : Type*} (step : V → Nat → V) (scalar width : Nat) (point : V) : V × Nat × Nat :=
  (JacobianScalarBits.bits scalar width).foldl (measuredStep step) (point, 0, 0)

theorem additions_bound (digits : List Nat) : additions digits ≤ digits.length := by
  induction digits with
  | nil => exact Nat.le_refl 0
  | cons bit rest ih =>
      simp only [additions, List.length_cons]
      split_ifs <;> omega

theorem fold_exact {V : Type*} (step : V → Nat → V) (digits : List Nat)
    (point : V) (doubles adds : Nat) :
    digits.foldl (measuredStep step) (point, doubles, adds) =
      (digits.foldl step point, doubles + digits.length, adds + additions digits) := by
  induction digits generalizing point doubles adds with
  | nil => simp only [List.foldl_nil, List.length_nil, additions, Nat.add_zero]
  | cons bit rest ih =>
      simp only [List.foldl_cons, measuredStep, ih, List.length_cons, additions]
      simp only [Nat.add_assoc, Nat.add_left_comm, Nat.add_comm]

theorem measured_exact {V : Type*} (step : V → Nat → V) (scalar width : Nat) (point : V) :
    measured step scalar width point =
      (JacobianScalarBits.source step scalar width point, width,
        additions (JacobianScalarBits.bits scalar width)) := by
  rw [measured, fold_exact]
  simp only [Nat.zero_add, JacobianScalarBits.bits_length, JacobianScalarBits.source]

theorem result_exact {V : Type*} (step : V → Nat → V) (scalar width : Nat) (point : V) :
    (measured step scalar width point).1 = JacobianScalarBits.source step scalar width point := by
  rw [measured_exact]

theorem doubles_exact {V : Type*} (step : V → Nat → V) (scalar width : Nat) (point : V) :
    (measured step scalar width point).2.1 = width := by rw [measured_exact]

theorem additions_exact {V : Type*} (step : V → Nat → V) (scalar width : Nat) (point : V) :
    (measured step scalar width point).2.2 = additions (JacobianScalarBits.bits scalar width) := by
  rw [measured_exact]

theorem calls_bound {V : Type*} (step : V → Nat → V) (scalar width : Nat) (point : V) :
    (measured step scalar width point).2.1 + (measured step scalar width point).2.2 ≤ 2 * width := by
  rw [doubles_exact, additions_exact]
  have bound := additions_bound (JacobianScalarBits.bits scalar width)
  rw [JacobianScalarBits.bits_length] at bound
  omega

end Cryptopals.JacobianScalarWork
