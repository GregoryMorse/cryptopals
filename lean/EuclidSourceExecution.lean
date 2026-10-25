import EuclidInverseWork

set_option autoImplicit false

/-! The source uses quotient/product/subtract rather than a remainder
primitive. Its instrumented execution has exactly the existing inverse
result and the proved bit-work cost, for accepting and rejecting inputs. -/
namespace Cryptopals.EuclidSourceExecution

open Cryptopals.EuclidCoefficientInvariant
open Cryptopals.EuclidInverseTrace
open Cryptopals.EuclidInverseWork

def sourceNext (state : State) : State :=
  let quotient := state.oldR / state.r
  ⟨state.r, state.oldR - quotient * state.r, state.s, state.oldS - (quotient : Int) * state.s⟩

theorem source_next_eq (state : State) : sourceNext state = next state := by
  cases state with
  | mk oldR r oldS s =>
      have division := Nat.mod_add_div oldR r
      have difference : oldR - oldR / r * r = oldR % r := by rw [Nat.mul_comm]; omega
      simp only [sourceNext, next, difference]

theorem signed_remainder (oldR r : Nat) :
    (oldR : Int) - ((oldR / r : Nat) : Int) * (r : Int) = (oldR % r : Nat) := by
  have division := congrArg (fun value : Nat => (value : Int)) (Nat.mod_add_div oldR r)
  simp only [Nat.cast_add, Nat.cast_mul] at division
  linear_combination -division

def execute (state : State) : (Nat × Int) × Nat :=
  if _zero : state.r = 0 then ((state.oldR, state.oldS), 1) else
    let later := execute (sourceNext state)
    (later.1, stepCost state + later.2)
termination_by state.r
decreasing_by
  rw [source_next_eq]
  exact Nat.mod_lt _ (Nat.pos_of_ne_zero _zero)

theorem execute_exact (state : State) :
    execute state = (((terminal state).oldR, (terminal state).oldS), cost state) := by
  rcases state with ⟨oldR, r, oldS, s⟩
  induction r using Nat.strong_induction_on generalizing oldR oldS s with
  | h r ih =>
      rw [execute, terminal, cost]
      split
      · rfl
      next nonzero =>
        rw [source_next_eq]
        dsimp only [next]
        rw [ih (oldR % r) (Nat.mod_lt _ (Nat.pos_of_ne_zero nonzero))]

theorem execute_inverse (state : State) :
    (execute state).1 = Cryptopals.SubgroupArithmetic57.inverseLoop state.oldR state.r state.oldS state.s := by
  rw [execute_exact]
  exact terminal_refines state

theorem execute_cost (state : State) : (execute state).2 = cost state := by rw [execute_exact]

theorem initial_execution_bound (value modulus bits : Nat) (positive : 0 < modulus) (within : modulus < 2 ^ bits) :
    (execute (initial value modulus)).2 ≤ budget bits := by
  rw [execute_cost]
  exact initial_cost value modulus bits positive within

theorem initial_execution_coefficients (value modulus : Nat) (positive : 0 < modulus) :
    (execute (initial value modulus)).1.2.natAbs ≤ modulus := by
  rw [execute_inverse]
  exact inverse_result_bound value modulus positive

end Cryptopals.EuclidSourceExecution
