import LllGramSchmidtUpdates62
import Mathlib.Algebra.BigOperators.Fin
import Mathlib.Data.List.OfFn
import Mathlib.Tactic.Abel

set_option autoImplicit false

/-! Finite dot/projection loops underlying exact rational Gram--Schmidt.
Every coefficient is computed against the original input row, as in both
hosts; the already projected state changes at each step. -/
namespace Cryptopals.LllProjectionLoop62

open LllGramSchmidtUpdates62

def dotLoop : List Rat → List Rat → Rat
  | x :: xs, y :: ys => x * y + dotLoop xs ys
  | _, _ => 0

def dotAccumulator : List Rat → List Rat → Rat → Rat
  | x :: xs, y :: ys, accumulator => dotAccumulator xs ys (accumulator + x * y)
  | _, _, accumulator => accumulator

def projectLoop {n : Nat} (original : Vector n) : List (Vector n) → Vector n → Vector n
  | [], state => state
  | u :: us, state => projectLoop original us (residual state u (coefficient original u))

theorem dot_accumulator_value (left right : List Rat) (accumulator : Rat) :
    dotAccumulator left right accumulator = accumulator + dotLoop left right := by
  induction left generalizing right accumulator with
  | nil => simp [dotAccumulator, dotLoop]
  | cons x xs ih =>
    cases right with
    | nil => simp [dotAccumulator, dotLoop]
    | cons y ys =>
      rw [dotAccumulator, dotLoop, ih]
      ring

theorem dot_loop_ofFn {n : Nat} (left right : Vector n) :
    dotLoop (List.ofFn left) (List.ofFn right) = left ⬝ᵥ right := by
  induction n with
  | zero => simp [List.ofFn_zero, dotLoop, dotProduct]
  | succ n ih =>
    rw [List.ofFn_succ, List.ofFn_succ, dotLoop, ih]
    exact (Fin.sum_univ_succ (fun i => left i * right i)).symm

theorem dot_accumulator_ofFn {n : Nat} (left right : Vector n) :
    dotAccumulator (List.ofFn left) (List.ofFn right) 0 = left ⬝ᵥ right := by
  rw [dot_accumulator_value, zero_add, dot_loop_ofFn]

theorem project_loop_append {n : Nat} (original state : Vector n)
    (first remaining : List (Vector n)) :
    projectLoop original (first ++ remaining) state =
      projectLoop original remaining (projectLoop original first state) := by
  induction first generalizing state with
  | nil => rfl
  | cons u us ih => simpa only [List.cons_append, projectLoop] using ih _

theorem project_loop_value {n : Nat} (original state : Vector n) (us : List (Vector n)) :
    projectLoop original us state = state -
      (us.map (fun u => coefficient original u • u)).sum := by
  induction us generalizing state with
  | nil => simp [projectLoop]
  | cons u us ih =>
    rw [projectLoop, ih]
    simp only [List.map_cons, List.sum_cons, residual]
    abel

theorem project_loop_dot_unchanged {n : Nat} (original state w : Vector n)
    (us : List (Vector n)) (orthogonal : ∀ u ∈ us, u ⬝ᵥ w = 0) :
    projectLoop original us state ⬝ᵥ w = state ⬝ᵥ w := by
  induction us generalizing state with
  | nil => rfl
  | cons u us ih =>
    rw [projectLoop, ih _ (fun v member => orthogonal v (List.mem_cons_of_mem _ member))]
    simp only [residual, sub_dotProduct, smul_dotProduct, smul_eq_mul,
      orthogonal u (List.mem_cons_self), mul_zero, sub_zero]

theorem original_coefficient_equals_projected {n : Nat} (original w : Vector n)
    (us : List (Vector n)) (orthogonal : ∀ u ∈ us, u ⬝ᵥ w = 0) :
    coefficient (projectLoop original us original) w = coefficient original w := by
  unfold coefficient
  rw [project_loop_dot_unchanged original original w us orthogonal]

end Cryptopals.LllProjectionLoop62
