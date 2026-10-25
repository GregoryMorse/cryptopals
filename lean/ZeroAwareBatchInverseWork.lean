import ZeroAwareBatchInverse

set_option autoImplicit false

/-! Instrument the same computed forward/reverse passes. Counts refer to
field multiplications and arithmetic-pass visits; list storage/reversal
and the internals of the one inversion are separate from these counts. -/
namespace Cryptopals.ZeroAwareBatchInverseWork

open Cryptopals.ZeroAwareBatchInverse

variable {K : Type*} [Field K] [DecidableEq K]

structure Work where
  visits : Nat
  products : Nat

def nonzeroCount (values : List K) : Nat := (values.filter (fun value => value ≠ 0)).length

def countedForward (product : K) : List K → (List (K × K) × K) × Work
  | [] => (([], product), ⟨0, 0⟩)
  | value :: remaining =>
      let later := countedForward (advance product value) remaining
      (((value, product) :: later.1.1, later.1.2),
        ⟨later.2.visits + 1, later.2.products + (if value = 0 then 0 else 1)⟩)

def countedBackward : List (K × K) → K → List K → (K × List K) × Work
  | [], inverse, output => ((inverse, output), ⟨0, 0⟩)
  | (value, prefixProduct) :: remaining, inverse, output =>
      let later := if value = 0 then countedBackward remaining inverse (0 :: output)
        else countedBackward remaining (inverse * value) ((inverse * prefixProduct) :: output)
      (later.1, ⟨later.2.visits + 1, later.2.products + (if value = 0 then 0 else 2)⟩)

theorem counted_forward_exact (product : K) (values : List K) :
    (countedForward product values).1 = forward product values ∧
      (countedForward product values).2.visits = values.length ∧
      (countedForward product values).2.products = nonzeroCount values := by
  induction values generalizing product with
  | nil => simp [countedForward, forward, nonzeroCount]
  | cons value remaining ih =>
      obtain ⟨run, visits, products⟩ := ih (advance product value)
      by_cases zero : value = 0
      · subst value
        simp [countedForward, forward, nonzeroCount, run, visits, products]
      · simp [countedForward, forward, nonzeroCount, zero, run, visits, products, Nat.add_comm]

theorem counted_backward_exact (entries : List (K × K)) (inverse : K) (output : List K) :
    (countedBackward entries inverse output).1 = backward entries inverse output ∧
      (countedBackward entries inverse output).2.visits = entries.length ∧
      (countedBackward entries inverse output).2.products = 2 * nonzeroCount (entries.map Prod.fst) := by
  induction entries generalizing inverse output with
  | nil => simp [countedBackward, backward, nonzeroCount]
  | cons entry remaining ih =>
      rcases entry with ⟨value, prefixProduct⟩
      by_cases zero : value = 0
      · obtain ⟨run, visits, products⟩ := ih inverse (0 :: output)
        simp [countedBackward, backward, nonzeroCount, zero, run, visits, products]
      · obtain ⟨run, visits, products⟩ := ih (inverse * value) ((inverse * prefixProduct) :: output)
        simp [countedBackward, backward, nonzeroCount, zero, run, visits, products, Nat.mul_add, Nat.add_comm]

theorem nonzero_count_reverse (values : List K) : nonzeroCount values.reverse = nonzeroCount values := by
  simp only [nonzeroCount, List.filter_reverse, List.length_reverse]

theorem nonzero_count_bound (values : List K) : nonzeroCount values ≤ values.length := List.length_filter_le _ _

structure Result (K : Type*) where
  values : List K
  visits : Nat
  products : Nat
  inversions : Nat

def execute (values : List K) : Result K :=
  let prepared := countedForward 1 values
  let completed := countedBackward prepared.1.1.reverse prepared.1.2⁻¹ []
  ⟨completed.1.2, prepared.2.visits + completed.2.visits,
    prepared.2.products + completed.2.products, 1⟩

theorem execute_value (values : List K) : (execute values).values = batch values := by
  have first := (counted_forward_exact (1 : K) values).1
  have second := (counted_backward_exact (countedForward 1 values).1.1.reverse
    (countedForward 1 values).1.2⁻¹ []).1
  unfold execute
  dsimp only
  rw [second, first]
  rfl

theorem execute_work (values : List K) :
    (execute values).visits = 2 * values.length ∧
      (execute values).products = 3 * nonzeroCount values ∧ (execute values).inversions = 1 := by
  obtain ⟨run, visits, products⟩ := counted_forward_exact (1 : K) values
  have second := counted_backward_exact (countedForward 1 values).1.1.reverse
    (countedForward 1 values).1.2⁻¹ []
  unfold execute
  dsimp only
  rw [visits, products, second.2.1, second.2.2, run, List.length_reverse, forward_length,
    List.map_reverse, nonzero_count_reverse, forward_values]
  constructor
  · omega
  · exact ⟨by omega, rfl⟩

theorem execute_bound (values : List K) :
    (execute values).products ≤ 3 * values.length ∧ (execute values).visits ≤ 2 * values.length := by
  have work := execute_work values
  have bounded := nonzero_count_bound values
  omega

end Cryptopals.ZeroAwareBatchInverseWork
