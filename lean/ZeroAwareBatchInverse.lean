import Mathlib.Tactic

set_option autoImplicit false

/-! Two computed passes invert all nonzero entries with one inversion.
Zero entries are retained in place. Prefixes are stored before advancing
the running product, and the second pass visits them in reverse order.
No successful-prefix or invertible-product certificate is supplied. -/
namespace Cryptopals.ZeroAwareBatchInverse

variable {K : Type*} [Field K] [DecidableEq K]

def factor (value : K) : K := if value = 0 then 1 else value

def advance (product value : K) : K := if value = 0 then product else product * value

def forward (product : K) : List K → List (K × K) × K
  | [] => ([], product)
  | value :: remaining =>
      let later := forward (advance product value) remaining
      ((value, product) :: later.1, later.2)

def backward : List (K × K) → K → List K → K × List K
  | [], inverse, output => (inverse, output)
  | (value, prefixProduct) :: remaining, inverse, output =>
      if value = 0 then backward remaining inverse (0 :: output)
      else backward remaining (inverse * value) ((inverse * prefixProduct) :: output)

def batch (values : List K) : List K :=
  let prepared := forward 1 values
  (backward prepared.1.reverse prepared.2⁻¹ []).2

theorem factor_nonzero (value : K) : factor value ≠ 0 := by
  unfold factor
  split
  · exact one_ne_zero
  · assumption

theorem advance_eq_product (product value : K) : advance product value = product * factor value := by
  by_cases zero : value = 0 <;> simp [advance, factor, zero]

theorem advance_nonzero (product value : K) (nonzero : product ≠ 0) : advance product value ≠ 0 := by
  rw [advance_eq_product]
  exact mul_ne_zero nonzero (factor_nonzero value)

theorem forward_values (product : K) (values : List K) :
    ((forward product values).1.map Prod.fst) = values := by
  induction values generalizing product with
  | nil => rfl
  | cons value remaining ih => simp only [forward, List.map_cons, ih]

theorem forward_length (product : K) (values : List K) : (forward product values).1.length = values.length := by
  have same := congrArg List.length (forward_values product values)
  simpa only [List.length_map] using same

theorem forward_product (product : K) (values : List K) :
    (forward product values).2 = product * (values.map factor).prod := by
  induction values generalizing product with
  | nil => simp [forward]
  | cons value remaining ih =>
      simp only [forward, ih, advance_eq_product, List.map_cons, List.prod_cons, mul_assoc]

theorem forward_product_nonzero (product : K) (values : List K) (nonzero : product ≠ 0) :
    (forward product values).2 ≠ 0 := by
  induction values generalizing product with
  | nil => exact nonzero
  | cons value remaining ih => exact ih _ (advance_nonzero product value nonzero)

theorem forward_prefixes_nonzero (product : K) (values : List K) (nonzero : product ≠ 0) :
    ∀ entry ∈ (forward product values).1, entry.2 ≠ 0 := by
  induction values generalizing product with
  | nil => simp [forward]
  | cons value remaining ih =>
      simp only [forward, List.forall_mem_cons]
      exact ⟨nonzero, ih _ (advance_nonzero product value nonzero)⟩

theorem backward_append (first second : List (K × K)) (inverse : K) (output : List K) :
    backward (first ++ second) inverse output =
      let prior := backward first inverse output
      backward second prior.1 prior.2 := by
  induction first generalizing inverse output with
  | nil => rfl
  | cons entry remaining ih =>
      rcases entry with ⟨value, prefixProduct⟩
      simp only [List.cons_append, backward]
      split <;> exact ih _ _

theorem backward_forward (product : K) (values : List K) (output : List K) (nonzero : product ≠ 0) :
    backward (forward product values).1.reverse (forward product values).2⁻¹ output =
      (product⁻¹, values.map Inv.inv ++ output) := by
  induction values generalizing product output with
  | nil => rfl
  | cons value remaining ih =>
      have later := ih (advance product value) output (advance_nonzero product value nonzero)
      simp only [forward, List.reverse_cons, backward_append]
      rw [later]
      by_cases zero : value = 0
      · simp only [backward, zero, ↓reduceIte, advance, inv_zero, List.map_cons, List.cons_append]
      · have accumulator : (advance product value)⁻¹ * value = product⁻¹ := by
          simp only [advance, zero, ↓reduceIte, mul_inv_rev]
          field_simp
        have outputValue : (advance product value)⁻¹ * product = value⁻¹ := by
          simp only [advance, zero, ↓reduceIte, mul_inv_rev]
          field_simp
        simp only [backward, zero, ↓reduceIte, accumulator, outputValue, List.map_cons, List.cons_append]

theorem batch_exact (values : List K) : batch values = values.map Inv.inv := by
  have complete := backward_forward (1 : K) values [] one_ne_zero
  simpa only [batch, inv_one, List.append_nil] using congrArg Prod.snd complete

theorem batch_length (values : List K) : (batch values).length = values.length := by
  rw [batch_exact, List.length_map]

theorem batch_zero_iff (values : List K) (index : Fin values.length) :
    (batch values)[index.val]'(by rw [batch_length]; exact index.isLt) = 0 ↔ values[index.val] = 0 := by
  simp only [batch_exact, List.getElem_map, inv_eq_zero]

theorem batch_product (values : List K) (index : Fin values.length) (nonzero : values[index.val] ≠ 0) :
    values[index.val] * (batch values)[index.val]'(by rw [batch_length]; exact index.isLt) = 1 := by
  simp only [batch_exact, List.getElem_map, mul_inv_cancel₀ nonzero]

theorem batch_nil : batch ([] : List K) = [] := rfl

theorem batch_all_zero (count : Nat) : batch (List.replicate count (0 : K)) = List.replicate count 0 := by
  rw [batch_exact, List.map_replicate, inv_zero]

theorem batch_append (first second : List K) : batch (first ++ second) = batch first ++ batch second := by
  simp only [batch_exact, List.map_append]

end Cryptopals.ZeroAwareBatchInverse
