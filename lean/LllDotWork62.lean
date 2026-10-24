import LllCanonicalArithmetic62
import LllDotAccumulatorBounds62

set_option autoImplicit false

/-! Raw operands and explicit work at every actual dot-accumulator step.
The bounded-prefix premise below describes reached accumulator values;
the initialization application derives it from input height alone. -/
namespace Cryptopals.LllDotWork62

open LllRationalPair62 LllRationalNormalization62 LllRawPairBounds62
open LllCanonicalArithmetic62 LllScalarWork62 LllNormalizationWork62
open LllProjectionLoop62 LllDotAccumulatorBounds62 LllGramSchmidtUpdates62

def stepWork (left right accumulator : Rat) : Nat :=
  mulCost (canonical left) (canonical right) +
    addCost (canonical accumulator) (canonical (left * right)) + 1

def stepBudget (bits : Nat) : Nat := 2 * operationBudget (3 * bits + 1) + 1

def work : List Rat → List Rat → Rat → Nat
  | left :: ls, right :: rs, accumulator =>
      stepWork left right accumulator + work ls rs (accumulator + left * right)
  | _, _, _ => 1

def scalarCount : List Rat → List Rat → Nat
  | _ :: ls, _ :: rs => scalarCount ls rs + 2
  | _, _ => 0

theorem product_raw_height (left right : Rat) (bits : Nat)
    (a : Height (canonical left) bits) (b : Height (canonical right) bits) :
    Height (mul (canonical left) (canonical right)) (2 * bits) := by
  simpa only [two_mul] using mul_height _ _ bits bits a b

theorem product_normalized_height (left right : Rat) (bits : Nat)
    (a : Height (canonical left) bits) (b : Height (canonical right) bits) :
    Height (canonical (left * right)) (2 * bits) := by
  simpa only [two_mul] using mul_pair_height left right bits bits a b

theorem sum_raw_height (left right accumulator : Rat) (bits : Nat)
    (a : Height (canonical left) bits) (b : Height (canonical right) bits)
    (c : Height (canonical accumulator) bits) :
    Height (add (canonical accumulator) (canonical (left * right))) (3 * bits + 1) := by
  have product := product_normalized_height left right bits a b
  have result := add_height _ _ bits (2 * bits) c product
  have same : bits + 2 * bits + 1 = 3 * bits + 1 := by omega
  simpa only [same] using result

theorem step_gcd_bounds (left right accumulator : Rat) (bits : Nat)
    (a : Height (canonical left) bits) (b : Height (canonical right) bits)
    (c : Height (canonical accumulator) bits) :
    EuclideanWorkBound.steps (mul (canonical left) (canonical right)).numerator.natAbs
      (mul (canonical left) (canonical right)).denominator.natAbs ≤ 4 * bits + 3 ∧
    EuclideanWorkBound.steps (add (canonical accumulator) (canonical (left * right))).numerator.natAbs
      (add (canonical accumulator) (canonical (left * right))).denominator.natAbs ≤ 6 * bits + 5 := by
  have product := normalization_gcd_steps _ _ (product_raw_height left right bits a b)
  have total := normalization_gcd_steps _ _ (sum_raw_height left right accumulator bits a b c)
  constructor <;> omega

theorem step_work_bound (left right accumulator : Rat) (bits : Nat)
    (a : Height (canonical left) bits) (b : Height (canonical right) bits)
    (c : Height (canonical accumulator) bits) : stepWork left right accumulator ≤ stepBudget bits := by
  have product := mul_cost_bound _ _ bits bits a b
  have total := add_cost_bound _ _ bits (2 * bits) c (product_normalized_height left right bits a b)
  have productOrder := operation_budget_mono (bits + bits) (3 * bits + 1) (by omega)
  have same : bits + 2 * bits + 1 = 3 * bits + 1 := by omega
  rw [same] at total
  unfold stepWork stepBudget
  omega

theorem work_append (leftFirst rightFirst leftRest rightRest : List Rat)
    (length : leftFirst.length = rightFirst.length) (accumulator : Rat) :
    work (leftFirst ++ leftRest) (rightFirst ++ rightRest) accumulator =
      work leftFirst rightFirst accumulator - 1 +
        work leftRest rightRest (dotAccumulator leftFirst rightFirst accumulator) := by
  induction leftFirst generalizing rightFirst accumulator with
  | nil =>
    have empty : rightFirst = [] := by simpa only [List.length_nil, eq_comm, List.length_eq_zero_iff] using length
    subst rightFirst
    simp only [List.nil_append, work, Nat.sub_self, Nat.zero_add, dotAccumulator]
  | cons x xs ih =>
    cases rightFirst with
    | nil => simp only [List.length_cons, List.length_nil] at length; omega
    | cons y ys =>
      simp only [List.length_cons, Nat.succ.injEq] at length
      have tail := ih ys length (accumulator + x * y)
      have positive : 1 ≤ work xs ys (accumulator + x * y) := by
        cases xs <;> cases ys <;> simp only [work, stepWork] <;> omega
      simp only [List.cons_append, work, dotAccumulator]
      rw [tail]
      omega

theorem scalar_count_exact (left right : List Rat) (length : left.length = right.length) :
    scalarCount left right = 2 * left.length := by
  induction left generalizing right with
  | nil => cases right <;> simp_all [scalarCount]
  | cons x xs ih =>
    cases right with
    | nil => simp only [List.length_cons, List.length_nil] at length; omega
    | cons y ys =>
      have lengths : xs.length = ys.length := by simpa only [List.length_cons, Nat.succ.injEq] using length
      rw [scalarCount, ih ys lengths, List.length_cons]
      omega

theorem work_bound (left right : List Rat) (accumulator : Rat) (bits : Nat)
    (length : left.length = right.length)
    (leftBound : ∀ value ∈ left, Height (canonical value) bits)
    (rightBound : ∀ value ∈ right, Height (canonical value) bits)
    (prefixes : ∀ count ≤ left.length,
      Height (canonical (dotAccumulator (left.take count) (right.take count) accumulator)) bits) :
    work left right accumulator ≤ left.length * stepBudget bits + 1 := by
  induction left generalizing right accumulator with
  | nil => simp only [work, List.length_nil, Nat.zero_mul, Nat.zero_add]; exact le_rfl
  | cons x xs ih =>
    cases right with
    | nil => simp only [List.length_cons, List.length_nil] at length; omega
    | cons y ys =>
      have lengths : xs.length = ys.length := by simpa only [List.length_cons, Nat.succ.injEq] using length
      have accumulatorBound := prefixes 0 (by omega)
      simp only [List.take_zero, dotAccumulator] at accumulatorBound
      have head := step_work_bound x y accumulator bits (leftBound x (by simp)) (rightBound y (by simp)) accumulatorBound
      have tail := ih ys (accumulator + x * y) lengths
        (fun value member => leftBound value (List.mem_cons_of_mem x member))
        (fun value member => rightBound value (List.mem_cons_of_mem y member)) (by
          intro count bounded
          have reached := prefixes (count + 1) (by simp only [List.length_cons]; omega)
          simpa only [List.take_succ_cons, dotAccumulator] using reached)
      rw [work, List.length_cons, Nat.add_mul]
      omega

theorem vector_work_bound {n : Nat} (left right : Vector n) (bits : Nat)
    (leftBound : ∀ i, Height (canonical (left i)) bits)
    (rightBound : ∀ i, Height (canonical (right i)) bits)
    (prefixes : ∀ count (bounded : count ≤ n), Height (canonical (partialDot left right bounded)) bits) :
    work (List.ofFn left) (List.ofFn right) 0 ≤ n * stepBudget bits + 1 := by
  have result := work_bound (List.ofFn left) (List.ofFn right) 0 bits
    (by simp only [List.length_ofFn])
    (by intro value member; obtain ⟨i, rfl⟩ := List.mem_ofFn.mp member; exact leftBound i)
    (by intro value member; obtain ⟨i, rfl⟩ := List.mem_ofFn.mp member; exact rightBound i)
    (by intro count bounded; exact prefixes count (by simpa only [List.length_ofFn] using bounded))
  simpa only [List.length_ofFn] using result

end Cryptopals.LllDotWork62
