import LllProjectionWork62
import LllAdjacentSwap62

set_option autoImplicit false

/-! Every scalar expression node in source size reduction, adjacent swaps
and Lovasz comparison has polynomial representation height. Bounds are
derived from field heights; no temporary bound is assumed. -/
namespace Cryptopals.LllReductionExpressionBounds62

open LllRawPairBounds62 LllCanonicalArithmetic62 LllScalarWork62
open LllReductionState62 LllAdjacentSwap62 LllProjectionWork62

def NodesBound (nodes : List Rat) (bits : Nat) : Prop := ∀ value ∈ nodes, Height (canonical value) bits

def coreNodes (mu leftNorm rightNorm : Rat) : List Rat :=
  [mu, leftNorm, rightNorm, mu * mu, mu * mu * leftNorm,
    rightNorm + mu * mu * leftNorm, mu * leftNorm,
    mu * leftNorm / (rightNorm + mu * mu * leftNorm),
    rightNorm * leftNorm, rightNorm * leftNorm / (rightNorm + mu * mu * leftNorm)]

def laterNodes (mu newMu left right : Rat) : List Rat :=
  [mu, newMu, left, right, mu * right, left - mu * right,
    newMu * (left - mu * right), right + newMu * (left - mu * right)]

theorem binary_raw_heights (left right : Rat) (bits : Nat)
    (a : Height (canonical left) bits) (b : Height (canonical right) bits) :
    Height (LllRationalPair62.add (canonical left) (canonical right)) (2 * bits + 1) ∧
    Height (directSub (canonical left) (canonical right)) (2 * bits + 1) ∧
    Height (LllRationalPair62.mul (canonical left) (canonical right)) (2 * bits + 1) ∧
    Height (LllRationalPair62.div (canonical left) (canonical right)) (2 * bits + 1) := by
  have addition := add_height _ _ bits bits a b
  have subtraction := sub_height _ _ bits bits a b
  have multiplication := mul_height _ _ bits bits a b
  have division := div_height _ _ bits bits a b
  have same : bits + bits = 2 * bits := by omega
  rw [same] at addition subtraction multiplication division
  exact ⟨addition, subtraction, height_mono _ _ _ multiplication (by omega), height_mono _ _ _ division (by omega)⟩

theorem binary_work_bound (left right : Rat) (bits : Nat)
    (a : Height (canonical left) bits) (b : Height (canonical right) bits) :
    addCost (canonical left) (canonical right) ≤ scalarBudget (2 * bits + 1) ∧
    max (subCost (canonical left) (canonical right)) (pythonSubCost (canonical left) (canonical right)) ≤ scalarBudget (2 * bits + 1) ∧
    mulCost (canonical left) (canonical right) ≤ scalarBudget (2 * bits + 1) ∧
    divCost (canonical left) (canonical right) ≤ scalarBudget (2 * bits + 1) ∧
    comparisonCost (canonical left) (canonical right) ≤ scalarBudget (2 * bits + 1) := by
  have addition := add_cost_bound _ _ bits bits a b
  have subtraction := sub_cost_bound _ _ bits bits a b
  have python := python_sub_cost_bound _ _ bits bits (ne_of_gt (denominator_positive right)) a b
  have multiplication := mul_cost_bound _ _ bits bits a b
  have division := div_cost_bound _ _ bits bits a b
  have comparison := comparison_cost_bound _ _ bits bits a b
  have same : bits + bits = 2 * bits := by omega
  rw [same] at addition subtraction python multiplication division comparison
  have order := operation_budget_mono (2 * bits) (2 * bits + 1) (by omega)
  have scaled : operationBudget (2 * bits + 1) ≤ scalarBudget (2 * bits + 1) := by unfold scalarBudget; omega
  exact ⟨le_trans addition scaled, max_le (le_trans subtraction scaled) python,
    le_trans (le_trans multiplication order) scaled, le_trans (le_trans division order) scaled,
    le_trans (le_trans comparison order) scaled⟩

theorem core_heights (mu leftNorm rightNorm : Rat) (bits : Nat)
    (a : Height (canonical mu) bits) (b : Height (canonical leftNorm) bits) (c : Height (canonical rightNorm) bits)
    (nonzero : rightNorm + mu * mu * leftNorm ≠ 0) :
    Height (canonical (mu * mu)) (2 * bits) ∧
    Height (canonical (mu * mu * leftNorm)) (3 * bits) ∧
    Height (canonical (rightNorm + mu * mu * leftNorm)) (4 * bits + 1) ∧
    Height (canonical (mu * leftNorm / (rightNorm + mu * mu * leftNorm))) (6 * bits + 1) ∧
    Height (canonical (rightNorm * leftNorm / (rightNorm + mu * mu * leftNorm))) (6 * bits + 1) := by
  have square := mul_pair_height mu mu bits bits a a
  have s2 : bits + bits = 2 * bits := by omega
  rw [s2] at square
  have weighted := mul_pair_height (mu * mu) leftNorm (2 * bits) bits square b
  have s3 : 2 * bits + bits = 3 * bits := by omega
  rw [s3] at weighted
  have combined := add_pair_height rightNorm (mu * mu * leftNorm) bits (3 * bits) c weighted
  have s4 : bits + 3 * bits + 1 = 4 * bits + 1 := by omega
  rw [s4] at combined
  have numerator := mul_pair_height mu leftNorm bits bits a b
  have norms := mul_pair_height rightNorm leftNorm bits bits c b
  rw [s2] at numerator norms
  have coefficient := div_pair_height _ _ (2 * bits) (4 * bits + 1) nonzero numerator combined
  have newNorm := div_pair_height _ _ (2 * bits) (4 * bits + 1) nonzero norms combined
  have s6 : 2 * bits + (4 * bits + 1) = 6 * bits + 1 := by omega
  rw [s6] at coefficient newNorm
  exact ⟨square, weighted, combined, coefficient, newNorm⟩

theorem core_nodes_bound (mu leftNorm rightNorm : Rat) (bits : Nat)
    (a : Height (canonical mu) bits) (b : Height (canonical leftNorm) bits) (c : Height (canonical rightNorm) bits)
    (nonzero : rightNorm + mu * mu * leftNorm ≠ 0) : NodesBound (coreNodes mu leftNorm rightNorm) (10 * bits + 3) := by
  have core := core_heights mu leftNorm rightNorm bits a b c nonzero
  have numerator := mul_pair_height mu leftNorm bits bits a b
  have norms := mul_pair_height rightNorm leftNorm bits bits c b
  intro value member
  simp only [coreNodes, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact height_mono _ _ _ a (by omega)
  · exact height_mono _ _ _ b (by omega)
  · exact height_mono _ _ _ c (by omega)
  · exact height_mono _ _ _ core.1 (by omega)
  · exact height_mono _ _ _ core.2.1 (by omega)
  · exact height_mono _ _ _ core.2.2.1 (by omega)
  · exact height_mono _ _ _ numerator (by omega)
  · exact height_mono _ _ _ core.2.2.2.1 (by omega)
  · exact height_mono _ _ _ norms (by omega)
  · exact height_mono _ _ _ core.2.2.2.2 (by omega)

theorem later_heights (mu newMu left right : Rat) (bits : Nat)
    (a : Height (canonical mu) bits) (b : Height (canonical newMu) (6 * bits + 1))
    (c : Height (canonical left) bits) (d : Height (canonical right) bits) :
    Height (canonical (left - mu * right)) (3 * bits + 1) ∧
      Height (canonical (newMu * (left - mu * right))) (9 * bits + 2) ∧
      Height (canonical (right + newMu * (left - mu * right))) (10 * bits + 3) := by
  have product := mul_pair_height mu right bits bits a d
  have difference := sub_pair_height left (mu * right) bits (bits + bits) c product
  have s3 : bits + (bits + bits) + 1 = 3 * bits + 1 := by omega
  rw [s3] at difference
  have update := mul_pair_height newMu (left - mu * right) (6 * bits + 1) (3 * bits + 1) b difference
  have s9 : 6 * bits + 1 + (3 * bits + 1) = 9 * bits + 2 := by omega
  rw [s9] at update
  have total := add_pair_height right (newMu * (left - mu * right)) bits (9 * bits + 2) d update
  have s10 : bits + (9 * bits + 2) + 1 = 10 * bits + 3 := by omega
  rw [s10] at total
  exact ⟨difference, update, total⟩

theorem later_nodes_bound (mu newMu left right : Rat) (bits : Nat)
    (a : Height (canonical mu) bits) (b : Height (canonical newMu) (6 * bits + 1))
    (c : Height (canonical left) bits) (d : Height (canonical right) bits) :
    NodesBound (laterNodes mu newMu left right) (10 * bits + 3) := by
  have facts := later_heights mu newMu left right bits a b c d
  have product := mul_pair_height mu right bits bits a d
  intro value member
  simp only [laterNodes, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact height_mono _ _ _ a (by omega)
  · exact height_mono _ _ _ b (by omega)
  · exact height_mono _ _ _ c (by omega)
  · exact height_mono _ _ _ d (by omega)
  · exact height_mono _ _ _ product (by omega)
  · exact height_mono _ _ _ facts.1 (by omega)
  · exact height_mono _ _ _ facts.2.1 (by omega)
  · exact facts.2.2

theorem size_reduction_heights (current previous multiple : Rat) (bits : Nat)
    (a : Height (canonical current) bits) (b : Height (canonical previous) bits) (c : Height (canonical multiple) bits) :
    Height (canonical (current - multiple * previous)) (3 * bits + 1) ∧
      Height (canonical (current - multiple)) (2 * bits + 1) := by
  have first := (residual_raw_heights current previous multiple bits bits bits c b a).2.2
  have second := sub_pair_height current multiple bits bits a c
  have s3 : bits + (bits + bits) + 1 = 3 * bits + 1 := by omega
  have s2 : bits + bits + 1 = 2 * bits + 1 := by omega
  simpa only [s3, s2] using And.intro first second

theorem lovasz_heights (delta mu leftNorm rightNorm : Rat) (bits : Nat)
    (a : Height (canonical delta) bits) (b : Height (canonical mu) bits)
    (c : Height (canonical leftNorm) bits) (d : Height (canonical rightNorm) bits) :
    Height (canonical ((delta - mu * mu) * leftNorm)) (4 * bits + 1) ∧
      |(canonical rightNorm).numerator * (canonical ((delta - mu * mu) * leftNorm)).denominator| ≤ (2 : Int) ^ (5 * bits + 1) ∧
      |(canonical ((delta - mu * mu) * leftNorm)).numerator * (canonical rightNorm).denominator| ≤ (2 : Int) ^ (5 * bits + 1) := by
  have square := mul_pair_height mu mu bits bits b b
  have difference := sub_pair_height delta (mu * mu) bits (bits + bits) a square
  have product := mul_pair_height (delta - mu * mu) leftNorm (bits + (bits + bits) + 1) bits difference c
  have s4 : bits + (bits + bits) + 1 + bits = 4 * bits + 1 := by omega
  rw [s4] at product
  have cross := comparison_cross_products _ _ bits (4 * bits + 1) d product
  have s5 : bits + (4 * bits + 1) = 5 * bits + 1 := by omega
  simpa only [s5] using And.intro product cross

end Cryptopals.LllReductionExpressionBounds62
