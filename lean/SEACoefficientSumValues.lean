import SEACoefficientSums

set_option autoImplicit false

/-! Integer meanings of the unskipped source sums. These identities expose
the actual finite recurrences before reducing into the coefficient field. -/
namespace Cryptopals.SEACoefficientSumValues

open SEACoefficientSums

private theorem sum_map_range {A : Type*} [AddCommMonoid A] (n : Nat) (f : Nat → A) :
    ((List.range n).map f).sum = ∑ i ∈ Finset.range n, f i := by
  induction n with
  | zero => simp
  | succ n ih => simp [List.range_succ, Finset.sum_range_succ, ih]

private theorem sum_flatMap {A B : Type*} [AddCommMonoid B] (xs : List A) (f : A → List B) :
    (xs.flatMap f).sum = (xs.map fun x => (f x).sum).sum := by
  induction xs with
  | nil => simp
  | cons x xs ih => simp [ih]

theorem direct_value (k : Nat) (cells : Nat → Int) :
    (direct k cells).value = ∑ i ∈ Finset.range (k-2), cells (i+1)*cells (k-2-i) := by
  simp only [direct, SEASeriesDotWork.full_value_erasure, Int.zero_add,
    SEASeriesDotWork.total, directPairs, SEACoefficientIndices.linear, List.map_map]
  rw [sum_map_range]
  apply Finset.sum_congr rfl
  intro i _
  change cells (i+1)*cells (k-1-(i+1)) = _
  rw [show k-1-(i+1)=k-2-i by omega]

theorem square_value (n : Nat) (cells : Nat → Int) :
    (square n cells).value = ∑ i ∈ Finset.range (n-1), cells (i+1)*cells (n-(i+1)) := by
  simp only [square, SEASeriesDotWork.full_value_erasure, Int.zero_add,
    SEASeriesDotWork.total, squarePairs, SEACoefficientIndices.square, List.map_map]
  exact sum_map_range _ _

theorem cube_value (n : Nat) (cells : Nat → Int) :
    (cube n cells).value = ∑ i ∈ Finset.range (n+1),
      ∑ j ∈ Finset.range (n-i+1), (cells i*cells j)*cells (n-i-j) := by
  simp only [cube, SEAUnreducedTripleWork.value_erasure, Int.zero_add,
    SEAUnreducedTripleWork.total, cubeTerms, SEACoefficientIndices.cube,
    List.map_map, List.map_flatMap]
  rw [sum_flatMap, sum_map_range]
  apply Finset.sum_congr rfl
  intro i _
  exact sum_map_range _ _

theorem exp_value (n : Nat) (logarithm coefficients : Nat → Int) :
    (exponential n logarithm coefficients).value = ∑ i ∈ Finset.range n,
      ((i+1 : Nat) : Int)*logarithm (i+1)*coefficients (n-1-i) := by
  simp only [exponential, SEAUnreducedTripleWork.value_erasure, Int.zero_add,
    SEAUnreducedTripleWork.total, expTerms, List.map_map]
  exact sum_map_range _ _

theorem direct_field (p k : Nat) (cells : Nat → Int) :
    ((direct k cells).value : ZMod p) = ∑ i ∈ Finset.range (k-2),
      (cells (i+1) : ZMod p)*(cells (k-2-i) : ZMod p) := by
  rw [direct_value]
  push_cast
  rfl

theorem square_field (p n : Nat) (cells : Nat → Int) :
    ((square n cells).value : ZMod p) = ∑ i ∈ Finset.range (n-1),
      (cells (i+1) : ZMod p)*(cells (n-(i+1)) : ZMod p) := by
  rw [square_value]
  push_cast
  rfl

theorem cube_field (p n : Nat) (cells : Nat → Int) :
    ((cube n cells).value : ZMod p) = ∑ i ∈ Finset.range (n+1),
      ∑ j ∈ Finset.range (n-i+1),
        (cells i : ZMod p)*(cells j : ZMod p)*(cells (n-i-j) : ZMod p) := by
  rw [cube_value]
  push_cast
  rfl

theorem exp_field (p n : Nat) (logarithm coefficients : Nat → Int) :
    ((exponential n logarithm coefficients).value : ZMod p) = ∑ i ∈ Finset.range n,
      ((i+1 : Nat) : ZMod p)*(logarithm (i+1) : ZMod p)*(coefficients (n-1-i) : ZMod p) := by
  rw [exp_value]
  push_cast
  rfl

end Cryptopals.SEACoefficientSumValues
