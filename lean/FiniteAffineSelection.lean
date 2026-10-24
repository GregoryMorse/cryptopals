import BoundedSearchBudget
import Mathlib.Algebra.Module.Equiv.Basic

set_option autoImplicit false

/-! Finite selection of a nonzero affine parameter, followed by an invertible
change of generator. All statements are field, module and finite-list laws. -/
namespace Cryptopals.FiniteAffineSelection

variable {F : Type*} [Field F] [DecidableEq F]

abbrev Admissible (a b parameter : F) : Prop := parameter ≠ 0 ∧ a + b * parameter ≠ 0

omit [DecidableEq F] in
theorem affine_root_unique (a b left right : F) (nonzero : b ≠ 0)
    (leftRoot : a + b * left = 0) (rightRoot : a + b * right = 0) : left = right := by
  apply mul_left_cancel₀ nonzero
  exact add_left_cancel (leftRoot.trans rightRoot.symm)

theorem one_of_two_nonzero_admissible (a b left right : F)
    (nondegenerate : a ≠ 0 ∨ b ≠ 0) (leftNonzero : left ≠ 0) (rightNonzero : right ≠ 0)
    (distinct : left ≠ right) : Admissible a b left ∨ Admissible a b right := by
  by_cases firstRoot : a + b * left = 0
  · have bNonzero : b ≠ 0 := by
      intro zero
      rcases nondegenerate with nonzero | nonzero
      · exact nonzero (by simpa only [zero, zero_mul, add_zero] using firstRoot)
      · exact nonzero zero
    exact Or.inr ⟨rightNonzero, fun secondRoot =>
      distinct (affine_root_unique a b left right bNonzero firstRoot secondRoot)⟩
  · exact Or.inl ⟨leftNonzero, firstRoot⟩

theorem one_of_three_distinct_admissible (a b first second third : F)
    (nondegenerate : a ≠ 0 ∨ b ≠ 0) (firstSecond : first ≠ second)
    (firstThird : first ≠ third) (secondThird : second ≠ third) :
    Admissible a b first ∨ Admissible a b second ∨ Admissible a b third := by
  by_cases firstZero : first = 0
  · have secondNonzero : second ≠ 0 := fun zero => firstSecond (firstZero.trans zero.symm)
    have thirdNonzero : third ≠ 0 := fun zero => firstThird (firstZero.trans zero.symm)
    exact Or.inr (one_of_two_nonzero_admissible a b second third nondegenerate
      secondNonzero thirdNonzero secondThird)
  · by_cases secondZero : second = 0
    · have thirdNonzero : third ≠ 0 := fun zero => secondThird (secondZero.trans zero.symm)
      rcases one_of_two_nonzero_admissible a b first third nondegenerate
        firstZero thirdNonzero firstThird with firstGood | thirdGood
      · exact Or.inl firstGood
      · exact Or.inr (Or.inr thirdGood)
    · rcases one_of_two_nonzero_admissible a b first second nondegenerate
        firstZero secondZero firstSecond with firstGood | secondGood
      · exact Or.inl firstGood
      · exact Or.inr (Or.inl secondGood)

def select (a b : F) (candidates : List F) : Option F × Nat :=
  BoundedSearchBudget.firstSomeCount
    (fun parameter => if Admissible a b parameter then some parameter else none) candidates

theorem selection_sound (a b parameter : F) (candidates : List F)
    (returned : (select a b candidates).1 = some parameter) :
    parameter ∈ candidates ∧ Admissible a b parameter := by
  rw [select, BoundedSearchBudget.first_some_result] at returned
  obtain ⟨selected, member, checked⟩ := List.exists_of_findSome?_eq_some returned
  split_ifs at checked with accepted
  · cases checked
    exact ⟨member, accepted⟩

theorem selection_complete (a b witness : F) (candidates : List F)
    (member : witness ∈ candidates) (admissible : Admissible a b witness) :
    (select a b candidates).1 ≠ none := by
  have present : (candidates.findSome? (fun parameter =>
      if Admissible a b parameter then some parameter else none)).isSome := by
    apply List.findSome?_isSome_iff.mpr
    exact ⟨witness, member, by simpa using admissible⟩
  rw [select, BoundedSearchBudget.first_some_result]
  intro absent
  simp [absent] at present

theorem selection_cost_le (a b : F) (candidates : List F) :
    (select a b candidates).2 ≤ candidates.length :=
  BoundedSearchBudget.first_some_count_le _ _

theorem three_candidate_selection (a b first second third : F)
    (nondegenerate : a ≠ 0 ∨ b ≠ 0) (firstSecond : first ≠ second)
    (firstThird : first ≠ third) (secondThird : second ≠ third) :
    (select a b [first, second, third]).1 ≠ none ∧
      (select a b [first, second, third]).2 ≤ 3 := by
  refine ⟨?_, selection_cost_le a b _⟩
  rcases one_of_three_distinct_admissible a b first second third nondegenerate
    firstSecond firstThird secondThird with firstGood | secondGood | thirdGood
  · exact selection_complete a b first _ (by simp) firstGood
  · exact selection_complete a b second _ (by simp) secondGood
  · exact selection_complete a b third _ (by simp) thirdGood

variable {V : Type*} [AddCommGroup V] [Module F V]

def changedGenerator (a b parameter : F) (vector : V) : V := (a + b * parameter)⁻¹ • vector

omit [DecidableEq F] in
theorem reconstructs_vector (a b parameter : F) (vector : V)
    (coefficientNonzero : a + b * parameter ≠ 0) :
    a • changedGenerator a b parameter vector +
      b • (parameter • changedGenerator a b parameter vector) = vector := by
  calc
    _ = (a + b * parameter) • ((a + b * parameter)⁻¹ • vector) := by
      simp only [changedGenerator, add_smul, mul_smul]
    _ = vector := by rw [← mul_smul]; simp only [mul_inv_cancel₀ coefficientNonzero, one_smul]

omit [DecidableEq F] in
theorem changed_generator_nonzero (a b parameter : F) (vector : V)
    (coefficientNonzero : a + b * parameter ≠ 0) (vectorNonzero : vector ≠ 0) :
    changedGenerator a b parameter vector ≠ 0 := by
  intro zero
  have recovered := reconstructs_vector a b parameter vector coefficientNonzero
  rw [zero, smul_zero, smul_zero, smul_zero, zero_add] at recovered
  exact vectorNonzero recovered.symm

omit [DecidableEq F] in
theorem changed_generator_exact_order (a b parameter : F) (vector : V)
    (coefficientNonzero : a + b * parameter ≠ 0) :
    addOrderOf (changedGenerator a b parameter vector) = addOrderOf vector := by
  let equivalence := LinearEquiv.smulOfNeZero F V (a + b * parameter)⁻¹
    (inv_ne_zero coefficientNonzero)
  exact equivalence.toAddEquiv.addOrderOf_eq vector

end Cryptopals.FiniteAffineSelection
