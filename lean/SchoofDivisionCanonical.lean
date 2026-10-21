import SchoofDivisionSource

/-! Canonical array outputs of the complete manual recurrence. This turns
polynomial meaning into literal coefficient-array equality, so a proved
fast multiplication or a cache hit cannot change the returned bytes. -/
namespace Cryptopals.SchoofDivisionCanonical

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofDivisionSteps
open Cryptopals.SchoofDivisionSource

private theorem mul_canonical (p : Nat) (left right : List Int) :
    normalizeFieldArray p (multiplyIntegerLoopsSkip p left right) =
      multiplyIntegerLoopsSkip p left right := by
  rw [multiplyIntegerLoopsSkip_eq]
  exact normalizeFieldArray_multiplyIntegerLoops p left right

private theorem difference_canonical (p : Nat) (left right : List Int) :
    normalizeFieldArray p (sourceIntegerDifference p left right) =
      sourceIntegerDifference p left right := by
  change normalizeFieldArray p (normalizeFieldArray p _) = normalizeFieldArray p _
  exact normalizeFieldArray_idempotent p _

theorem base_canonical (p : Nat) (largeField : 3 < p) (a b : Int) (n : Nat) :
    normalizeFieldArray p (base p a b n).coefficient = (base p a b n).coefficient := by
  have one : (1 : Int) % (p : Int) = 1 :=
    Int.emod_eq_of_lt (by omega) (by exact_mod_cast (show 1 < p by omega))
  have two : (2 : Int) % (p : Int) = 2 :=
    Int.emod_eq_of_lt (by omega) (by exact_mod_cast (show 2 < p by omega))
  cases n with
  | zero => rfl
  | succ n => cases n with
    | zero => simp [base, normalizeFieldArray, reduceIntegerCoefficients, trimIntegerHighZeros, one]
    | succ n => cases n with
      | zero => simp [base, normalizeFieldArray, reduceIntegerCoefficients, trimIntegerHighZeros, two]
      | succ n => cases n with
        | zero => exact normalizeFieldArray_idempotent p _
        | succ n => cases n with
          | zero => exact mul_canonical p _ _
          | succ n => rfl

private theorem difference_returned_canonical (p : Nat) (left right answer : Tagged (List Int))
    (returned : sourceTaggedDifference p left right = some answer) :
    normalizeFieldArray p answer.coefficient = answer.coefficient := by
  unfold sourceTaggedDifference at returned
  split at returned
  · cases Option.some.inj returned
    exact difference_canonical p _ _
  · cases returned

theorem odd_step_canonical (p : Nat) (f : List Int) (upper middle lower high answer : Tagged (List Int))
    (returned : oddStep p f upper middle lower high = some answer) :
    normalizeFieldArray p answer.coefficient = answer.coefficient := by
  cases observed : oddDifference p f upper middle lower high with
  | none => simp [oddStep, observed] at returned
  | some candidate =>
    have same : candidate = answer := by
      by_cases parity : candidate.usesY
      · simp [oddStep, observed, parity] at returned
      · simpa [oddStep, observed, parity] using returned
    subst answer
    exact difference_returned_canonical p _ _ candidate observed

theorem even_step_canonical (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (middle upper left lower right answer : Tagged (List Int))
    (returned : evenStep p a b half middle upper left lower right = some answer) :
    normalizeFieldArray p answer.coefficient = answer.coefficient := by
  cases observed : evenNumerator p [b, a, 0, 1] middle upper left lower right with
  | none => simp [evenStep, observed] at returned
  | some numerator =>
    by_cases parity : numerator.usesY
    · simp [evenStep, observed, parity] at returned
    · simp only [evenStep, observed] at returned
      change (if numerator.usesY then none else
        if (sourceDivisionResult p [b, a, 0] numerator.coefficient 1 1 (by simp)).2 = [] then
          some ⟨multiplyIntegerLoopsSkip p
            (sourceDivisionResult p [b, a, 0] numerator.coefficient 1 1 (by simp)).1 [half], true⟩
        else none) = some answer at returned
      rw [ite_eq_right parity] at returned
      split at returned
      · cases Option.some.inj returned
        exact mul_canonical p _ _
      · cases returned

private def All {A : Type*} (post : A → Prop) (result : Option A) : Prop :=
  ∀ value, result = some value → post value

private theorem all_bind {A B : Type*} (first : Option A) (next : A → Option B) (post : B → Prop)
    (nextAll : ∀ value, All post (next value)) : All post (first.bind next) := by
  cases first with
  | none => intro value impossible; cases impossible
  | some value => exact nextAll value

theorem psiFuel_canonical (p : Nat) [Fact (Nat.Prime p)] (largeField : 3 < p)
    (a b half : Int) (fuel n : Nat) (answer : Tagged (List Int))
    (returned : psiFuel p a b half fuel n = some answer) :
    normalizeFieldArray p answer.coefficient = answer.coefficient := by
  have all : All (fun value : Tagged (List Int) => normalizeFieldArray p value.coefficient = value.coefficient)
      (psiFuel p a b half fuel n) := by
    cases fuel with
    | zero => intro value impossible; cases impossible
    | succ fuel =>
      rw [psiFuel]
      split
      · intro value observed
        cases Option.some.inj observed
        exact base_canonical p largeField a b n
      · split
        · apply all_bind; intro upper
          apply all_bind; intro middle
          apply all_bind; intro lower
          apply all_bind; intro high value observed
          exact odd_step_canonical p _ upper middle lower high value observed
        · apply all_bind; intro upper
          apply all_bind; intro middle
          apply all_bind; intro left
          apply all_bind; intro lower
          apply all_bind; intro right value observed
          exact even_step_canonical p a b half middle upper left lower right value observed
  exact all answer returned

theorem divisionPolynomial_canonical (p : Nat) [Fact (Nat.Prime p)] (largeField : 3 < p)
    (a b : Int) (n : Nat) (positive : 0 < n) (odd : n % 2 = 1) (coefficients : List Int)
    (returned : divisionPolynomial p a b n = some coefficients) :
    normalizeFieldArray p coefficients = coefficients := by
  have notSmall : ¬ p ≤ 3 := by omega
  have nonzero : n ≠ 0 := Nat.ne_of_gt positive
  cases inverse : manualInverseInt p 2 with
  | none => simp [divisionPolynomial, notSmall, nonzero, odd, inverse] at returned
  | some half =>
    cases computed : psiFuel p (a % (p : Int)) (b % (p : Int)) half (n + 1) n with
    | none => simp [divisionPolynomial, notSmall, nonzero, odd, inverse, computed] at returned
    | some answer =>
      by_cases parity : answer.usesY
      · simp [divisionPolynomial, notSmall, nonzero, odd, inverse, computed, parity] at returned
      · have same : answer.coefficient = coefficients := by
          simpa [divisionPolynomial, notSmall, nonzero, odd, inverse, computed, parity] using returned
        rw [← same]
        exact psiFuel_canonical p largeField _ _ half (n + 1) n answer computed

/-- Any canonical reference with the independently proved classical
meaning equals the computed manual route coefficient for coefficient. -/
theorem divisionPolynomial_reference_eq (p : Nat) [Fact (Nat.Prime p)]
    (largeField : 3 < p) (a b : Int) (n : Nat) (positive : 0 < n) (odd : n % 2 = 1)
    (coefficients reference : List Int) (returned : divisionPolynomial p a b n = some coefficients)
    (referenceCanonical : normalizeFieldArray p reference = reference)
    (referenceMeaning : fromCoefficients (castCoefficients p reference) =
      (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int)) :
    coefficients = reference := by
  have meaning := divisionPolynomial_returned_meaning p a b n largeField positive odd coefficients returned
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p coefficients reference
    (meaning.trans referenceMeaning.symm)
  rwa [divisionPolynomial_canonical p largeField a b n positive odd coefficients returned,
    referenceCanonical] at arrays

end Cryptopals.SchoofDivisionCanonical
