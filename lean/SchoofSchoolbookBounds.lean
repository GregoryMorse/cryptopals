import IntegerCoefficientMass

set_option autoImplicit false

/-! Bounds for the actual signed integer multiply/add array updates.
Every rowState row and completed-row prefix is covered before reduction. -/
namespace Cryptopals.SchoofSchoolbookBounds

open SchoofIntBridge IntegerCoefficientMass

theorem update_mass (values : List Int) (index : Nat) (delta : Int)
    (within : index < values.length) :
    mass (addIntegerCoefficient values index delta within) ≤ mass values + delta.natAbs := by
  induction values generalizing index with
  | nil => simp only [List.length_nil] at within; omega
  | cons head tail ih =>
      cases index with
      | zero =>
          simp only [addIntegerCoefficient, List.get_eq_getElem, List.getElem_cons_zero,
            List.set_cons_zero, mass]
          have triangle := Int.natAbs_add_le head delta
          omega
      | succ index =>
          have next : index < tail.length := by simpa only [List.length_cons, Nat.succ_lt_succ_iff] using within
          have later := ih index next
          simpa only [addIntegerCoefficient, List.get_eq_getElem, List.getElem_cons_succ,
            List.set_cons_succ, mass, Nat.add_assoc] using Nat.add_le_add_left later head.natAbs

theorem row_mass (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) :
    mass (accumulateIntegerRow values coefficients start lead fits) ≤
      mass values + lead.natAbs * mass coefficients := by
  induction coefficients generalizing values start with
  | nil => simp only [accumulateIntegerRow, mass, Nat.mul_zero, Nat.add_zero, le_refl]
  | cons coefficient rest ih =>
      have within : start < values.length := by simp only [List.length_cons] at fits; omega
      let updated := addIntegerCoefficient values start (lead * coefficient) within
      have remaining : start + 1 + rest.length ≤ updated.length := by
        simp only [updated, addIntegerCoefficient, List.length_set]
        simp only [List.length_cons] at fits
        omega
      change mass (accumulateIntegerRow updated rest (start + 1) lead remaining) ≤ _
      have later := ih updated (start + 1) remaining
      have current := update_mass values start (lead * coefficient) within
      simp only [Int.natAbs_mul] at current
      simp only [mass, Nat.mul_add]
      dsimp only [updated] at later ⊢
      omega

theorem rows_mass (values left right : List Int) (start : Nat)
    (fits : start + left.length + right.length ≤ values.length + 1) :
    mass (accumulateIntegerRows values left right start fits) ≤
      mass values + mass left * mass right := by
  induction left generalizing values start with
  | nil => simp only [accumulateIntegerRows, mass, Nat.zero_mul, Nat.add_zero, le_refl]
  | cons coefficient rest ih =>
      have rowFits : start + right.length ≤ values.length := by simp only [List.length_cons] at fits; omega
      let updated := accumulateIntegerRow values right start coefficient rowFits
      have remaining : start + 1 + rest.length + right.length ≤ updated.length + 1 := by
        rw [accumulateIntegerRow_length]
        simp only [List.length_cons] at fits
        omega
      change mass (accumulateIntegerRows updated rest right (start + 1) remaining) ≤ _
      have later := ih updated (start + 1) remaining
      have current := row_mass values right start coefficient rowFits
      simp only [mass, Nat.add_mul]
      dsimp only [updated] at later ⊢
      omega

theorem skipped_rows_mass (values left right : List Int) (start : Nat)
    (fits : start + left.length + right.length ≤ values.length + 1) :
    mass (accumulateIntegerRowsSkip values left right start fits) ≤
      mass values + mass left * mass right := by
  rw [accumulateIntegerRowsSkip_eq]
  exact rows_mass values left right start fits

theorem row_prefix_mass (values coefficients : List Int) (start count : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) :
    mass (accumulateIntegerRow values (coefficients.take count) start lead
      (by simpa only [List.length_take] using
        (show start + min count coefficients.length ≤ values.length by omega))) ≤
      mass values + lead.natAbs * mass coefficients := by
  have bound := row_mass values (coefficients.take count) start lead (by
    simp only [List.length_take]; omega)
  exact bound.trans (Nat.add_le_add_left (Nat.mul_le_mul_left _ (mass_take coefficients count)) _)

theorem rows_prefix_mass (values left right : List Int) (start count : Nat)
    (fits : start + left.length + right.length ≤ values.length + 1) :
    mass (accumulateIntegerRows values (left.take count) right start
      (by simp only [List.length_take]; omega)) ≤ mass values + mass left * mass right := by
  have bound := rows_mass values (left.take count) right start (by
    simp only [List.length_take]; omega)
  exact bound.trans (Nat.add_le_add_left (Nat.mul_le_mul_right _ (mass_take left count)) _)

def rowState (values before right : List Int) (lead : Int) (count : Nat)
    (fits : before.length + 1 + right.length ≤ values.length + 1) : List Int :=
  let prior := accumulateIntegerRows values before right 0 (by omega)
  accumulateIntegerRow prior (right.take count) before.length lead (by
    rw [accumulateIntegerRows_length]
    simp only [List.length_take]
    omega)

theorem partial_mass (values before right : List Int) (lead : Int) (count : Nat)
    (fits : before.length + 1 + right.length ≤ values.length + 1) :
    mass (rowState values before right lead count fits) ≤
      mass values + (mass before + lead.natAbs) * mass right := by
  have prior := rows_mass values before right 0 (by omega)
  have next := row_prefix_mass (accumulateIntegerRows values before right 0 (by omega))
    right before.length count lead (by rw [accumulateIntegerRows_length]; omega)
  dsimp only [rowState]
  rw [Nat.add_mul]
  omega

theorem partial_within_full (values before after right : List Int) (lead : Int) (count : Nat)
    (fits : before.length + 1 + right.length ≤ values.length + 1) :
    mass (rowState values before right lead count fits) ≤
      mass values + mass (before ++ lead :: after) * mass right := by
  have bound := partial_mass values before right lead count fits
  have beforeBound : mass before + lead.natAbs ≤ mass (before ++ lead :: after) := by
    rw [mass_append, mass]
    omega
  exact bound.trans (Nat.add_le_add_left (Nat.mul_le_mul_right _ beforeBound) _)

def convolution : List Int → List Int → List Int
  | [], _ => []
  | _, [] => []
  | first :: rest, second :: others =>
      accumulateIntegerRows (List.replicate (rest.length + others.length + 1) 0)
        (first :: rest) (second :: others) 0 (by simp only [List.length_replicate, List.length_cons]; omega)

theorem convolution_mass (left right : List Int) :
    mass (convolution left right) ≤ mass left * mass right := by
  cases left with
  | nil => simp only [convolution, mass, Nat.zero_mul, le_refl]
  | cons first rest =>
      cases right with
      | nil => simp only [convolution, mass_nil, Nat.mul_zero, le_refl]
      | cons second others =>
          simpa only [convolution, mass_replicate_zero, Nat.zero_add] using
            rows_mass (List.replicate (rest.length + others.length + 1) 0)
              (first :: rest) (second :: others) 0 (by simp only [List.length_replicate, List.length_cons]; omega)

theorem convolution_length (left right : List Int) :
    (convolution left right).length = if left = [] ∨ right = [] then 0 else left.length + right.length - 1 := by
  cases left <;> cases right <;>
    simp only [convolution, List.length_nil, List.length_cons, List.cons_ne_nil,
      true_or, or_true, false_or, ↓reduceIte, accumulateIntegerRows_length, List.length_replicate]
  omega

theorem source_normalization (p : Nat) (left right : List Int) :
    normalizeFieldArray p (convolution left right) = multiplyIntegerLoops p left right := by
  cases left with
  | nil => rfl
  | cons first rest =>
      cases right with
      | nil => rfl
      | cons second others =>
          have same : (first :: rest).length + (second :: others).length - 1 =
              rest.length + others.length + 1 := by simp only [List.length_cons]; omega
          simp only [convolution, multiplyIntegerLoops, normalizeFieldArray, same]

theorem uniform_convolution_mass (left right : List Int) (leftHeight rightHeight : Nat)
    (leftBound : ∀ value ∈ left, value.natAbs ≤ leftHeight)
    (rightBound : ∀ value ∈ right, value.natAbs ≤ rightHeight) :
    mass (convolution left right) ≤ left.length * right.length * leftHeight * rightHeight := by
  have bound := (convolution_mass left right).trans
    (Nat.mul_le_mul (mass_of_uniform_bound left leftHeight leftBound)
      (mass_of_uniform_bound right rightHeight rightBound))
  nlinarith

end Cryptopals.SchoofSchoolbookBounds
