import SchoofKaratsubaEnvelope

set_option autoImplicit false

/-! Every actual recursive call inherits the root input-mass and length
bounds. Returned arrays, raw products and all recombination prefixes are
bounded uniformly by one computed root envelope. -/
namespace Cryptopals.SchoofKaratsubaReachable

open IntegerCoefficientMass SchoofTorsionRing SchoofKaratsubaSource
open SchoofKaratsubaShape SchoofKaratsubaEnvelope SchoofSignedArrayWrites

inductive Reached (rootLeft rootRight : List Int) : List Int → List Int → Prop
  | initial : Reached rootLeft rootRight rootLeft rootRight
  | low {left right} : Reached rootLeft rootRight left right → Balanced left.length right.length →
      Reached rootLeft rootRight (left.take (split left.length right.length)) (right.take (split left.length right.length))
  | high {left right} : Reached rootLeft rootRight left right → Balanced left.length right.length →
      Reached rootLeft rootRight (left.drop (split left.length right.length)) (right.drop (split left.length right.length))
  | sum {left right} : Reached rootLeft rootRight left right → Balanced left.length right.length →
      Reached rootLeft rootRight
        (addCoefficientLists (left.take (split left.length right.length)) (left.drop (split left.length right.length)))
        (addCoefficientLists (right.take (split left.length right.length)) (right.drop (split left.length right.length)))

theorem reached_mass (rootLeft rootRight left right : List Int) (reached : Reached rootLeft rootRight left right) :
    mass left ≤ mass rootLeft ∧ mass right ≤ mass rootRight := by
  induction reached with
  | initial => exact ⟨Nat.le_refl _,Nat.le_refl _⟩
  | low previous balanced ih => exact ⟨(mass_take _ _).trans ih.1,(mass_take _ _).trans ih.2⟩
  | high previous balanced ih => exact ⟨(mass_drop _ _).trans ih.1,(mass_drop _ _).trans ih.2⟩
  | sum previous balanced ih => exact ⟨(mass_halves _ _).trans ih.1,(mass_halves _ _).trans ih.2⟩

theorem reached_length (rootLeft rootRight left right : List Int) (reached : Reached rootLeft rootRight left right) :
    max left.length right.length ≤ max rootLeft.length rootRight.length := by
  induction reached with
  | initial => exact Nat.le_refl _
  | low previous balanced ih => exact (child_lengths _ _ balanced).1.trans ((child_lengths_decrease _ _ balanced).2.le.trans ih)
  | high previous balanced ih => exact (child_lengths _ _ balanced).2.1.trans ((child_lengths_decrease _ _ balanced).2.le.trans ih)
  | sum previous balanced ih => exact (child_lengths _ _ balanced).2.2.trans ((child_lengths_decrease _ _ balanced).2.le.trans ih)

theorem reached_result_mass (rootLeft rootRight left right : List Int) (depth : Nat)
    (reached : Reached rootLeft rootRight left right) (within : max rootLeft.length rootRight.length ≤ 2 ^ depth) :
    mass (run left right) ≤ 5 ^ depth * (mass rootLeft * mass rootRight) := by
  have output := run_mass depth left right ((reached_length _ _ _ _ reached).trans within)
  have inputs := reached_mass _ _ _ _ reached
  exact output.trans (Nat.mul_le_mul_left _ (Nat.mul_le_mul inputs.1 inputs.2))

theorem reached_product_height (rootLeft rootRight left right : List Int) (depth : Nat)
    (reached : Reached rootLeft rootRight left right) (a b : Int) (ha : a ∈ left) (hb : b ∈ right) :
    (a*b).natAbs < height depth rootLeft rootRight := by
  have inputs := reached_mass _ _ _ _ reached
  have first := (coefficient_bound left a ha).trans inputs.1
  have second := (coefficient_bound right b hb).trans inputs.2
  rw [Int.natAbs_mul]
  exact (Nat.mul_le_mul first second).trans_lt (input_height depth rootLeft rootRight).2.2

theorem root_factor_height (depth : Nat) (rootLeft rootRight : List Int) :
    5 * (5 ^ depth * (mass rootLeft * mass rootRight)) < height depth rootLeft rootRight := by
  have product : mass rootLeft * mass rootRight < (mass rootLeft + 1) * (mass rootRight + 1) := by nlinarith
  have multiplied := Nat.mul_lt_mul_of_pos_left product (show 0 < 5 ^ (depth+1) by positivity)
  simpa only [height,pow_succ,Nat.mul_assoc,Nat.mul_left_comm,Nat.mul_comm] using multiplied

theorem reached_prefixes (rootLeft rootRight left right : List Int) (depth count : Nat)
    (reached : Reached rootLeft rootRight left right) (balanced : Balanced left.length right.length)
    (within : max rootLeft.length rootRight.length ≤ 2 ^ depth) :
    let offset := split left.length right.length
    let low := run (left.take offset) (right.take offset)
    let high := run (left.drop offset) (right.drop offset)
    let sum := run (addCoefficientLists (left.take offset) (left.drop offset))
      (addCoefficientLists (right.take offset) (right.drop offset))
    let width := span left.length right.length
    mass (writeRow sum (low.take count) 0 (-1)) < height depth rootLeft rootRight ∧
    mass (writeRow (writeRow sum low 0 (-1)) (high.take count) 0 (-1)) < height depth rootLeft rootRight ∧
    mass (writeRow (List.replicate width 0) (low.take count) 0 1) < height depth rootLeft rootRight ∧
    mass (writeRow (writeRow (List.replicate width 0) low 0 1) ((middle low sum high).take count) offset 1) < height depth rootLeft rootRight ∧
    mass (writeRow (writeRow (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset 1)
      (high.take count) (2 * offset) 1) < height depth rootLeft rootRight := by
  have low := reached_result_mass _ _ _ _ depth (.low reached balanced) within
  have high := reached_result_mass _ _ _ _ depth (.high reached balanced) within
  have sum := reached_result_mass _ _ _ _ depth (.sum reached balanced) within
  have prefixes := combine_prefixes _ _ _ _ _ (node_fits left right balanced) count
  have strict := root_factor_height depth rootLeft rootRight
  dsimp only
  omega

end Cryptopals.SchoofKaratsubaReachable
