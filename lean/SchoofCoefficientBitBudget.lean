import SchoofSchoolbookWork

set_option autoImplicit false

/-! A constant-free schoolbook arithmetic-core budget in input lengths
and coefficient bit bounds. This is the first cost component of Schoof,
not a complete point-counter or prime-density complexity theorem. -/
namespace Cryptopals.SchoofCoefficientBitBudget

open IntegerCoefficientMass SchoofSchoolbookBounds SchoofSchoolbookWork

theorem multiply_strict_bounds (left right leftBits rightBits : Nat)
    (leftBound : left < 2 ^ leftBits) (rightBound : right < 2 ^ rightBits) :
    left * right < 2 ^ (leftBits + rightBits) := by
  rw [pow_add]
  exact (Nat.mul_le_mul_left left rightBound.le).trans_lt
    (Nat.mul_lt_mul_of_pos_right leftBound (by positivity))

theorem mass_binary (values : List Int) (bits : Nat)
    (bounded : ∀ value ∈ values, value.natAbs < 2 ^ bits) :
    mass values < 2 ^ (values.length.size + bits) := by
  have total := mass_of_uniform_bound values (2 ^ bits) (fun value member => (bounded value member).le)
  rw [pow_add]
  exact total.trans_lt (Nat.mul_lt_mul_of_pos_right (Nat.lt_size_self values.length) (by positivity))

theorem input_bits_from_mass (left right : List Int) (leftBits rightBits : Nat)
    (leftBound : mass left < 2 ^ leftBits) (rightBound : mass right < 2 ^ rightBits) :
    inputBits left right ≤ leftBits + rightBits + 1 := by
  have product := Nat.mul_le_mul
    (show mass left + 1 ≤ 2 ^ leftBits by omega)
    (show mass right + 1 ≤ 2 ^ rightBits by omega)
  have factor : mass left + mass right + mass left * mass right + 1 =
      (mass left + 1) * (mass right + 1) := by ring
  have larger : 2 ^ (leftBits + rightBits) < 2 ^ (leftBits + rightBits + 1) :=
    Nat.pow_lt_pow_right (by decide) (by omega)
  unfold inputBits
  apply Nat.size_le.mpr
  rw [factor]
  rw [← pow_add] at product
  exact product.trans_lt larger

def coefficientBits (leftLength rightLength leftBits rightBits : Nat) : Nat :=
  leftLength.size + rightLength.size + leftBits + rightBits + 1

theorem input_bits_bound (left right : List Int) (leftBits rightBits : Nat)
    (leftBound : ∀ value ∈ left, value.natAbs < 2 ^ leftBits)
    (rightBound : ∀ value ∈ right, value.natAbs < 2 ^ rightBits) :
    inputBits left right ≤ coefficientBits left.length right.length leftBits rightBits := by
  have bound := input_bits_from_mass left right _ _ (mass_binary left leftBits leftBound)
    (mass_binary right rightBits rightBound)
  unfold coefficientBits
  omega

theorem convolution_coefficient_bits (left right : List Int) (leftBits rightBits : Nat)
    (leftBound : ∀ value ∈ left, value.natAbs < 2 ^ leftBits)
    (rightBound : ∀ value ∈ right, value.natAbs < 2 ^ rightBits)
    (value : Int) (member : value ∈ convolution left right) :
    value.natAbs.size ≤ coefficientBits left.length right.length leftBits rightBits := by
  have total := (convolution_mass left right).trans_lt
    (multiply_strict_bounds _ _ _ _ (mass_binary left leftBits leftBound) (mass_binary right rightBits rightBound))
  have within := coefficient_binary_bound (convolution left right) _ total value member
  unfold coefficientBits
  omega

theorem partial_coefficient_bits (before after right : List Int) (lead : Int) (count leftBits rightBits : Nat)
    (fits : before.length + 1 + right.length ≤ (List.replicate
      ((before ++ lead :: after).length + right.length - 1) (0 : Int)).length + 1)
    (leftBound : ∀ value ∈ before ++ lead :: after, value.natAbs < 2 ^ leftBits)
    (rightBound : ∀ value ∈ right, value.natAbs < 2 ^ rightBits)
    (value : Int) (member : value ∈ rowState (List.replicate
      ((before ++ lead :: after).length + right.length - 1) (0 : Int)) before right lead count fits) :
    value.natAbs.size ≤ coefficientBits (before ++ lead :: after).length right.length leftBits rightBits := by
  have partialBound := partial_within_full (List.replicate
    ((before ++ lead :: after).length + right.length - 1) (0 : Int)) before after right lead count fits
  rw [mass_replicate_zero, Nat.zero_add] at partialBound
  have binary := multiply_strict_bounds _ _ _ _
    (mass_binary (before ++ lead :: after) leftBits leftBound) (mass_binary right rightBits rightBound)
  have sized := coefficient_binary_bound _ _ (partialBound.trans_lt binary) value member
  unfold coefficientBits
  omega

theorem update_budget_mono (small large : Nat) (within : small ≤ large) :
    updateBudget small ≤ updateBudget large := by
  have squared := Nat.pow_le_pow_left (show 2 * small + 1 ≤ 2 * large + 1 by omega) 2
  unfold updateBudget
  omega

def budget (leftLength rightLength leftBits rightBits primeBits : Nat) : Nat :=
  let bits := coefficientBits leftLength rightLength leftBits rightBits
  leftLength * (rightLength * (2 * (2 * bits + 1) ^ 2 + 5) + 4) +
    (leftLength + rightLength) * ((bits + primeBits + 1) ^ 2 + 2) + 2

theorem complete_schoolbook_budget (skip : Bool) (p : Nat) (left right : List Int) (leftBits rightBits : Nat)
    (leftBound : ∀ value ∈ left, value.natAbs < 2 ^ leftBits)
    (rightBound : ∀ value ∈ right, value.natAbs < 2 ^ rightBits) :
    normalizedCost skip p left right ≤ budget left.length right.length leftBits rightBits p.size := by
  have actual := normalized_cost_bound skip p left right
  have bits := input_bits_bound left right leftBits rightBits leftBound rightBound
  have update := update_budget_mono _ _ bits
  have loopBound := Nat.mul_le_mul_left left.length
    (Nat.add_le_add_right (Nat.mul_le_mul_left right.length update) 4)
  have normalize := Nat.pow_le_pow_left
    (show inputBits left right + p.size + 1 ≤ coefficientBits left.length right.length leftBits rightBits + p.size + 1 by omega) 2
  have normalizeBound := Nat.mul_le_mul_left (left.length + right.length) (Nat.add_le_add_right normalize 2)
  unfold normalizedBudget convolutionBudget at actual
  unfold budget updateBudget at *
  dsimp only
  omega

theorem canonical_field_budget (skip : Bool) (p : Nat) (left right : List Int)
    (leftCanonical : ∀ value ∈ left, 0 ≤ value ∧ value < p)
    (rightCanonical : ∀ value ∈ right, 0 ≤ value ∧ value < p) :
    normalizedCost skip p left right ≤ budget left.length right.length p.size p.size p.size := by
  have bounded (values : List Int) (valid : ∀ value ∈ values, 0 ≤ value ∧ value < p) :
      ∀ value ∈ values, value.natAbs < 2 ^ p.size := by
    intro value member
    obtain ⟨nonnegative, below⟩ := valid value member
    have same : (value.natAbs : Int) = value := by rw [Int.natCast_natAbs, abs_of_nonneg nonnegative]
    have small : value.natAbs < p := by omega
    exact small.trans (Nat.lt_size_self p)
  exact complete_schoolbook_budget skip p left right p.size p.size
    (bounded left leftCanonical) (bounded right rightCanonical)

end Cryptopals.SchoofCoefficientBitBudget
