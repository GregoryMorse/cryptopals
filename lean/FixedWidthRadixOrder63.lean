import PolynomialNormalization63
import Mathlib.Data.List.Lex

set_option autoImplicit false

/-! Fixed-width positional digits preserve numeric and lexicographic order.
This is the mathematical basis for the 32-hex-digit coefficient keys. -/
namespace Cryptopals.FixedWidthRadixOrder63

def code (base : Nat) : List Nat → Nat
  | [] => 0
  | digit :: rest => digit * base ^ rest.length + code base rest

def digits (base : Nat) : Nat → Nat → List Nat
  | 0, _ => []
  | width + 1, value => value / base ^ width :: digits base width (value % base ^ width)

theorem digits_length (base width value : Nat) : (digits base width value).length = width := by
  induction width generalizing value with
  | zero => rfl
  | succ width ih => simp only [digits, List.length_cons, ih]

theorem digits_bound (base width value : Nat) (basePositive : 0 < base) (bound : value < base ^ width) :
    ∀ digit ∈ digits base width value, digit < base := by
  induction width generalizing value with
  | zero => simp only [digits, List.not_mem_nil, false_implies, implies_true]
  | succ width ih =>
    intro digit member
    rcases List.mem_cons.mp member with same | later
    · subst digit
      apply (Nat.div_lt_iff_lt_mul (pow_pos basePositive width)).mpr
      simpa only [pow_succ, mul_comm] using bound
    · exact ih _ (Nat.mod_lt _ (pow_pos basePositive width)) digit later

theorem digits_code (base width value : Nat) (basePositive : 0 < base) (bound : value < base ^ width) :
    code base (digits base width value) = value := by
  induction width generalizing value with
  | zero => have zero : value = 0 := by simpa only [pow_zero, Nat.lt_one_iff] using bound
            exact zero.symm
  | succ width ih =>
    rw [digits, code, digits_length, ih _ (Nat.mod_lt _ (pow_pos basePositive width))]
    simpa only [mul_comm] using Nat.div_add_mod value (base ^ width)

theorem code_bound (base : Nat) (values : List Nat)
    (bounded : ∀ digit ∈ values, digit < base) : code base values < base ^ values.length := by
  induction values with
  | nil => simp only [code, List.length_nil, pow_zero, Nat.zero_lt_one]
  | cons head rest ih =>
    have headBound := bounded head List.mem_cons_self
    have tailBound := ih (fun digit member => bounded digit (List.mem_cons_of_mem _ member))
    have scaled := Nat.mul_le_mul_right (base ^ rest.length) (Nat.succ_le_of_lt headBound)
    simp only [code, List.length_cons, pow_succ]
    nlinarith

theorem block_lt_iff (left right tailLeft tailRight radix : Nat)
    (leftBound : tailLeft < radix) (rightBound : tailRight < radix) :
    left * radix + tailLeft < right * radix + tailRight ↔ left < right ∨ left = right ∧ tailLeft < tailRight := by
  constructor
  · intro inequality
    by_cases smaller : left < right
    · exact Or.inl smaller
    · right
      have same : left = right := by
        by_contra different
        have bigger : right + 1 ≤ left := by omega
        have scaled := Nat.mul_le_mul_right radix bigger
        nlinarith
      exact ⟨same, by simpa only [same, Nat.add_lt_add_iff_left] using inequality⟩
  · rintro (smaller | ⟨rfl, tailSmaller⟩)
    · have scaled := Nat.mul_le_mul_right radix (Nat.succ_le_of_lt smaller)
      nlinarith
    · omega

theorem code_lex_iff (base : Nat) (left right : List Nat)
    (sameLength : left.length = right.length)
    (leftBound : ∀ digit ∈ left, digit < base) (rightBound : ∀ digit ∈ right, digit < base) :
    code base left < code base right ↔ List.Lex (· < ·) left right := by
  induction left generalizing right with
  | nil =>
    have empty : right = [] := List.length_eq_zero_iff.mp sameLength.symm
    subst right
    simp only [code, Nat.lt_irrefl, List.not_lex_nil]
  | cons head rest ih =>
    cases right with
    | nil => simp only [List.length_cons, List.length_nil] at sameLength; omega
    | cons other tail =>
      have length : rest.length = tail.length := Nat.succ.inj sameLength
      have leftTail := fun digit member => leftBound digit (List.mem_cons_of_mem head member)
      have rightTail := fun digit member => rightBound digit (List.mem_cons_of_mem other member)
      rw [code, code, ← length, block_lt_iff _ _ _ _ _
        (code_bound base rest leftTail) (by simpa only [length] using code_bound base tail rightTail),
        List.cons_lex_cons_iff, ih tail length leftTail rightTail]

theorem code_append (base : Nat) (left right : List Nat) :
    code base (left ++ right) = code base left * base ^ right.length + code base right := by
  induction left with
  | nil => simp only [List.nil_append, code, Nat.zero_mul, Nat.zero_add]
  | cons head rest ih =>
    simp only [List.cons_append, code, List.length_append, pow_add, ih]
    ring

end Cryptopals.FixedWidthRadixOrder63
