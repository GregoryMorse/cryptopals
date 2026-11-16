import P256ScalarHorner

set_option autoImplicit false

/-! Complete source-derived signed words. Leading zeros are retained until
the visible-word projection, never replaced by a guessed scalar bit width.
The carry expansion below establishes joint compatibility of all windows. -/
namespace Cryptopals.P256SignedSequence

def digits (shifted : Nat) : Nat → List Int
  | 0 => []
  | count + 1 => P256ScalarHorner.digit shifted count :: digits shifted count

def evaluate : Int → List Int → Int
  | accumulator, [] => accumulator
  | accumulator, digit :: rest => evaluate (32 * accumulator + digit) rest

def Bounded (word : List Int) : Prop :=
  ∀ digit ∈ word, -16 ≤ digit ∧ digit ≤ 16

def trimLeading : List Int → List Int
  | [] => []
  | digit :: rest => if digit = 0 then trimLeading rest else digit :: rest

def visible (scalar : Nat) : List Int := trimLeading (digits (2 * scalar) 52)

def carryDigits : Nat → Nat → Nat → List Int
  | _, _, 0 => []
  | scalar, previous, count + 1 =>
      carryDigits (scalar / 32) (P256Booth.carry (scalar % 32)) count ++
        [P256Booth.signedWindow (2 * (scalar % 32) + previous)]

theorem digits_length (shifted count : Nat) : (digits shifted count).length = count := by
  induction count with
  | zero => rfl
  | succ count ih => simp only [digits, List.length_cons, ih]

theorem digits_bounded (shifted count : Nat) : Bounded (digits shifted count) := by
  induction count with
  | zero => simp [Bounded, digits]
  | succ count ih =>
      intro digit member
      rcases List.mem_cons.mp member with same | later
      · subst digit
        exact P256Booth.signedWindow_range _ (Nat.mod_lt _ (by decide))
      · exact ih digit later

theorem evaluate_digits (shifted count : Nat) (accumulator : Int) :
    evaluate accumulator (digits shifted count) = P256ScalarHorner.horner shifted count accumulator := by
  induction count generalizing accumulator with
  | zero => rfl
  | succ count ih => simp only [digits, evaluate, P256ScalarHorner.horner, ih]

theorem digits_divide (shifted count : Nat) :
    digits shifted (count + 1) =
      digits (shifted / 32) count ++ [P256ScalarHorner.digit shifted 0] := by
  induction count with
  | zero => rfl
  | succ count ih =>
      change P256ScalarHorner.digit shifted (count + 1) :: digits shifted (count + 1) =
        (P256ScalarHorner.digit (shifted / 32) count :: digits (shifted / 32) count) ++
          [P256ScalarHorner.digit shifted 0]
      rw [ih]
      simp only [List.cons_append, P256ScalarHorner.divided_digit]

theorem digits_carry_compatible (scalar previous count : Nat) (bit : previous ≤ 1) :
    digits (2 * scalar + previous) count = carryDigits scalar previous count := by
  induction count generalizing scalar previous with
  | zero => rfl
  | succ count ih =>
      obtain ⟨low, next⟩ := P256Booth.shifted_window_split scalar previous bit
      rw [digits_divide, P256ScalarHorner.digit_zero, low, next,
        ih (scalar / 32) (P256Booth.carry (scalar % 32)) (P256Booth.carry_le_one _)]
      rfl

theorem evaluate_append (accumulator : Int) (left right : List Int) :
    evaluate accumulator (left ++ right) = evaluate (evaluate accumulator left) right := by
  induction left generalizing accumulator with
  | nil => rfl
  | cons digit rest ih => simp only [List.cons_append, evaluate, ih]

theorem trim_preserves_value (word : List Int) : evaluate 0 (trimLeading word) = evaluate 0 word := by
  induction word with
  | nil => rfl
  | cons digit rest ih =>
      by_cases zero : digit = 0
      · simpa only [trimLeading, zero, ↓reduceIte, evaluate, mul_zero, zero_add] using ih
      · simp only [trimLeading, zero, ↓reduceIte]

theorem trim_member (word : List Int) (digit : Int) (member : digit ∈ trimLeading word) : digit ∈ word := by
  induction word with
  | nil => exact member
  | cons first rest ih =>
      by_cases zero : first = 0
      · have later : digit ∈ trimLeading rest := by simpa only [trimLeading, zero, ↓reduceIte] using member
        exact List.mem_cons_of_mem first (ih later)
      · simpa only [trimLeading, zero, ↓reduceIte] using member

theorem trim_bounded (word : List Int) (bounded : Bounded word) : Bounded (trimLeading word) := by
  intro digit member
  exact bounded digit (trim_member word digit member)

theorem trim_length_le (word : List Int) : (trimLeading word).length ≤ word.length := by
  induction word with
  | nil => rfl
  | cons digit rest ih =>
      by_cases zero : digit = 0
      · simp only [trimLeading, zero, ↓reduceIte, List.length_cons]
        omega
      · simp only [trimLeading, zero, ↓reduceIte]
        exact le_refl _

theorem trim_first_nonzero (word : List Int) (digit : Int) (rest : List Int)
    (head : trimLeading word = digit :: rest) : digit ≠ 0 := by
  induction word with
  | nil => simp [trimLeading] at head
  | cons first tail ih =>
      by_cases zero : first = 0
      · exact ih (by simpa only [trimLeading, zero, ↓reduceIte] using head)
      · have same : first = digit := (List.cons.inj (by simpa only [trimLeading, zero, ↓reduceIte] using head)).1
        exact same ▸ zero

theorem bounded_tail (digit : Int) (rest : List Int) (bounded : Bounded (digit :: rest)) : Bounded rest := by
  intro value member
  exact bounded value (List.mem_cons_of_mem digit member)

theorem bounded_head (digit : Int) (rest : List Int) (bounded : Bounded (digit :: rest)) :
    -16 ≤ digit ∧ digit ≤ 16 := bounded digit (by simp)

theorem positive_evaluate (word : List Int) (bounded : Bounded word) (accumulator : Int)
    (positive : 1 ≤ accumulator) : accumulator ≤ evaluate accumulator word := by
  induction word generalizing accumulator with
  | nil => exact le_refl _
  | cons digit rest ih =>
      have lower := (bounded_head digit rest bounded).1
      have nextPositive : 1 ≤ 32 * accumulator + digit := by omega
      have nextBound : accumulator ≤ 32 * accumulator + digit := by omega
      exact nextBound.trans (ih (bounded_tail digit rest bounded) _ nextPositive)

theorem negative_evaluate (word : List Int) (bounded : Bounded word) (accumulator : Int)
    (negative : accumulator ≤ -1) : evaluate accumulator word ≤ accumulator := by
  induction word generalizing accumulator with
  | nil => exact le_refl _
  | cons digit rest ih =>
      have upper := (bounded_head digit rest bounded).2
      have nextNegative : 32 * accumulator + digit ≤ -1 := by omega
      have nextBound : 32 * accumulator + digit ≤ accumulator := by omega
      exact (ih (bounded_tail digit rest bounded) _ nextNegative).trans nextBound

theorem nonnegative_first_positive (digit : Int) (rest : List Int)
    (bounded : Bounded rest) (nonzero : digit ≠ 0) (total : 0 ≤ evaluate 0 (digit :: rest)) :
    1 ≤ digit := by
  by_contra notPositive
  have negative : digit ≤ -1 := by omega
  have bound := negative_evaluate rest bounded digit negative
  simp only [evaluate, mul_zero, zero_add] at total
  omega

theorem visible_value (scalar : Nat) (within : scalar < 2 ^ 256) :
    evaluate 0 (visible scalar) = (scalar : Int) := by
  rw [visible, trim_preserves_value, evaluate_digits, P256ScalarHorner.complete_horner scalar within]

theorem visible_length (scalar : Nat) : (visible scalar).length ≤ 52 := by
  exact (trim_length_le _).trans_eq (digits_length _ _)

theorem visible_bounded (scalar : Nat) : Bounded (visible scalar) :=
  trim_bounded _ (digits_bounded _ _)

theorem visible_first_positive (scalar : Nat) (within : scalar < 2 ^ 256)
    (digit : Int) (rest : List Int) (head : visible scalar = digit :: rest) :
    1 ≤ digit ∧ digit ≤ 16 := by
  have bounded : Bounded (digit :: rest) := head ▸ visible_bounded scalar
  refine ⟨nonnegative_first_positive digit rest (bounded_tail digit rest bounded)
    (trim_first_nonzero _ digit rest head) ?_, (bounded_head digit rest bounded).2⟩
  rw [← head, visible_value scalar within]
  exact Int.natCast_nonneg _

theorem visible_empty_iff (scalar : Nat) (within : scalar < 2 ^ 256) :
    visible scalar = [] ↔ scalar = 0 := by
  constructor
  · intro empty
    have value := visible_value scalar within
    rw [empty, evaluate] at value
    omega
  · intro zero
    subst scalar
    cases shape : visible 0 with
    | nil => rfl
    | cons digit rest =>
        have first := (visible_first_positive 0 (by decide) digit rest shape).1
        have bounded := bounded_tail digit rest (shape ▸ visible_bounded 0)
        have lower := positive_evaluate rest bounded digit first
        have value := visible_value 0 (by decide)
        rw [shape] at value
        simp only [evaluate, mul_zero, zero_add, Int.natCast_zero] at value
        omega

theorem step_positive (accumulator digit : Int) (previous : 1 ≤ accumulator)
    (lower : -16 ≤ digit) : 1 ≤ 32 * accumulator + digit := by omega

theorem next_prefix_le_value (accumulator digit : Int) (rest : List Int)
    (bounded : Bounded rest) (positive : 1 ≤ 32 * accumulator + digit) :
    32 * accumulator + digit ≤ evaluate accumulator (digit :: rest) :=
  positive_evaluate rest bounded _ positive

end Cryptopals.P256SignedSequence
