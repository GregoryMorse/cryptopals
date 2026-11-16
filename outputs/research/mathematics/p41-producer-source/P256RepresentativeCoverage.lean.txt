import P256SignedPathValue

set_option autoImplicit false

/-! Carry-aware minimum completions. The chosen boundary is a witness in
the theorem, not an input to the producer: execution must enumerate both
possibilities. This covers every canonical true prefix, including +16,
zero runs, an empty remaining suffix and arbitrary leading-zero padding. -/
namespace Cryptopals.P256RepresentativeCoverage

open P256SignedSequence P256SignedCompatibility P256SignedPathValue

def completion (head : List Int) (boundary : Nat) : Nat → List Int
  | 0 => head
  | count + 1 => head ++ (-16 * (boundary : Int) :: List.replicate count 0)

def minimumValue (prefixValue : Int) (boundary : Nat) : Nat → Int
  | 0 => prefixValue
  | count + 1 => prefixValue * (32 : Int) ^ (count + 1) - 16 * boundary * (32 : Int) ^ count

theorem completion_length (head : List Int) (boundary count : Nat) :
    (completion head boundary count).length = head.length + count := by
  cases count <;> simp [completion]

theorem evaluate_completion (head : List Int) (boundary count : Nat) :
    evaluate 0 (completion head boundary count) = minimumValue (evaluate 0 head) boundary count := by
  cases count with
  | zero => rfl
  | succ count =>
      rw [completion, evaluate_append, evaluate_affine]
      simp only [List.length_cons, List.length_replicate, evaluate, mul_zero, zero_add,
        minimumValue, evaluate_zero_padding]
      ring

theorem completion_path (head : List Int) (boundary count : Nat)
    (small : boundary ≤ 1) (before : Path 0 head boundary)
    (emptyBoundary : count = 0 → boundary = 0) : Path 0 (completion head boundary count) 0 := by
  cases count with
  | zero => simpa only [completion, emptyBoundary rfl] using before
  | succ count =>
      apply (path_append 0 head (-16 * (boundary : Int) :: List.replicate count 0) 0).2
      exact ⟨boundary, before, 0, minimum_edge boundary small, zero_padding_path count⟩

theorem completion_is_minimal (head tail : List Int) (boundary : Nat)
    (afterHead : Path boundary tail 0) :
    evaluate 0 (completion head boundary tail.length) ≤ evaluate 0 (head ++ tail) := by
  cases tail with
  | nil => simp only [List.length_nil, completion, List.append_nil]; exact le_rfl
  | cons digit rest =>
      have lower := (nonempty_path_value_range boundary digit rest afterHead).1
      rw [evaluate_completion, evaluate_append, evaluate_affine (digit :: rest) (evaluate 0 head)]
      simp only [List.length_cons, minimumValue]
      nlinarith

theorem take_completion (head : List Int) (boundary count : Nat) :
    (completion head boundary count).take head.length = head := by
  cases count <;> simp [completion]

theorem trim_completion_nonzero (first : Int) (head : List Int) (boundary count : Nat)
    (nonzero : first ≠ 0) :
    trimLeading (completion (first :: head) boundary count) = completion (first :: head) boundary count := by
  cases count <;> simp [completion, trimLeading, nonzero]

theorem trim_zero_prefix (count : Nat) (word : List Int) :
    trimLeading (List.replicate count 0 ++ word) = trimLeading word := by
  induction count with
  | zero => rfl
  | succ count ih => simp only [List.replicate_succ, List.cons_append, trimLeading, ↓reduceIte, ih]

theorem complete_path_realises_source_word (word : List Int) (lengthBound : word.length ≤ 52)
    (path : Path 0 word 0) (untrimmed : trimLeading word = word)
    (width : evaluate 0 word < (2 : Int) ^ 256) :
    visible (evaluate 0 word).toNat = word := by
  let key := (evaluate 0 word).toNat
  have nonnegative := zero_start_path_nonnegative word path
  have castKey : (key : Int) = evaluate 0 word := Int.toNat_of_nonneg nonnegative
  have keyWidth : key < 2 ^ 256 := by
    have bound : (key : Int) < (2 : Int) ^ 256 := by rw [castKey]; exact width
    exact_mod_cast bound
  let padded := List.replicate (52 - word.length) (0 : Int) ++ word
  have paddedLength : padded.length = 52 := by
    dsimp only [padded]
    simp only [List.length_append, List.length_replicate]
    omega
  have paddedPath : Path 0 padded 0 :=
    (path_append 0 _ word 0).2 ⟨0, zero_padding_path _, path⟩
  have paddedValue : evaluate 0 padded = (key : Int) := by
    dsimp only [padded]
    rw [evaluate_append, evaluate_zero_padding, mul_zero]
    exact castKey.symm
  have sourceValue : evaluate 0 (digits (2 * key) 52) = (key : Int) := by
    rw [evaluate_digits]
    exact P256ScalarHorner.complete_horner key keyWidth
  have same := equal_length_path_value_injective 0 0 padded (digits (2 * key) 52)
    (by rw [paddedLength, digits_length]) paddedPath (complete_source_path key keyWidth)
    (paddedValue.trans sourceValue.symm)
  change trimLeading (digits (2 * key) 52) = word
  rw [← same]
  exact (trim_zero_prefix _ word).trans untrimmed

structure Certificate (order scalar : Nat) (head tail : List Int) (boundary : Nat) : Prop where
  bit : boundary ≤ 1
  remaining : tail.length < 52
  nonnegative : 0 ≤ minimumValue (evaluate 0 head) boundary tail.length
  belowActual : minimumValue (evaluate 0 head) boundary tail.length ≤ (scalar : Int)
  canonical : (minimumValue (evaluate 0 head) boundary tail.length).toNat < order
  sourceWord : visible (minimumValue (evaluate 0 head) boundary tail.length).toNat = completion head boundary tail.length
  headEq : (visible (minimumValue (evaluate 0 head) boundary tail.length).toNat).take head.length = head

theorem every_true_prefix_minimum (order scalar : Nat) (canonical : scalar < order)
    (width : scalar < 2 ^ 256) (head tail : List Int) (nonempty : head ≠ [])
    (word : visible scalar = head ++ tail) : ∃ boundary, Certificate order scalar head tail boundary := by
  have path := visible_source_path scalar width
  rw [word] at path
  obtain ⟨boundary, before, afterHead⟩ := (path_append 0 head tail 0).1 path
  have small : boundary ≤ 1 := by
    cases tail with
    | nil => have same : boundary = 0 := afterHead; omega
    | cons digit rest =>
        obtain ⟨next, first, _⟩ := afterHead
        have bound := edge_incoming_bound boundary digit next first
        omega
  have emptyBoundary : tail.length = 0 → boundary = 0 := by
    intro empty
    have shape : tail = [] := List.length_eq_zero_iff.mp empty
    have emptyPath : Path boundary [] 0 := shape ▸ afterHead
    exact emptyPath
  have completePath := completion_path head boundary tail.length small before emptyBoundary
  have nonnegative : 0 ≤ minimumValue (evaluate 0 head) boundary tail.length := by
    rw [← evaluate_completion]
    exact zero_start_path_nonnegative _ completePath
  have whole : evaluate 0 (head ++ tail) = (scalar : Int) := by rw [← word]; exact visible_value scalar width
  have below : minimumValue (evaluate 0 head) boundary tail.length ≤ (scalar : Int) := by
    rw [← evaluate_completion]
    exact (completion_is_minimal head tail boundary afterHead).trans_eq whole
  have scalarBound : (scalar : Int) < (2 : Int) ^ 256 := by exact_mod_cast width
  have canonicalMinimum : (minimumValue (evaluate 0 head) boundary tail.length).toNat < order := by omega
  have totalLength : head.length + tail.length ≤ 52 := by
    simpa only [word, List.length_append] using visible_length scalar
  have headPositive : 0 < head.length := by
    have lengthNonzero : head.length ≠ 0 := fun empty => nonempty (List.length_eq_zero_iff.mp empty)
    omega
  have trimmed : trimLeading (completion head boundary tail.length) = completion head boundary tail.length := by
    cases head with
    | nil => exact False.elim (nonempty rfl)
    | cons first rest =>
        have shape : visible scalar = first :: (rest ++ tail) := by simpa only [List.cons_append] using word
        have positive := (visible_first_positive scalar width first (rest ++ tail) shape).1
        exact trim_completion_nonzero first rest boundary tail.length (by omega)
  have sourceWord := complete_path_realises_source_word (completion head boundary tail.length)
    (by rw [completion_length]; exact totalLength) completePath trimmed
    (by rw [evaluate_completion]; exact below.trans_lt scalarBound)
  rw [evaluate_completion] at sourceWord
  exact ⟨boundary, ⟨small, by omega, nonnegative, below, canonicalMinimum,
    sourceWord, by rw [sourceWord]; exact take_completion head boundary tail.length⟩⟩

end Cryptopals.P256RepresentativeCoverage
