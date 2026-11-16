import P256SignedCompatibility

set_option autoImplicit false

/-! Arithmetic of complete overlapping-window paths. Boundary bits are
retained in every interval; equal-length paths with the same endpoints
cannot give the same integer through different signed digit strings. -/
namespace Cryptopals.P256SignedPathValue

open P256SignedSequence P256SignedCompatibility

theorem edge_interval (incoming outgoing : Nat) (digit : Int)
    (present : edge incoming digit outgoing = true) :
    (outgoing : Int) - 16 * incoming ≤ digit ∧ digit ≤ 15 + outgoing - 16 * incoming := by
  obtain ⟨window, small, first, last, code⟩ := (edge_iff incoming digit outgoing).1 present
  rw [← code]
  unfold P256Booth.signedWindow
  split_ifs <;> omega

theorem edge_fixed_output_interval (incoming outgoing : Nat) (digit : Int)
    (present : edge incoming digit outgoing = true) :
    (outgoing : Int) - 16 ≤ digit ∧ digit ≤ 15 + outgoing := by
  have localBound := edge_interval incoming outgoing digit present
  have inputBound := edge_incoming_bound incoming digit outgoing present
  omega

theorem edge_recovers_input_bit (left right outgoing : Nat) (digit : Int)
    (first : edge left digit outgoing = true) (second : edge right digit outgoing = true) : left = right := by
  have leftRange := edge_interval left outgoing digit first
  have rightRange := edge_interval right outgoing digit second
  have leftBound := edge_incoming_bound left digit outgoing first
  have rightBound := edge_incoming_bound right digit outgoing second
  omega

theorem path_snoc (incoming outgoing : Nat) (word : List Int) (digit : Int) :
    Path incoming (word ++ [digit]) outgoing ↔
      ∃ boundary, Path incoming word boundary ∧ edge boundary digit outgoing = true := by
  rw [path_append]
  constructor
  · rintro ⟨boundary, before, afterBit, crossed, finish⟩
    exact ⟨boundary, before, finish ▸ crossed⟩
  · rintro ⟨boundary, before, crossed⟩
    exact ⟨boundary, before, outgoing, crossed, rfl⟩

theorem evaluate_snoc (word : List Int) (digit : Int) :
    evaluate 0 (word ++ [digit]) = 32 * evaluate 0 word + digit := by
  rw [evaluate_append]
  rfl

theorem equal_length_path_value_injective (incoming outgoing : Nat) (left right : List Int)
    (sameLength : left.length = right.length)
    (leftPath : Path incoming left outgoing) (rightPath : Path incoming right outgoing)
    (sameValue : evaluate 0 left = evaluate 0 right) : left = right := by
  induction left using List.reverseRecOn generalizing right outgoing with
  | nil =>
      have empty : right = [] := List.length_eq_zero_iff.mp (by simpa only [List.length_nil] using sameLength.symm)
      exact empty.symm
  | append_singleton before digit ih =>
      rcases List.eq_nil_or_concat' right with empty | ⟨other, last, shape⟩
      · rw [empty, List.length_append, List.length_singleton, List.length_nil] at sameLength
        omega
      · subst right
        obtain ⟨leftBit, leftBefore, leftEdge⟩ := (path_snoc incoming outgoing before digit).1 leftPath
        obtain ⟨rightBit, rightBefore, rightEdge⟩ := (path_snoc incoming outgoing other last).1 rightPath
        have leftRange := edge_fixed_output_interval leftBit outgoing digit leftEdge
        have rightRange := edge_fixed_output_interval rightBit outgoing last rightEdge
        rw [evaluate_snoc, evaluate_snoc] at sameValue
        have recovered : digit = last ∧ evaluate 0 before = evaluate 0 other := by omega
        have sameBit : leftBit = rightBit :=
          edge_recovers_input_bit leftBit rightBit outgoing digit leftEdge (recovered.1.symm ▸ rightEdge)
        have beforeEqual : before = other := by
          apply ih (outgoing := leftBit)
          · simp only [List.length_append, List.length_singleton] at sameLength
            omega
          · exact leftBefore
          · exact sameBit.symm ▸ rightBefore
          · exact recovered.2
        rw [beforeEqual, recovered.1]

theorem evaluate_affine (word : List Int) (accumulator : Int) :
    evaluate accumulator word = (32 : Int) ^ word.length * accumulator + evaluate 0 word := by
  induction word generalizing accumulator with
  | nil => simp only [evaluate, List.length_nil, pow_zero, one_mul, add_zero]
  | cons digit rest ih =>
      simp only [evaluate, List.length_cons, mul_zero, zero_add]
      rw [ih (32 * accumulator + digit), ih digit]
      rw [pow_succ]
      ring

theorem nonempty_path_value_range (incoming : Nat) (digit : Int) (rest : List Int)
    (path : Path incoming (digit :: rest) 0) :
    -16 * (incoming : Int) * (32 : Int) ^ rest.length ≤ evaluate 0 (digit :: rest) ∧
      evaluate 0 (digit :: rest) ≤ (16 - 16 * (incoming : Int)) * (32 : Int) ^ rest.length - 1 := by
  induction rest generalizing incoming digit with
  | nil =>
      obtain ⟨boundary, first, finish⟩ := path
      have zero : boundary = 0 := finish
      have interval := edge_interval incoming 0 digit (zero ▸ first)
      simp only [evaluate, mul_zero, zero_add, List.length_nil, pow_zero, mul_one]
      omega
  | cons next later ih =>
      obtain ⟨boundary, first, afterFirst⟩ := path
      have interval := edge_interval incoming boundary digit first
      have boundaryBound := edge_outgoing_bound incoming digit boundary first
      have tailRange := ih boundary next afterFirst
      have scale : (0 : Int) ≤ 32 * 32 ^ later.length := by positivity
      have firstLower := mul_le_mul_of_nonneg_left interval.1 scale
      have firstUpper := mul_le_mul_of_nonneg_left interval.2 scale
      have boundaryPositive : (0 : Int) ≤ (boundary : Int) * 32 ^ later.length := by positivity
      have boundarySmall : (boundary : Int) * (32 : Int) ^ later.length ≤ (32 : Int) ^ later.length := by
        have small : (boundary : Int) ≤ 1 := by exact_mod_cast (by omega : boundary ≤ 1)
        simpa only [one_mul] using mul_le_mul_of_nonneg_right small (by positivity : (0 : Int) ≤ 32 ^ later.length)
      have firstValue : evaluate 0 (digit :: next :: later) =
          (32 : Int) ^ (next :: later).length * digit + evaluate 0 (next :: later) := by
        calc
          _ = evaluate digit (next :: later) := by simp only [evaluate, mul_zero, zero_add]
          _ = _ := evaluate_affine (next :: later) digit
      rw [firstValue]
      simp only [List.length_cons, pow_succ] at firstLower firstUpper tailRange ⊢
      constructor <;> nlinarith

theorem zero_start_path_nonnegative (word : List Int) (path : Path 0 word 0) : 0 ≤ evaluate 0 word := by
  cases word with
  | nil => exact le_rfl
  | cons digit rest =>
      have lower := (nonempty_path_value_range 0 digit rest path).1
      simpa only [Nat.cast_zero, mul_zero, zero_mul] using lower

theorem zero_padding_path (count : Nat) : Path 0 (List.replicate count (0 : Int)) 0 := by
  induction count with
  | zero => rfl
  | succ count ih => exact ⟨0, by decide, ih⟩

theorem evaluate_zero_padding (count : Nat) (accumulator : Int) :
    evaluate accumulator (List.replicate count (0 : Int)) = (32 : Int) ^ count * accumulator := by
  induction count generalizing accumulator with
  | zero => simp only [List.replicate_zero, evaluate, pow_zero, one_mul]
  | succ count ih =>
      simp only [List.replicate_succ, evaluate, add_zero, ih, pow_succ]
      ring

theorem minimum_edge (boundary : Nat) (small : boundary ≤ 1) :
    edge boundary (-16 * (boundary : Int)) 0 = true := by
  interval_cases boundary <;> decide

theorem visible_511_regression : visible 511 = [16, -1] := by decide +kernel

theorem visible_496_regression : visible 496 = [16, -16] := by decide +kernel

end Cryptopals.P256SignedPathValue
