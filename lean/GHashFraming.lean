import GF128Rabin

set_option autoImplicit false

/-! Length framing and the Horner identity for the ordinary GHASH evaluation.
The two payloads enter the fold as separate, already padded lists of blocks. -/
namespace Cryptopals.GHashFraming

open GF128Bit GF128Rabin Polynomial

/-- Pack two big-endian, 64-bit bit lengths into one network-order block. -/
def encodeLengthBlock (associatedBytes messageBytes : Nat) : Option Word :=
  if 8 * associatedBytes < 2 ^ 64 ∧ 8 * messageBytes < 2 ^ 64 then
    some (BitVec.ofNat 128 (8 * associatedBytes * 2 ^ 64 + 8 * messageBytes))
  else
    none

theorem length_block_exists (associatedBytes messageBytes : Nat) :
    (∃ block, encodeLengthBlock associatedBytes messageBytes = some block) ↔
      8 * associatedBytes < 2 ^ 64 ∧ 8 * messageBytes < 2 ^ 64 := by
  unfold encodeLengthBlock
  split <;> simp_all

theorem length_block_exact (associatedBytes messageBytes : Nat) (block : Word)
    (encoded : encodeLengthBlock associatedBytes messageBytes = some block) :
    block.toNat / 2 ^ 64 = 8 * associatedBytes ∧
      block.toNat % 2 ^ 64 = 8 * messageBytes := by
  obtain ⟨highBound, lowBound⟩ := (length_block_exists associatedBytes messageBytes).mp ⟨block, encoded⟩
  rw [encodeLengthBlock, ite_eq_left ⟨highBound, lowBound⟩, Option.some.injEq] at encoded
  rw [← encoded, BitVec.toNat_ofNat]
  have packedBound : 8 * associatedBytes * 2 ^ 64 + 8 * messageBytes < 2 ^ 128 := by
    calc
      8 * associatedBytes * 2 ^ 64 + 8 * messageBytes <
          8 * associatedBytes * 2 ^ 64 + 2 ^ 64 := Nat.add_lt_add_left lowBound _
      _ = (8 * associatedBytes + 1) * 2 ^ 64 := by rw [Nat.add_mul, Nat.one_mul]
      _ ≤ 2 ^ 64 * 2 ^ 64 := Nat.mul_le_mul_right _ highBound
      _ = 2 ^ 128 := by decide
  rw [Nat.mod_eq_of_lt packedBound]
  constructor
  · rw [Nat.add_comm, Nat.add_mul_div_right _ _ (by decide), Nat.div_eq_of_lt lowBound, Nat.zero_add]
  · exact Nat.mul_add_mod_of_lt lowBound

section Horner

variable {R : Type*} [CommSemiring R]

noncomputable def blockPolynomial : List R → Polynomial R
  | [] => 0
  | block :: tail => C block * X ^ (tail.length + 1) + blockPolynomial tail

theorem coefficient_above (blocks : List R) (exponent : Nat) (above : blocks.length < exponent) :
    (blockPolynomial blocks).coeff exponent = 0 := by
  induction blocks with
  | nil => simp [blockPolynomial]
  | cons first tail ih =>
    have different : tail.length + 1 ≠ exponent := by
      simp only [List.length_cons] at above
      omega
    have tailAbove : tail.length < exponent := by
      simp only [List.length_cons] at above
      omega
    simp [blockPolynomial, Ne.symm different, ih tailAbove]

theorem coefficient_at (blocks : List R) (index : Nat) (within : index < blocks.length) :
    (blockPolynomial blocks).coeff (blocks.length - index) = blocks[index] := by
  induction blocks generalizing index with
  | nil => simp at within
  | cons first tail ih =>
    cases index with
    | zero =>
      have tailAbove : tail.length < tail.length + 1 := Nat.lt_succ_self _
      simp [blockPolynomial, coefficient_above tail _ tailAbove]
    | succ index =>
      have tailWithin : index < tail.length := by
        simpa only [List.length_cons, Nat.succ_lt_succ_iff] using within
      have different : tail.length + 1 ≠ tail.length - index := by omega
      simp [blockPolynomial, Ne.symm different, ih index tailWithin]

theorem constant_coefficient (blocks : List R) : (blockPolynomial blocks).coeff 0 = 0 := by
  induction blocks with
  | nil => simp [blockPolynomial]
  | cons first tail ih => simp [blockPolynomial, ih]

theorem horner_eval (base initial : R) (blocks : List R) :
    blocks.foldl (fun current block => (current + block) * base) initial =
      initial * base ^ blocks.length + (blockPolynomial blocks).eval base := by
  induction blocks generalizing initial with
  | nil => simp [blockPolynomial]
  | cons first tail ih =>
    rw [List.foldl_cons, ih, List.length_cons, blockPolynomial,
      eval_add, eval_mul, eval_C, eval_pow, eval_X, pow_succ' base]
    rw [mul_assoc, add_mul, add_assoc]

end Horner

/-- Count one multiply and one XOR for each consumed block. -/
def wordFold (base : Word) (blocks : List Word) (start : Word × Nat) : Word × Nat :=
  blocks.foldl (fun state wire =>
    (multiply (state.1 ^^^ blockToField wire) base, state.2 + 1)) start

private theorem word_fold_to_field (base : Word) (blocks : List Word) (start : Word × Nat) :
    wordToField (wordFold base blocks start).1 =
      (blocks.map transmittedBlockToField).foldl
        (fun current block => (current + block) * wordToField base) (wordToField start.1) := by
  induction blocks generalizing start with
  | nil => rfl
  | cons wire rest ih =>
    simp only [wordFold, List.foldl_cons, List.map_cons]
    rw [← wordFold, ih, word_multiply_refines_field, word_xor_refines_field]
    rfl

private theorem word_fold_count (base : Word) (blocks : List Word) (start : Word × Nat) :
    (wordFold base blocks start).2 = start.2 + blocks.length := by
  induction blocks generalizing start with
  | nil => simp [wordFold]
  | cons wire rest ih =>
    simp only [wordFold, List.foldl_cons, List.length_cons]
    rw [← wordFold, ih]
    omega

theorem word_fold_spec (base : Word) (blocks : List Word) (start : Word × Nat) :
    let report := wordFold base blocks start
    report.2 = start.2 + blocks.length ∧
      wordToField report.1 =
        wordToField start.1 * wordToField base ^ blocks.length +
          (blockPolynomial (blocks.map transmittedBlockToField)).eval (wordToField base) := by
  refine ⟨word_fold_count base blocks start, ?_⟩
  rw [word_fold_to_field, horner_eval, List.length_map]

/-- Append the length block after both padded sections in transmission order. -/
def frame (associated message : List Word) (associatedBytes messageBytes : Nat) : Option (List Word) :=
  (encodeLengthBlock associatedBytes messageBytes).map (fun footer => associated ++ message ++ [footer])

theorem frame_spec (base footer : Word) (associated message : List Word)
    (associatedBytes messageBytes : Nat)
    (encoded : encodeLengthBlock associatedBytes messageBytes = some footer) :
    let blocks := associated ++ message ++ [footer]
    let polynomial := blockPolynomial (blocks.map transmittedBlockToField)
    let report := wordFold base blocks (0, 0)
    frame associated message associatedBytes messageBytes = some blocks ∧
      report.2 = associated.length + message.length + 1 ∧
      polynomial.coeff 1 = transmittedBlockToField footer ∧
      wordToField report.1 = polynomial.eval (wordToField base) := by
  dsimp only
  have run := word_fold_spec base (associated ++ message ++ [footer]) (0, 0)
  have zero : wordToField 0 = 0 := (wordToField_eq_zero_iff _).2 rfl
  have last := coefficient_at ((associated ++ message ++ [footer]).map transmittedBlockToField)
    (associated.length + message.length) (by simp)
  have lengthExponent :
      ((associated ++ message ++ [footer]).map transmittedBlockToField).length -
        (associated.length + message.length) = 1 := by
    simp only [List.length_map, List.length_append, List.length_cons, List.length_nil]
    omega
  rw [lengthExponent] at last
  refine ⟨by simp [frame, encoded], ?_, ?_, ?_⟩
  · simpa [Nat.add_assoc] using run.1
  · simpa [List.map_append] using last
  · simpa only [zero, zero_mul, zero_add] using run.2

end Cryptopals.GHashFraming
