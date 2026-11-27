import GCM63FramedPolynomial

set_option autoImplicit false

/-! Counted manual GCM block bit-order conversion. The count charges
one byte-loop update and one outer block-loop update per iteration. -/
namespace Cryptopals.GF128HostConversionWork63

open GF128Bytes

private def byteStateWithSteps (input : BitVec 8) :
    Nat → (BitVec 8 × BitVec 8) × Nat
  | 0 => ((0, input), 0)
  | n + 1 =>
      let prior := byteStateWithSteps input n
      let reversed := prior.1.1
      let remaining := prior.1.2
      (((reversed <<< 1) ||| (remaining &&& 1), remaining >>> 1), prior.2 + 1)

theorem byte_state_step_count (input : BitVec 8) (n : Nat) :
    (byteStateWithSteps input n).2 = n := by
  induction n with
  | zero => rfl
  | succ n ih => simp [byteStateWithSteps, ih]

def reverseByteWithSteps (input : BitVec 8) : BitVec 8 × Nat :=
  ((byteStateWithSteps input 8).1.1, (byteStateWithSteps input 8).2)

theorem reverse_byte_with_steps_count (input : BitVec 8) :
    (reverseByteWithSteps input).2 = 8 := by
  exact byte_state_step_count input 8

theorem reverse_byte_with_steps_result :
    ∀ input : BitVec 8, (reverseByteWithSteps input).1 = reverseByteLoop input := by
  decide +kernel

private def blockStep (block : Word) (value : Word) (index : Nat) : Word :=
  (value <<< 8) |||
    (reverseByteLoop ((block >>> (8 * index)).truncate 8)).zeroExtend 128

private def blockStepWithCount (block : Word) (value : Word × Nat)
    (index : Nat) : Word × Nat :=
  let byte := reverseByteWithSteps ((block >>> (8 * index)).truncate 8)
  ((value.1 <<< 8) ||| byte.1.zeroExtend 128, value.2 + byte.2 + 1)

private theorem block_step_result (block : Word) (value : Word × Nat) (index : Nat) :
    (blockStepWithCount block value index).1 = blockStep block value.1 index := by
  simp [blockStepWithCount, blockStep, reverse_byte_with_steps_result]

private theorem block_step_cost (block : Word) (value : Word × Nat) (index : Nat) :
    (blockStepWithCount block value index).2 = value.2 + 9 := by
  simp [blockStepWithCount, reverse_byte_with_steps_count]

private theorem fold_result (block : Word) (indices : List Nat) (value : Word × Nat) :
    (indices.foldl (blockStepWithCount block) value).1 =
      indices.foldl (blockStep block) value.1 := by
  induction indices generalizing value with
  | nil => rfl
  | cons index rest ih =>
      simp only [List.foldl_cons]
      rw [ih, block_step_result]

private theorem fold_cost (block : Word) (indices : List Nat) (value : Word × Nat) :
    (indices.foldl (blockStepWithCount block) value).2 =
      value.2 + 9 * indices.length := by
  induction indices generalizing value with
  | nil => simp
  | cons index rest ih =>
      simp only [List.foldl_cons, List.length_cons]
      rw [ih, block_step_cost]
      omega

def reverseBlockWithSteps (block : Word) : Word × Nat :=
  (List.range 16).foldl (blockStepWithCount block) (0, 0)

theorem reverse_block_with_steps_result (block : Word) :
    (reverseBlockWithSteps block).1 = reverseByCSharpByteLoop block := by
  exact fold_result block (List.range 16) (0, 0)

theorem reverse_block_with_steps_cost (block : Word) :
    (reverseBlockWithSteps block).2 = 144 := by
  simpa [reverseBlockWithSteps] using fold_cost block (List.range 16) (0, 0)

def reverseWordsWithSteps : List Word → List Word × Nat
  | [] => ([], 0)
  | block :: rest =>
      let head := reverseBlockWithSteps block
      let tail := reverseWordsWithSteps rest
      (head.1 :: tail.1, head.2 + tail.2)

theorem reverse_words_with_steps_result (blocks : List Word) :
    (reverseWordsWithSteps blocks).1 = blocks.map reverseByCSharpByteLoop := by
  induction blocks with
  | nil => rfl
  | cons block rest ih =>
      simp only [reverseWordsWithSteps, List.map_cons]
      rw [reverse_block_with_steps_result, ih]

theorem reverse_words_with_steps_cost (blocks : List Word) :
    (reverseWordsWithSteps blocks).2 = 144 * blocks.length := by
  induction blocks with
  | nil => rfl
  | cons block rest ih =>
      simp only [reverseWordsWithSteps, List.length_cons]
      rw [reverse_block_with_steps_cost, ih]
      omega

def csharpFramedWithSteps (aad ciphertext : List Word)
    (aadBytes ciphertextBytes : Nat) : List Word × Nat :=
  reverseWordsWithSteps
    (GCM63FramedPolynomial.rawFramed aad ciphertext aadBytes ciphertextBytes)

theorem csharp_framed_with_steps_result (aad ciphertext : List Word)
    (aadBytes ciphertextBytes : Nat) :
    (csharpFramedWithSteps aad ciphertext aadBytes ciphertextBytes).1 =
      GCM63FramedPolynomial.csharpFramed aad ciphertext aadBytes ciphertextBytes := by
  exact reverse_words_with_steps_result _

theorem csharp_framed_with_steps_cost (aad ciphertext : List Word)
    (aadBytes ciphertextBytes : Nat) :
    (csharpFramedWithSteps aad ciphertext aadBytes ciphertextBytes).2 =
      144 * (aad.length + ciphertext.length + 1) := by
  simp [csharpFramedWithSteps, reverse_words_with_steps_cost,
    GCM63FramedPolynomial.rawFramed, List.length_append]
  omega

theorem framed_with_steps_python_result (aad ciphertext : List Word)
    (aadBytes ciphertextBytes : Nat) :
    (csharpFramedWithSteps aad ciphertext aadBytes ciphertextBytes).1 =
      GCM63FramedPolynomial.pythonFramed aad ciphertext aadBytes ciphertextBytes := by
  rw [csharp_framed_with_steps_result]
  exact (GCM63FramedPolynomial.host_field_words_agree
    aad ciphertext aadBytes ciphertextBytes).symm

theorem two_framed_steps_cost (aad left right : List Word)
    (aadBytes leftBytes rightBytes : Nat) (sameCount : left.length = right.length) :
    (csharpFramedWithSteps aad left aadBytes leftBytes).2 +
      (csharpFramedWithSteps aad right aadBytes rightBytes).2 =
      288 * (aad.length + left.length + 1) := by
  rw [csharp_framed_with_steps_cost, csharp_framed_with_steps_cost, ← sameCount]
  omega

theorem encoded_candidates_conversion_le (candidates : List Word) (degree : Nat)
    (lengthBound : candidates.length ≤ degree) :
    (reverseWordsWithSteps candidates).2 ≤ 144 * degree := by
  rw [reverse_words_with_steps_cost]
  exact Nat.mul_le_mul_left 144 lengthBound

end Cryptopals.GF128HostConversionWork63
