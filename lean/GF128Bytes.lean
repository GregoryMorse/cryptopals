import GF128Bit

/-! A 16-byte GCM block in network order maps to polynomial-bit order by
    reversing the bytes and reversing the eight bits in each byte. -/
namespace Cryptopals.GF128Bytes

abbrev Word := GF128Bit.Word

/-- The exact eight shift/OR updates used by the C# `ReverseByte` helper. -/
private def reverseByteState (input : BitVec 8) : Nat → BitVec 8 × BitVec 8
  | 0 => (0, input)
  | n + 1 =>
      let (reversed, remaining) := reverseByteState input n
      ((reversed <<< 1) ||| (remaining &&& 1), remaining >>> 1)

def reverseByteLoop (input : BitVec 8) : BitVec 8 :=
  (reverseByteState input 8).1

theorem reverseByteLoop_eq_reverse :
    ∀ input : BitVec 8, reverseByteLoop input = input.reverse := by
  decide +kernel

/-- Numeric form of the Python/C# loop: read low bytes in order, reverse each
    byte, then shift it into the growing 128-bit result. -/
private def reversePrefix (block : Word) : Nat → Word
  | 0 => 0
  | n + 1 =>
      (reversePrefix block n <<< 8) |||
        (((block >>> (8 * n)).truncate 8).reverse).zeroExtend 128

def reverseByBytes (block : Word) : Word := reversePrefix block 16

def reverseByCSharpByteLoop (block : Word) : Word :=
  (List.range 16).foldl (fun (result : Word) index =>
    (result <<< 8) |||
      (reverseByteLoop ((block >>> (8 * index)).truncate 8)).zeroExtend 128)
    0#128

/-- The recursive model is exactly the ascending-index, sixteen-step byte loop. -/
theorem reverseByBytes_eq_rangeFold (block : Word) :
    reverseByBytes block =
      (List.range 16).foldl (fun (result : Word) index =>
        (result <<< 8) |||
          (((block >>> (8 * index)).truncate 8).reverse).zeroExtend 128) 0#128 := by
  have loop (n : Nat) :
      reversePrefix block n =
        (List.range n).foldl (fun (result : Word) index =>
          (result <<< 8) |||
            (((block >>> (8 * index)).truncate 8).reverse).zeroExtend 128) 0#128 := by
    induction n with
    | zero => rfl
    | succ n ih =>
      simp only [reversePrefix, List.range_succ, List.foldl_append,
        List.foldl_cons, List.foldl_nil]
      rw [← ih]
  exact loop 16

private theorem reversePrefix_bits (block : Word) (n i : Nat) :
    (reversePrefix block n).getLsbD i =
      if i < 128 ∧ i < 8 * n then block.getLsbD (8 * n - 1 - i) else false := by
  induction n generalizing i with
  | zero => simp [reversePrefix]
  | succ n ih =>
    simp only [reversePrefix, BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft,
      BitVec.zeroExtend_eq_setWidth, BitVec.getLsbD_setWidth,
      BitVec.getLsbD_reverse, BitVec.getMsbD_eq_getLsbD,
      BitVec.getLsbD_ushiftRight]
    rw [ih (i - 8)]
    by_cases hlow : i < 8
    · have hi : i < 128 := by omega
      have hprefix : i < 8 * (n + 1) := by omega
      have hrev : 7 - i < 8 := by omega
      simp [hlow, hi, hprefix, hrev]
      congr 1
      omega
    · by_cases hi : i < 128
      · simp [hlow, hi]
        by_cases hprefix : i < 8 * (n + 1)
        · have hprev : i - 8 < 8 * n := by omega
          have hwidth : i - 8 < 128 := by omega
          simp [hprefix, hprev, hwidth]
          congr 1
          omega
        · have hprev : ¬ i - 8 < 8 * n := by omega
          simp [hprefix, hprev]
      · simp [hlow, hi]

/-- The host's byte loop and the abstract 128-bit reversal are identical for
    every possible GCM block, not just the test vectors. -/
theorem reverseByBytes_eq_blockToField (block : Word) :
    reverseByBytes block = GF128Bit.blockToField block := by
  apply BitVec.eq_of_getLsbD_eq
  intro i
  rw [reverseByBytes, reversePrefix_bits, GF128Bit.blockToField,
    BitVec.getLsbD_reverse, BitVec.getMsbD_eq_getLsbD]
  by_cases hi : i < 128 <;> simp [hi]

theorem reverseByCSharpByteLoop_eq_blockToField (block : Word) :
    reverseByCSharpByteLoop block = GF128Bit.blockToField block := by
  have same :
      (fun (result : Word) index =>
        (result <<< 8) |||
          (reverseByteLoop ((block >>> (8 * index)).truncate 8)).zeroExtend 128) =
      (fun (result : Word) index =>
        (result <<< 8) |||
          (((block >>> (8 * index)).truncate 8).reverse).zeroExtend 128) := by
    funext result index
    rw [reverseByteLoop_eq_reverse]
  rw [reverseByCSharpByteLoop, same, ← reverseByBytes_eq_rangeFold]
  exact reverseByBytes_eq_blockToField block

theorem reverseByBytes_eq_fieldToBlock (value : Word) :
    reverseByBytes value = GF128Bit.fieldToBlock value := by
  simpa only [GF128Bit.blockToField, GF128Bit.fieldToBlock] using
    reverseByBytes_eq_blockToField value

theorem reverseByBytes_involutive (value : Word) :
    reverseByBytes (reverseByBytes value) = value := by
  rw [reverseByBytes_eq_blockToField, reverseByBytes_eq_blockToField]
  exact BitVec.reverse_reverse_eq

end Cryptopals.GF128Bytes
