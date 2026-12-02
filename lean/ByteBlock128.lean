import Std

set_option autoImplicit false

/-! Stream bytes into 16-byte blocks in transmission order, filling only the
unused low bytes of the last block with zeros. -/
namespace Cryptopals.ByteBlock128

abbrev Byte := BitVec 8
abbrev Word := BitVec 128

private def packPrefix : Nat → List Byte → Word × List Byte
  | 0, input => (0, input)
  | width + 1, input =>
    let packed := packPrefix width input.tail
    let first : Word := (input[0]?.getD 0).zeroExtend 128
    ((first <<< (8 * width)) ||| packed.1, packed.2)

private theorem pack_remainder (width : Nat) (input : List Byte) :
    (packPrefix width input).2 = input.drop width := by
  induction width generalizing input with
  | zero => rfl
  | succ width ih =>
    change (packPrefix width input.tail).2 = input.drop (width + 1)
    rw [ih, ← List.drop_one, List.drop_drop, Nat.add_comm]

private theorem pack_bits_above (width : Nat) (input : List Byte) (bit : Nat)
    (above : 8 * width ≤ bit) : (packPrefix width input).1.getLsbD bit = false := by
  induction width generalizing input with
  | zero => simp [packPrefix]
  | succ width ih =>
    have pastFirst : 8 ≤ bit - 8 * width := by omega
    have pastTail : 8 * width ≤ bit := by omega
    simp [packPrefix, BitVec.getLsbD_of_ge _ _ pastFirst, ih input.tail pastTail]

private theorem pack_bit (width : Nat) (input : List Byte) (index bit : Nat)
    (fits : width ≤ 16) (indexInside : index < width) (bitInside : bit < 8) :
    (packPrefix width input).1.getLsbD (8 * (width - 1 - index) + bit) =
      (input[index]?.getD 0).getLsbD bit := by
  induction width generalizing input index with
  | zero => omega
  | succ width ih =>
    cases index with
    | zero =>
      have inside : 8 * width + bit < 128 := by omega
      have byteBitFits : bit < 128 := by omega
      have range : ¬ 8 * width + bit < 8 * width := by omega
      have offset : 8 * width + bit - 8 * width = bit := by omega
      change (packPrefix (width + 1) input).1.getLsbD (8 * width + bit) = _
      simp only [packPrefix, BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft]
      rw [pack_bits_above width input.tail (8 * width + bit) (by omega)]
      simp [inside, byteBitFits, range, offset]
    | succ index =>
      have tailIndex : index < width := by omega
      have oldPosition : 8 * (width + 1 - 1 - (index + 1)) + bit =
          8 * (width - 1 - index) + bit := by omega
      have low : 8 * (width - 1 - index) + bit < 8 * width := by omega
      rw [oldPosition]
      simp [packPrefix, low, ih input.tail index (by omega) tailIndex]

private def scan : Nat → List Byte → List Word
  | 0, _ => []
  | remaining + 1, input =>
    let packed := packPrefix 16 input
    packed.1 :: scan remaining packed.2

private theorem scan_length (count : Nat) (input : List Byte) :
    (scan count input).length = count := by
  induction count generalizing input with
  | zero => rfl
  | succ count ih => simp [scan, ih]

private theorem scan_at (count : Nat) (input : List Byte) (index : Nat) (within : index < count) :
    (scan count input)[index]'(by simpa only [scan_length] using within) =
      (packPrefix 16 (input.drop (16 * index))).1 := by
  induction count generalizing input index with
  | zero => omega
  | succ count ih =>
    cases index with
    | zero => simp [scan]
    | succ index =>
      have tailIndex : index < count := by omega
      change (scan count (packPrefix 16 input).2)[index]'(by simpa only [scan_length] using tailIndex) = _
      rw [ih _ index tailIndex, pack_remainder, List.drop_drop]
      rw [Nat.mul_succ, Nat.add_comm]

def blocks (input : List Byte) : List Word :=
  scan ((input.length + 15) / 16) input

theorem block_count (input : List Byte) :
    (blocks input).length = (input.length + 15) / 16 :=
  scan_length _ _

theorem minimal_width (input : List Byte) :
    input.length ≤ 16 * (blocks input).length ∧
      16 * (blocks input).length < input.length + 16 := by
  rw [block_count]
  omega

theorem block_bit (input : List Byte) (blockIndex byteIndex bit : Nat)
    (blockInside : blockIndex < (blocks input).length) (byteInside : byteIndex < 16)
    (bitInside : bit < 8) :
    (blocks input)[blockIndex].getLsbD (8 * (15 - byteIndex) + bit) =
      (input[16 * blockIndex + byteIndex]?.getD 0).getLsbD bit := by
  have within : blockIndex < (input.length + 15) / 16 := by
    simpa only [block_count] using blockInside
  have packed : (blocks input)[blockIndex] =
      (packPrefix 16 (input.drop (16 * blockIndex))).1 :=
    scan_at _ input blockIndex within
  rw [packed,
    pack_bit 16 (input.drop (16 * blockIndex)) byteIndex bit (by decide) byteInside bitInside,
    List.getElem?_drop]

theorem payload_bit (input : List Byte) (position bit : Nat)
    (within : position < input.length) (bitInside : bit < 8) :
    ((blocks input)[position / 16]'(by have width := (minimal_width input).1; omega)).getLsbD
        (8 * (15 - position % 16) + bit) = input[position].getLsbD bit := by
  have width := (minimal_width input).1
  have slot : position / 16 < (blocks input).length := by omega
  have same : 16 * (position / 16) + position % 16 = position := by omega
  rw [block_bit input (position / 16) (position % 16) bit slot (by omega) bitInside,
    same, List.getElem?_eq_getElem within]
  rfl

theorem padding_bit_zero (input : List Byte) (blockIndex byteIndex bit : Nat)
    (blockInside : blockIndex < (blocks input).length) (byteInside : byteIndex < 16)
    (bitInside : bit < 8) (pastPayload : input.length ≤ 16 * blockIndex + byteIndex) :
    (blocks input)[blockIndex].getLsbD (8 * (15 - byteIndex) + bit) = false := by
  rw [block_bit input blockIndex byteIndex bit blockInside byteInside bitInside,
    List.getElem?_eq_none_iff.mpr pastPayload]
  simp

/-! The exact recursive byte packer with one charged visit for each
packed byte position and one for each emitted block. -/
private def packPrefixWithSteps : Nat → List Byte → (Word × List Byte) × Nat
  | 0, input => ((0, input), 0)
  | width + 1, input =>
      let packed := packPrefixWithSteps width input.tail
      let first : Word := (input[0]?.getD 0).zeroExtend 128
      (((first <<< (8 * width)) ||| packed.1.1, packed.1.2),
        packed.2 + 1)

private theorem pack_prefix_with_steps_result (width : Nat)
    (input : List Byte) :
    (packPrefixWithSteps width input).1 = packPrefix width input := by
  induction width generalizing input with
  | zero => rfl
  | succ width ih =>
      simp only [packPrefixWithSteps, packPrefix]
      rw [ih]

private theorem pack_prefix_with_steps_count (width : Nat)
    (input : List Byte) :
    (packPrefixWithSteps width input).2 = width := by
  induction width generalizing input with
  | zero => rfl
  | succ width ih =>
      simp only [packPrefixWithSteps]
      rw [ih]

private def scanWithSteps : Nat → List Byte → List Word × Nat
  | 0, _ => ([], 0)
  | remaining + 1, input =>
      let packed := packPrefixWithSteps 16 input
      let tail := scanWithSteps remaining packed.1.2
      (packed.1.1 :: tail.1, packed.2 + 1 + tail.2)

private theorem scan_with_steps_result (count : Nat)
    (input : List Byte) :
    (scanWithSteps count input).1 = scan count input := by
  induction count generalizing input with
  | zero => rfl
  | succ count ih =>
      simp only [scanWithSteps, scan]
      rw [pack_prefix_with_steps_result]
      rw [ih]

private theorem scan_with_steps_count (count : Nat)
    (input : List Byte) :
    (scanWithSteps count input).2 = 17 * count := by
  induction count generalizing input with
  | zero => rfl
  | succ count ih =>
      simp only [scanWithSteps]
      rw [pack_prefix_with_steps_count, ih]
      omega

def blocksWithSteps (input : List Byte) : List Word × Nat :=
  scanWithSteps ((input.length + 15) / 16) input

theorem blocks_with_steps_result (input : List Byte) :
    (blocksWithSteps input).1 = blocks input := by
  exact scan_with_steps_result _ _

theorem blocks_with_steps_count (input : List Byte) :
    (blocksWithSteps input).2 =
      17 * ((input.length + 15) / 16) := by
  exact scan_with_steps_count _ _
end Cryptopals.ByteBlock128
