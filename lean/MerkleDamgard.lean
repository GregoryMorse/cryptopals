import Solution1_2

/-! Byte padding and block-state continuation, parameterized by compression. -/
namespace Cryptopals.MerkleDamgard
open Cryptopals.FixedXor
abbrev Word := BitVec 32
abbrev Block := Vector Byte 64

def zeroCount (length : Nat) : Nat := (119 - length % 64) % 64

def lengthField (bigEndian : Bool) (length : Nat) : Vector Byte 8 :=
  Vector.ofFn fun index =>
    BitVec.ofNat 8 ((length * 8) >>> (8 * (if bigEndian then 7 - index.val else index.val)))

def glue (bigEndian : Bool) (length : Nat) : List Byte :=
  [0x80] ++ List.replicate (zeroCount length) 0 ++ (lengthField bigEndian length).toList

theorem glue_length (bigEndian : Bool) (length : Nat) :
    (glue bigEndian length).length = 9 + zeroCount length := by
  simp [glue]
  omega

theorem glue_length_bounds (bigEndian : Bool) (length : Nat) :
    9 ≤ (glue bigEndian length).length ∧ (glue bigEndian length).length ≤ 72 := by
  rw [glue_length]
  have bound : zeroCount length < 64 := Nat.mod_lt _ (by decide)
  omega

theorem padded_length_aligned (bigEndian : Bool) (length : Nat) :
    (length + (glue bigEndian length).length) % 64 = 0 := by
  rw [glue_length]
  unfold zeroCount
  omega

theorem padding_starts_with_marker (bigEndian : Bool) (length : Nat) :
    (glue bigEndian length).head? = some 0x80 := by simp [glue]

theorem boundary_55 : (glue true 55).length = 9 := by decide
theorem boundary_56 : (glue true 56).length = 72 := by decide
theorem sha1_length_abc : (lengthField true 3).toList = [0,0,0,0,0,0,0,24] := by decide
theorem md4_length_abc : (lengthField false 3).toList = [24,0,0,0,0,0,0,0] := by decide

def process (compress : State → Block → State) (state : State) (blocks : List Block) : State :=
  blocks.foldl compress state

theorem continue_blocks (compress : State → Block → State) (state : State)
    (oldBlocks newBlocks : List Block) :
    process compress state (oldBlocks ++ newBlocks) =
      process compress (process compress state oldBlocks) newBlocks := by
  exact List.foldl_append

theorem length_extension (compress : State → Block → State) (initial publicState : State)
    (secretAndMessagePadded suffixAndFinalPadding : List Block)
    (observed : process compress initial secretAndMessagePadded = publicState) :
    process compress initial (secretAndMessagePadded ++ suffixAndFinalPadding) =
      process compress publicState suffixAndFinalPadding := by
  rw [continue_blocks, observed]

def parseWord (bigEndian : Bool) (bytes : List Byte) : Word :=
  let a := (bytes.getD 0 0).toNat
  let b := (bytes.getD 1 0).toNat
  let c := (bytes.getD 2 0).toNat
  let d := (bytes.getD 3 0).toNat
  BitVec.ofNat 32 <| if bigEndian then
    a * 16777216 + b * 65536 + c * 256 + d
  else
    a + b * 256 + c * 65536 + d * 16777216

def words (bigEndian : Bool) (block : Block) : Vector Word 16 :=
  Vector.ofFn fun index => parseWord bigEndian (block.toList.drop (index.val * 4))

def blocks (bytes : List Byte) : List Block :=
  (List.range (bytes.length / 64)).map fun block =>
    Vector.ofFn fun index => bytes.getD (block * 64 + index.val) 0

def paddedBlocks (bigEndian : Bool) (data : List Byte) : List Block :=
  blocks (data ++ glue bigEndian data.length)

theorem words_big_endian : parseWord true [0x12,0x34,0x56,0x78] = 0x12345678 := by decide
theorem words_little_endian : parseWord false [0x12,0x34,0x56,0x78] = 0x78563412 := by decide

theorem blocks_append_aligned (left right : List Byte) (aligned : left.length % 64 = 0) :
    blocks (left ++ right) = blocks left ++ blocks right := by
  have count : (left.length + right.length) / 64 = left.length / 64 + right.length / 64 := by
    omega
  have full : left.length / 64 * 64 = left.length := by omega
  unfold blocks
  rw [List.length_append, count, List.range_add, List.map_append]
  refine congr (congrArg List.append ?_) ?_
  · apply List.map_congr_left
    intro block inside
    have bound := List.mem_range.mp inside
    apply Vector.ext
    intro index small
    simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
    rw [List.getElem?_append_left (by omega)]
  · simp only [List.map_map, Function.comp_def]
    apply List.map_congr_left
    intro block inside
    apply Vector.ext
    intro index small
    simp only [Vector.getElem_ofFn, List.getD_eq_getElem?_getD]
    rw [List.getElem?_append_right (by omega)]
    have shiftIndex : (left.length / 64 + block) * 64 + index - left.length =
        block * 64 + index := by omega
    rw [shiftIndex]

theorem continuation_bytes (compress : State → Block → State) (state : State)
    (left right : List Byte) (aligned : left.length % 64 = 0) :
    process compress state (blocks (left ++ right)) =
      process compress (process compress state (blocks left)) (blocks right) := by
  rw [blocks_append_aligned left right aligned, continue_blocks]

theorem forged_bytes_continue (compress : State → Block → State) (initial : State)
    (bigEndian : Bool) (secretMessage suffix : List Byte) :
    process compress initial (paddedBlocks bigEndian
      (secretMessage ++ glue bigEndian secretMessage.length ++ suffix)) =
      process compress (process compress initial (paddedBlocks bigEndian secretMessage))
        (blocks (suffix ++ glue bigEndian
          (secretMessage.length + (glue bigEndian secretMessage.length).length + suffix.length))) := by
  unfold paddedBlocks
  simp only [List.length_append]
  rw [List.append_assoc (secretMessage ++ glue bigEndian secretMessage.length)]
  apply continuation_bytes
  simpa only [List.length_append] using padded_length_aligned bigEndian secretMessage.length

end Cryptopals.MerkleDamgard
