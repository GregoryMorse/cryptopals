import ByteBlock128

set_option autoImplicit false
set_option maxRecDepth 10000

/-! A 16-byte source array is packed in network order. Each source byte XOR
is exactly XOR of the corresponding 128-bit packed GCM block. -/
namespace Cryptopals.GCM64ByteArrayXor64

open ByteBlock128

private theorem one_block (source : Fin 16 → Byte) :
    (blocks (List.ofFn source)).length = 1 := by
  simp [block_count]

def pack16 (source : Fin 16 → Byte) : Word :=
  (blocks (List.ofFn source))[0]'(by exact one_block source ▸ by decide)

theorem pack16_bit (source : Fin 16 → Byte) (byteIndex bit : Nat)
    (byteInside : byteIndex < 16) (bitInside : bit < 8) :
    (pack16 source).getLsbD (8 * (15 - byteIndex) + bit) =
      (source ⟨byteIndex, byteInside⟩).getLsbD bit := by
  have blockInside : 0 < (blocks (List.ofFn source)).length := by
    rw [one_block]
    decide
  have point :=
    block_bit (List.ofFn source) 0 byteIndex bit blockInside byteInside bitInside
  have atIndex : ((List.ofFn source)[byteIndex]?.getD 0) =
      source ⟨byteIndex, byteInside⟩ := by
    rw [List.getElem?_eq_getElem (by simpa using byteInside)]
    rw [List.getElem_ofFn]
    simp
  simp only [Nat.mul_zero, Nat.zero_add, atIndex] at point
  simpa only [pack16] using point

theorem pack16_xor (left right : Fin 16 → Byte) :
    pack16 (fun index => left index ^^^ right index) =
      pack16 left ^^^ pack16 right := by
  apply BitVec.eq_of_getLsbD_eq
  intro position
  by_cases inside : position < 128
  · let byteIndex := 15 - position / 8
    let bit := position % 8
    have byteInside : byteIndex < 16 := by omega
    have bitInside : bit < 8 := Nat.mod_lt _ (by decide)
    have positionEq : 8 * (15 - byteIndex) + bit = position := by
      dsimp [byteIndex, bit]
      omega
    rw [← positionEq]
    simp only [BitVec.getLsbD_xor,
      pack16_bit _ _ _ byteInside bitInside]
    simp
  · have beyond : 128 ≤ position := by omega
    simp [BitVec.getLsbD_of_ge _ _ beyond]

def bytesOfWord (value : Word) : Fin 16 → Byte :=
  fun index => (value >>> (8 * (15 - index.val))).truncate 8

theorem pack16_bytesOfWord (value : Word) :
    pack16 (bytesOfWord value) = value := by
  apply BitVec.eq_of_getLsbD_eq
  intro position
  by_cases inside : position < 128
  · let byteIndex := 15 - position / 8
    let bit := position % 8
    have byteInside : byteIndex < 16 := by omega
    have bitInside : bit < 8 := Nat.mod_lt _ (by decide)
    have positionEq : 8 * (15 - byteIndex) + bit = position := by
      dsimp [byteIndex, bit]
      omega
    rw [← positionEq, pack16_bit _ _ _ byteInside bitInside]
    simp only [bytesOfWord, BitVec.getLsbD_setWidth,
      BitVec.getLsbD_ushiftRight]
    simp [bitInside]
  · have beyond : 128 ≤ position := by omega
    simp [BitVec.getLsbD_of_ge _ _ beyond]

theorem pack16_foldl_xor (edits : List (Fin 16 → Byte))
    (base : Fin 16 → Byte) :
    pack16 (edits.foldl (fun state edit index => state index ^^^ edit index) base) =
      edits.foldl (fun state edit => state ^^^ pack16 edit) (pack16 base) := by
  induction edits generalizing base with
  | nil => rfl
  | cons edit rest ih =>
      simp only [List.foldl_cons]
      rw [ih]
      rw [pack16_xor]

end Cryptopals.GCM64ByteArrayXor64
