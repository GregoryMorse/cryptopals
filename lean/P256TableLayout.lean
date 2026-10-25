import P256TableRaw

set_option autoImplicit false

/-! The actual twelve-word copy into offset 12*index. Both the mathematical
memory recurrence and a fixed-size Lean Array retain all other words.
No block-copy or successful-store premise replaces the indexed loop. -/
namespace Cryptopals.P256TableLayout

open P256CarryLimb P256PointAlgebra

def copyLoop {V : Type*} (source : Nat → V) (base : Nat) : Nat → Nat → (Nat → V) → (Nat → V)
  | _, 0, memory => memory
  | cursor, count + 1, memory =>
      copyLoop source base (cursor + 1) count (Function.update memory (base + cursor) (source cursor))

theorem copy_loop_at {V : Type*} (source memory : Nat → V) (base cursor count address : Nat) :
    copyLoop source base cursor count memory address =
      if base + cursor ≤ address ∧ address < base + cursor + count then source (address - base) else memory address := by
  induction count generalizing cursor memory with
  | zero => simp [copyLoop]
  | succ count ih =>
      rw [copyLoop, ih]
      by_cases first : address = base + cursor
      · subst address
        have inside : base + cursor ≤ base + cursor ∧ base + cursor < base + cursor + (count + 1) := by omega
        simp [inside]
      · have sameRange : (base + (cursor + 1) ≤ address ∧ address < base + (cursor + 1) + count) ↔
            (base + cursor ≤ address ∧ address < base + cursor + (count + 1)) := by omega
        simp only [sameRange, Function.update_of_ne first]

def word (words : Words) : Nat → Nat
  | 0 => words.w0
  | 1 => words.w1
  | 2 => words.w2
  | _ => words.w3

def pointWord (point : Point Words) (index : Nat) : Nat :=
  if index < 4 then word point.x index else if index < 8 then word point.y (index - 4) else word point.z (index - 8)

def copyPoint (memory : Nat → Nat) (slot : Nat) (point : Point Words) : Nat → Nat :=
  copyLoop (pointWord point) (12 * slot) 0 12 memory

def readPoint (memory : Nat → Nat) (slot : Nat) : Point Words :=
  ⟨⟨memory (12*slot+0), memory (12*slot+1), memory (12*slot+2), memory (12*slot+3)⟩,
    ⟨memory (12*slot+4), memory (12*slot+5), memory (12*slot+6), memory (12*slot+7)⟩,
    ⟨memory (12*slot+8), memory (12*slot+9), memory (12*slot+10), memory (12*slot+11)⟩⟩

theorem point_word_bound (point : Point Words) (within : P256TableRaw.WordBound point) (index : Nat) :
    pointWord point index < radix := by
  unfold pointWord
  split_ifs <;> unfold word <;> split <;> first
    | exact within.1.1
    | exact within.1.2.1
    | exact within.1.2.2.1
    | exact within.1.2.2.2
    | exact within.2.1.1
    | exact within.2.1.2.1
    | exact within.2.1.2.2.1
    | exact within.2.1.2.2.2
    | exact within.2.2.1
    | exact within.2.2.2.1
    | exact within.2.2.2.2.1
    | exact within.2.2.2.2.2

theorem copy_point_at (memory : Nat → Nat) (point : Point Words) (slot offset : Nat) (within : offset < 12) :
    copyPoint memory slot point (12 * slot + offset) = pointWord point offset := by
  rw [copyPoint, copy_loop_at]
  have inside : 12 * slot + 0 ≤ 12 * slot + offset ∧ 12 * slot + offset < 12 * slot + 0 + 12 := by omega
  simp [inside]

theorem copied_point (memory : Nat → Nat) (point : Point Words) (slot : Nat) :
    readPoint (copyPoint memory slot point) slot = point := by
  simp only [readPoint, copy_point_at memory point slot 0 (by decide),
    copy_point_at memory point slot 1 (by decide), copy_point_at memory point slot 2 (by decide),
    copy_point_at memory point slot 3 (by decide), copy_point_at memory point slot 4 (by decide),
    copy_point_at memory point slot 5 (by decide), copy_point_at memory point slot 6 (by decide),
    copy_point_at memory point slot 7 (by decide), copy_point_at memory point slot 8 (by decide),
    copy_point_at memory point slot 9 (by decide), copy_point_at memory point slot 10 (by decide),
    copy_point_at memory point slot 11 (by decide)]
  simp only [pointWord, word, Nat.reduceLT, ↓reduceIte, Nat.reduceSub]

theorem copy_point_outside (memory : Nat → Nat) (point : Point Words) (slot address : Nat)
    (outside : address < 12 * slot ∨ 12 * slot + 12 ≤ address) : copyPoint memory slot point address = memory address := by
  rw [copyPoint, copy_loop_at]
  have no : ¬ (12 * slot + 0 ≤ address ∧ address < 12 * slot + 0 + 12) := by omega
  simp only [no, ↓reduceIte]

theorem copy_point_other_row (memory : Nat → Nat) (point : Point Words) (slot other offset : Nat)
    (different : other ≠ slot) (within : offset < 12) :
    copyPoint memory slot point (12 * other + offset) = memory (12 * other + offset) :=
  copy_point_outside memory point slot _ (by omega)

theorem read_point_ext (left right : Nat → Nat) (slot : Nat)
    (same : ∀ offset, offset < 12 → left (12 * slot + offset) = right (12 * slot + offset)) :
    readPoint left slot = readPoint right slot := by
  simp only [readPoint]
  rw [same 0 (by decide), same 1 (by decide), same 2 (by decide), same 3 (by decide),
    same 4 (by decide), same 5 (by decide), same 6 (by decide), same 7 (by decide),
    same 8 (by decide), same 9 (by decide), same 10 (by decide), same 11 (by decide)]

theorem read_other_row (memory : Nat → Nat) (point : Point Words) (slot other : Nat) (different : other ≠ slot) :
    readPoint (copyPoint memory slot point) other = readPoint memory other :=
  read_point_ext _ _ other (fun offset within => copy_point_other_row memory point slot other offset different within)

theorem copy_point_bound (memory : Nat → Nat) (point : Point Words) (slot : Nat)
    (memoryBound : ∀ i, memory i < radix) (within : P256TableRaw.WordBound point) :
    ∀ i, copyPoint memory slot point i < radix := by
  intro index
  rw [copyPoint, copy_loop_at]
  split_ifs
  · exact point_word_bound point within _
  · exact memoryBound index

def arrayView (array : Array Nat) (index : Nat) : Nat := array[index]?.getD 0

def copyArrayLoop (source : Nat → Nat) (base : Nat) : Nat → Nat → Array Nat → Array Nat
  | _, 0, array => array
  | cursor, count + 1, array =>
      copyArrayLoop source base (cursor + 1) count (array.setIfInBounds (base + cursor) (source cursor))

theorem array_view_set (array : Array Nat) (index value : Nat) (within : index < array.size) :
    arrayView (array.setIfInBounds index value) = Function.update (arrayView array) index value := by
  funext address
  unfold arrayView
  rw [Array.getElem?_setIfInBounds]
  by_cases same : address = index
  · subst address; simp [within]
  · simp [same, Ne.symm same]

theorem copy_array_size (source : Nat → Nat) (base cursor count : Nat) (array : Array Nat) :
    (copyArrayLoop source base cursor count array).size = array.size := by
  induction count generalizing cursor array with
  | zero => rfl
  | succ count ih => simp only [copyArrayLoop, ih, Array.size_setIfInBounds]

theorem copy_array_refines (source : Nat → Nat) (base cursor count : Nat) (array : Array Nat)
    (fits : base + cursor + count ≤ array.size) :
    arrayView (copyArrayLoop source base cursor count array) = copyLoop source base cursor count (arrayView array) := by
  induction count generalizing cursor array with
  | zero => rfl
  | succ count ih =>
      rw [copyArrayLoop, ih _ _ (by simp only [Array.size_setIfInBounds]; omega)]
      rw [copyLoop, array_view_set array _ _ (by omega)]

def storePoint (array : Array Nat) (slot : Nat) (point : Point Words) : Array Nat :=
  copyArrayLoop (pointWord point) (12 * slot) 0 12 array

theorem store_point_exact (array : Array Nat) (slot : Nat) (point : Point Words)
    (size : array.size = 192) (slotBound : slot < 16) :
    arrayView (storePoint array slot point) = copyPoint (arrayView array) slot point :=
  copy_array_refines _ _ _ _ array (by omega)

theorem store_point_size (array : Array Nat) (slot : Nat) (point : Point Words) :
    (storePoint array slot point).size = array.size := copy_array_size _ _ _ _ array

theorem read_stored_point (array : Array Nat) (slot : Nat) (point : Point Words)
    (size : array.size = 192) (slotBound : slot < 16) :
    readPoint (arrayView (storePoint array slot point)) slot = point := by
  rw [store_point_exact array slot point size slotBound]
  exact copied_point _ point slot

theorem source_address_bound (slot offset : Nat) (slotBound : slot < 16) (offsetBound : offset < 12) :
    12 * slot + offset < 192 := by omega

end Cryptopals.P256TableLayout
