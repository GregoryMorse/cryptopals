import GCM65PackedRow

/-! The bit-count parity used by the hosts denotes a Boolean matrix row's
inner product. The finite `cpopNatRec` loop is the manual proof route;
Python's `int.bit_count` and C#'s `BitOperations.PopCount` are library routes. -/
namespace Cryptopals.GCMLengthExtension

set_option maxRecDepth 10000

theorem popcountNatRec_eq_sum {width : Nat} (word : BitVec width)
    (count accumulator : Nat) :
    word.cpopNatRec count accumulator = accumulator +
      (Finset.range count).sum (fun bit => (word.getLsbD bit).toNat) := by
  induction count generalizing accumulator with
  | zero => simp [BitVec.cpopNatRec]
  | succ count ih =>
      rw [BitVec.cpopNatRec_succ, ih, Finset.sum_range_succ]
      omega

/-- The host's integer dot product, expressed with an explicit bit loop. -/
def manualPackedDot (width row vector : Nat) : Nat :=
  ((BitVec.ofNat width row &&& BitVec.ofNat width vector).cpopNatRec
    width 0) % 2

theorem manualPackedDot_eq_bit_sum (width row vector : Nat) :
    manualPackedDot width row vector =
      ((Finset.range width).sum fun bit =>
        (row.testBit bit && vector.testBit bit).toNat) % 2 := by
  unfold manualPackedDot
  rw [popcountNatRec_eq_sum]
  simp only [Nat.zero_add]
  congr 1
  apply Finset.sum_congr rfl
  intro bit membership
  have inside : bit < width := Finset.mem_range.mp membership
  change ((BitVec.ofNat width row &&& BitVec.ofNat width vector).getLsbD bit).toNat =
    (row.testBit bit && vector.testBit bit).toNat
  rw [BitVec.getLsbD_and, BitVec.getLsbD_ofNat, BitVec.getLsbD_ofNat]
  simp [inside]

/-- Fixed-width low-to-high loop used by the manual Python/C# route. -/
def fixedWidthDotLoop (width row vector : Nat) : Nat :=
  (List.range width).foldl
    (fun parity bit =>
      (parity + (row.testBit bit && vector.testBit bit).toNat) % 2) 0

theorem fixedWidthDotLoop_eq_bit_sum (width row vector : Nat) :
    fixedWidthDotLoop width row vector =
      ((Finset.range width).sum fun bit =>
        (row.testBit bit && vector.testBit bit).toNat) % 2 := by
  induction width with
  | zero => simp [fixedWidthDotLoop]
  | succ width ih =>
      simp only [fixedWidthDotLoop, List.range_succ,
        List.foldl_append, List.foldl_cons, List.foldl_nil,
        Finset.sum_range_succ] at ih ⊢
      rw [ih]
      omega

theorem fixedWidthDotLoop_eq_manualPackedDot (width row vector : Nat) :
    fixedWidthDotLoop width row vector = manualPackedDot width row vector := by
  rw [fixedWidthDotLoop_eq_bit_sum, manualPackedDot_eq_bit_sum]

theorem shiftedBit_eq_testBit (value index : Nat) :
    ((value >>> index) &&& 1) = (value.testBit index).toNat := by
  rw [Nat.and_one_is_mod, Nat.shiftRight_eq_div_pow,
    Nat.testBit_eq_decide_div_mod_eq]
  by_cases set : value / 2 ^ index % 2 = 1
  · simp [set]
  · have clear : value / 2 ^ index % 2 = 0 := by
      have bounded := Nat.mod_lt (value / 2 ^ index) (by decide : 0 < 2)
      omega
    simp [clear]

/-- The literal shift-and-mask expression in the Python/C# manual loops. -/
def shiftedDotLoop (width row vector : Nat) : Nat :=
  (List.range width).foldl
    (fun parity bit =>
      (parity + (((row >>> bit) &&& 1) * ((vector >>> bit) &&& 1))) % 2) 0

theorem shiftedDotLoop_eq_manualPackedDot (width row vector : Nat) :
    shiftedDotLoop width row vector = manualPackedDot width row vector := by
  have step :
      (fun parity bit =>
        (parity + (((row >>> bit) &&& 1) * ((vector >>> bit) &&& 1))) % 2) =
      (fun parity bit =>
        (parity + (row.testBit bit && vector.testBit bit).toNat) % 2) := by
    funext parity bit
    rw [shiftedBit_eq_testBit, shiftedBit_eq_testBit]
    cases row.testBit bit <;> cases vector.testBit bit <;> rfl
  simpa only [shiftedDotLoop, step, fixedWidthDotLoop] using
    fixedWidthDotLoop_eq_manualPackedDot width row vector

theorem packedDependencyRow_manual_dot
    (outputBit : Fin 17) (inputBit : Fin 128) (vector : Nat) :
    manualPackedDot 2176 (packedDependencyRow outputBit inputBit) vector =
      ((Finset.range 2176).sum fun bit =>
        (dependencyEntry outputBit inputBit (Fin.ofNat 2176 bit) &&
          vector.testBit bit).toNat) % 2 := by
  rw [manualPackedDot_eq_bit_sum]
  apply congrArg (fun count : Nat => count % 2)
  apply Finset.sum_congr rfl
  intro bit membership
  have inside : bit < 2176 := Finset.mem_range.mp membership
  have index : (Fin.ofNat 2176 bit).val = bit := by
    simp [Nat.mod_eq_of_lt inside]
  have rowBit : (packedDependencyRow outputBit inputBit).testBit bit =
      dependencyEntry outputBit inputBit (Fin.ofNat 2176 bit) := by
    simpa only [index] using
      packedDependencyRow_all_columns outputBit inputBit (Fin.ofNat 2176 bit)
  rw [rowBit]

theorem packedDependencyRow32_manual_dot
    (outputBit : Fin 32) (inputBit : Fin 128) (vector : Nat) :
    manualPackedDot 2176 (packedDependencyRow32 outputBit inputBit) vector =
      ((Finset.range 2176).sum fun bit =>
        (dependencyEntry32 outputBit inputBit (Fin.ofNat 2176 bit) &&
          vector.testBit bit).toNat) % 2 := by
  rw [manualPackedDot_eq_bit_sum]
  apply congrArg (fun count : Nat => count % 2)
  apply Finset.sum_congr rfl
  intro bit membership
  have inside : bit < 2176 := Finset.mem_range.mp membership
  have index : (Fin.ofNat 2176 bit).val = bit := by
    simp [Nat.mod_eq_of_lt inside]
  have rowBit : (packedDependencyRow32 outputBit inputBit).testBit bit =
      dependencyEntry32 outputBit inputBit (Fin.ofNat 2176 bit) := by
    simpa only [index] using
      packedDependencyRow32_all_columns outputBit inputBit (Fin.ofNat 2176 bit)
  rw [rowBit]

end Cryptopals.GCMLengthExtension
