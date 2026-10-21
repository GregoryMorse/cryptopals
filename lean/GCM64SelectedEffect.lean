import GCM64PackedGrayWindow
import Mathlib.Data.Nat.Size

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The host precomputes one 128-bit effect per editable ciphertext bit and
XORs the effects selected by a 2,176-bit tweak. This finite bit-index fold agrees
with the packed-row map used by the recovery proof. -/
namespace Cryptopals.GCM64SelectedEffect

open Cryptopals.GCM64PackedGrayWindow

private theorem onehot_bit {width : Nat} (selected index : Fin width) :
    (((1 : BitVec width) <<< selected.val).getLsbD index.val) =
      decide (index = selected) := by
  simp only [BitVec.getLsbD_shiftLeft]
  by_cases same : index = selected
  · subst index
    have positive : 0 < width :=
      lt_of_le_of_lt (Nat.zero_le selected.val) selected.isLt
    simp [positive]
  · have different : index.val ≠ selected.val :=
      fun equal => same (Fin.ext equal)
    simp [same]
    omega

/-- At any nonzero host selector, `selector & -selector` is exactly the
    one-bit mask at its trailing-zero index, for arbitrary bit width. -/
theorem lowbit_is_ctz_bit {width : Nat} (selection : BitVec width)
    (nonzero : selection ≠ 0) :
    selection &&& -selection =
      (1 : BitVec width) <<< selection.ctz.toNat := by
  have ctzBound : selection.ctz.toNat < width := by
    simpa [BitVec.lt_def] using
      (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero
  let ctzIndex : Fin width := ⟨selection.ctz.toNat, ctzBound⟩
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let index : Fin width := ⟨position, inside⟩
  change (selection &&& -selection).getLsbD index.val =
    (((1 : BitVec width) <<< ctzIndex.val).getLsbD index.val)
  rw [onehot_bit ctzIndex index, BitVec.getLsbD_and,
    BitVec.getLsbD_neg]
  simp only [index.isLt, decide_true, Bool.true_and]
  by_cases below : index.val < ctzIndex.val
  · have bitZero := BitVec.getLsbD_false_of_lt_ctz
      (x := selection) below
    have positionBelow : position < selection.ctz.toNat := by
      simpa [index, ctzIndex] using below
    have different : position ≠ selection.ctz.toNat :=
      Nat.ne_of_lt positionBelow
    simp [bitZero, index, ctzIndex, different]
  · by_cases same : index = ctzIndex
    · subst index
      have bitOne := BitVec.getLsbD_true_ctz_of_ne_zero nonzero
      have noEarlier :
          ¬∃ earlier < ctzIndex.val,
            selection.getLsbD earlier = true := by
        rintro ⟨earlier, before, yes⟩
        have no := BitVec.getLsbD_false_of_lt_ctz
          (x := selection) before
        simp [no] at yes
      have positionEq : position = selection.ctz.toNat :=
        congrArg Fin.val same
      have atPosition : selection.getLsbD position = true := by
        simpa [positionEq] using bitOne
      have noneBefore :
          ¬∃ earlier < position, selection.getLsbD earlier = true := by
        simpa [positionEq, ctzIndex] using noEarlier
      simp [atPosition, noneBefore, same]
    · have above : ctzIndex.val < index.val := by
        have distinct : index.val ≠ ctzIndex.val :=
          fun equal => same (Fin.ext equal)
        omega
      have bitOne := BitVec.getLsbD_true_ctz_of_ne_zero nonzero
      have earlier :
          ∃ bit < index.val, selection.getLsbD bit = true :=
        ⟨ctzIndex.val, above, bitOne⟩
      cases observed : selection.getLsbD index.val <;>
        simp [earlier, same]

/-- For a nonzero selector, the host's `low.bit_length() - 1` index agrees
    with the trailing-zero position selected by the mathematical model.
    `Nat.size` is the positive integer's binary bit length. -/
theorem lowbit_size_sub_one {width : Nat}
    (selection : BitVec width) (nonzero : selection ≠ 0) :
    ((selection &&& -selection).toNat).size - 1 =
      selection.ctz.toNat := by
  rw [lowbit_is_ctz_bit selection nonzero]
  have inside : selection.ctz.toNat < width := by
    simpa [BitVec.lt_def] using
      (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero
  change ((BitVec.twoPow width selection.ctz.toNat).toNat).size - 1 = _
  rw [BitVec.toNat_twoPow_of_lt inside, Nat.size_pow]
  omega

/-- Clearing the lowest set selector bit changes exactly its trailing-zero
    position; every other selector bit is preserved. -/
theorem clear_lowbit_bit {width : Nat} (selection : BitVec width)
    (nonzero : selection ≠ 0) (index : Fin width) :
    (selection ^^^ (selection &&& -selection)).getLsbD index.val =
      if index.val = selection.ctz.toNat then false
      else selection.getLsbD index.val := by
  have ctzBound : selection.ctz.toNat < width := by
    simpa [BitVec.lt_def] using
      (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero
  let chosen : Fin width := ⟨selection.ctz.toNat, ctzBound⟩
  rw [lowbit_is_ctz_bit selection nonzero,
    BitVec.getLsbD_xor, onehot_bit chosen index]
  by_cases same : index = chosen
  · have bitOne := BitVec.getLsbD_true_ctz_of_ne_zero nonzero
    simp [same, chosen, bitOne]
  · have valueNe : index.val ≠ selection.ctz.toNat :=
      fun equal => same (Fin.ext equal)
    simp [same, valueNe]

def selectedXor {width output : Nat} (basis : Fin width → BitVec output)
    (selection : BitVec width) :
    List (Fin width) → BitVec output
  | [] => 0
  | index :: rest =>
      (if selection.getLsbD index.val then basis index else 0) ^^^
        selectedXor basis selection rest

private theorem xor_cancel_shuffle {output : Nat}
    (value left right : BitVec output) :
    value ^^^ (left ^^^ (value ^^^ right)) = left ^^^ right := by
  have rearrange :
      value ^^^ (left ^^^ (value ^^^ right)) =
        (value ^^^ value) ^^^ (left ^^^ right) := by
    ac_rfl
  rw [rearrange, BitVec.xor_self, BitVec.zero_xor]

private theorem selectedXor_xor {width output : Nat}
    (basis : Fin width → BitVec output) (left right : BitVec width)
    (items : List (Fin width)) :
    selectedXor basis (left ^^^ right) items =
      selectedXor basis left items ^^^ selectedXor basis right items := by
  induction items with
  | nil => simp [selectedXor]
  | cons index rest ih =>
      simp only [selectedXor, BitVec.getLsbD_xor]
      rw [ih]
      cases leftBit : left.getLsbD index.val <;>
        cases rightBit : right.getLsbD index.val <;>
          simp_all [BitVec.xor_assoc]
      · ac_rfl
      · symm
        exact xor_cancel_shuffle _ _ _

private theorem selectedXor_onehot {width output : Nat}
    (basis : Fin width → BitVec output) (chosen : Fin width)
    (items : List (Fin width)) (nodup : items.Nodup) :
    selectedXor basis ((1 : BitVec width) <<< chosen.val) items =
      if chosen ∈ items then basis chosen else 0 := by
  induction items with
  | nil => simp [selectedXor]
  | cons head tail ih =>
      obtain ⟨absent, tailNodup⟩ := List.nodup_cons.mp nodup
      rw [selectedXor, ih tailNodup, onehot_bit]
      by_cases same : head = chosen
      · subst head
        simp [absent]
      · have reverse : chosen ≠ head := Ne.symm same
        simp [same, reverse]

/-- One iteration of the Python lowbit loop: the selected effect equals the
    lowest-bit effect XOR the effect of the remaining selector. -/
theorem selectedXor_clear_lowbit {width output : Nat}
    (basis : Fin width → BitVec output) (selection : BitVec width)
    (nonzero : selection ≠ 0) :
    let chosen : Fin width := ⟨selection.ctz.toNat, by
      simpa [BitVec.lt_def] using
        (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero⟩
    selectedXor basis selection (List.finRange width) =
      basis chosen ^^^
        selectedXor basis (selection ^^^ (selection &&& -selection))
          (List.finRange width) := by
  dsimp
  have ctzBound : selection.ctz.toNat < width := by
    simpa [BitVec.lt_def] using
      (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero
  let chosen : Fin width := ⟨selection.ctz.toNat, ctzBound⟩
  let low : BitVec width := selection &&& -selection
  have decompose : selection = (selection ^^^ low) ^^^ low := by
    simp [BitVec.xor_assoc]
  have onehot :
      selectedXor basis low (List.finRange width) = basis chosen := by
    change selectedXor basis (selection &&& -selection)
      (List.finRange width) = basis chosen
    rw [lowbit_is_ctz_bit selection nonzero]
    simpa [chosen] using
      selectedXor_onehot basis chosen (List.finRange width)
        (List.nodup_finRange width)
  calc
    selectedXor basis selection (List.finRange width) =
        selectedXor basis ((selection ^^^ low) ^^^ low)
          (List.finRange width) :=
            congrArg (fun value : BitVec width =>
              selectedXor basis value (List.finRange width)) decompose
    _ = selectedXor basis (selection ^^^ low) (List.finRange width) ^^^
        selectedXor basis low (List.finRange width) :=
          selectedXor_xor basis _ _ _
    _ = basis chosen ^^^
        selectedXor basis (selection ^^^ low) (List.finRange width) := by
          rw [onehot, BitVec.xor_comm]

private theorem clear_lowbit_toNat_lt {width : Nat}
    (selection : BitVec width) (nonzero : selection ≠ 0) :
    (selection ^^^ (selection &&& -selection)).toNat < selection.toNat := by
  let cleared := selection ^^^ (selection &&& -selection)
  let position := selection.ctz.toNat
  apply Nat.lt_of_testBit position
  · change cleared.getLsbD position = false
    have inside : position < width := by
      simpa [position, BitVec.lt_def] using
        (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero
    let index : Fin width := ⟨position, inside⟩
    simpa [cleared, position, index] using
      clear_lowbit_bit selection nonzero index
  · change selection.getLsbD position = true
    exact BitVec.getLsbD_true_ctz_of_ne_zero nonzero
  · intro later above
    change cleared.getLsbD later = selection.getLsbD later
    by_cases inside : later < width
    · let index : Fin width := ⟨later, inside⟩
      have different : later ≠ position := Nat.ne_of_gt above
      simpa [cleared, position, index, different] using
        clear_lowbit_bit selection nonzero index
    · have beyond : width ≤ later := Nat.le_of_not_lt inside
      simp [BitVec.getLsbD_of_ge _ _ beyond]

/-- A terminating model of the Python lowbit loop. The host's bounded
    integer selector is represented by a bit vector of its exact width. -/
def xorSelectedLowbit {width output : Nat}
    (basis : Fin width → BitVec output) (selection : BitVec width) :
    BitVec output :=
  if zero : selection = 0 then 0 else
    let chosen : Fin width := ⟨selection.ctz.toNat, by
      simpa [BitVec.lt_def] using
        (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr zero⟩
    basis chosen ^^^
      xorSelectedLowbit basis (selection ^^^ (selection &&& -selection))
termination_by selection.toNat
decreasing_by
  exact clear_lowbit_toNat_lt selection zero

private theorem selectedXor_zero {width output : Nat}
    (basis : Fin width → BitVec output)
    (items : List (Fin width)) :
    selectedXor basis 0 items = 0 := by
  induction items with
  | nil => rfl
  | cons index rest ih => simpa [selectedXor] using ih

/-- The complete source-shaped lowbit loop returns the same effect as the
    finite all-bit fold, including the zero-selector base case. -/
theorem xorSelectedLowbit_eq_fold {width output : Nat}
    (basis : Fin width → BitVec output) (selection : BitVec width) :
    xorSelectedLowbit basis selection =
      selectedXor basis selection (List.finRange width) := by
  have main : ∀ n (current : BitVec width), current.toNat = n →
      xorSelectedLowbit basis current =
        selectedXor basis current (List.finRange width) := by
    intro n
    induction n using Nat.strong_induction_on with
    | h n ih =>
      intro current size
      by_cases zero : current = 0
      · subst current
        simpa [xorSelectedLowbit] using
          (selectedXor_zero basis (List.finRange width)).symm
      · have smaller := clear_lowbit_toNat_lt current zero
        let cleared := current ^^^ (current &&& -current)
        have recursion := ih cleared.toNat (by simpa [cleared, size] using smaller)
          cleared rfl
        rw [xorSelectedLowbit]
        simp only [zero, dite_false]
        rw [recursion]
        exact (selectedXor_clear_lowbit basis current zero).symm
  exact main selection.toNat selection rfl

private theorem selectedOnehot_bit {width : Nat} (selection : BitVec width)
    (items : List (Fin width)) (nodup : items.Nodup)
    (index : Fin width) :
    (selectedXor (fun position => (1 : BitVec width) <<< position.val)
      selection items).getLsbD index.val =
      (selection.getLsbD index.val && decide (index ∈ items)) := by
  induction items with
  | nil => simp [selectedXor]
  | cons head tail ih =>
      obtain ⟨absent, tailNodup⟩ := List.nodup_cons.mp nodup
      rw [selectedXor, BitVec.getLsbD_xor, ih tailNodup]
      by_cases same : head = index
      · subst head
        cases selected : selection.getLsbD index.val <;>
          simp_all
      · have reverse : index ≠ head := Ne.symm same
        cases selected : selection.getLsbD head.val with
        | false => simp [reverse]
        | true =>
            simp only [selected, ite_true] at *
            rw [onehot_bit head index]
            simp [reverse]

private theorem selectedOnehot_all {width : Nat} (selection : BitVec width) :
    selectedXor (fun position => (1 : BitVec width) <<< position.val)
      selection (List.finRange width) = selection := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let index : Fin width := ⟨position, inside⟩
  change (selectedXor _ selection (List.finRange width)).getLsbD
    index.val = selection.getLsbD index.val
  rw [selectedOnehot_bit selection (List.finRange width)
    (List.nodup_finRange width) index]
  simp

private theorem map_selectedXor {width output mapped : Nat}
    (basis : Fin width → BitVec output)
    (selection : BitVec width) (items : List (Fin width))
    (map : BitVec output → BitVec mapped)
    (mapXor : ∀ left right, map (left ^^^ right) =
      map left ^^^ map right)
    (mapZero : map 0 = 0) :
    map (selectedXor basis selection items) =
      selectedXor (fun index => map (basis index)) selection items := by
  induction items with
  | nil => simpa [selectedXor] using mapZero
  | cons index rest ih =>
      simp only [selectedXor, mapXor, ih]
      cases observed : selection.getLsbD index.val with
      | false =>
          simp only [Bool.false_eq_true, ite_false]
          rw [mapZero]
      | true => simp

theorem selected_effect_eq_packed {count : Nat} (rows : Fin count → Nat)
    (selection : BitVec 2176) :
    selectedXor
      (fun index : Fin 2176 =>
        packedRows rows ((1 : BitVec 2176) <<< index.val))
      selection (List.finRange 2176) =
      packedRows rows selection := by
  rw [← map_selectedXor
    (fun index : Fin 2176 => (1 : BitVec 2176) <<< index.val)
    selection (List.finRange 2176) (packedRows rows)
    (packedRows_xor rows) (packedRows_zero rows)]
  rw [selectedOnehot_all]

/-- The lowbit iteration used to evaluate an arbitrary cached delta gives
    exactly the packed GCM effect of that delta. -/
theorem lowbit_effect_eq_packed {count : Nat} (rows : Fin count → Nat)
    (selection : BitVec 2176) :
    xorSelectedLowbit
      (fun index : Fin 2176 =>
        packedRows rows ((1 : BitVec 2176) <<< index.val))
      selection = packedRows rows selection := by
  rw [xorSelectedLowbit_eq_fold, selected_effect_eq_packed]

end Cryptopals.GCM64SelectedEffect
