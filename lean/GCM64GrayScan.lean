import GCMGray
import Mathlib.Data.Fintype.Pigeonhole

/-! Fixed 17-bit Gray-code scan used by the Challenge 64 fallback. -/
namespace Cryptopals.GCM64GrayScan

open Cryptopals.GCMGray

set_option exponentiation.threshold 4096

theorem onehot_bit (selected index : Fin 17) :
    (((1 : BitVec 17) <<< selected.val).getLsbD index.val) =
      decide (index = selected) := by
  simp only [BitVec.getLsbD_shiftLeft]
  by_cases same : index = selected
  · subst index
    simp
  · have different : index.val ≠ selected.val :=
      fun equal => same (Fin.ext equal)
    simp [same]
    omega

private theorem predecessor_bit (selection : BitVec 17)
    (position : Nat) (inside : position < 17) :
    (selection - 1).getLsbD position =
      !(selection.getLsbD position ^^
        decide (∃ earlier < position,
          selection.getLsbD earlier = true)) := by
  change (selection - 1#17).getLsbD position = _
  rw [← BitVec.not_neg selection]
  rw [BitVec.getLsbD_not, BitVec.getLsbD_neg]
  simp [inside]

private theorem encode_bit (selection : BitVec 17) (position : Nat) :
    (encode selection).getLsbD position =
      (selection.getLsbD position ^^
        selection.getLsbD (position + 1)) := by
  simp only [encode, BitVec.getLsbD_xor,
    BitVec.getLsbD_ushiftRight, Nat.add_comm]

private theorem preceding_or_current (selection : BitVec 17)
    (position : Nat) :
    (∃ earlier < position + 1,
      selection.getLsbD earlier = true) ↔
    (∃ earlier < position,
      selection.getLsbD earlier = true) ∨
      selection.getLsbD position = true := by
  constructor
  · rintro ⟨earlier, before, bit⟩
    rcases Nat.lt_succ_iff_lt_or_eq.mp before with earlierBefore | same
    · exact Or.inl ⟨earlier, earlierBefore, bit⟩
    · exact Or.inr (same ▸ bit)
  · rintro (⟨earlier, before, bit⟩ | bit)
    · exact ⟨earlier, Nat.lt_succ_of_lt before, bit⟩
    · exact ⟨position, Nat.lt_succ_self _, bit⟩

theorem gray_difference_lowbit (selection : BitVec 17)
    (nonzero : selection ≠ 0) :
    encode selection ^^^ encode (selection - 1) =
      selection &&& -selection := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  rw [BitVec.getLsbD_xor, encode_bit, encode_bit,
    BitVec.getLsbD_and, BitVec.getLsbD_neg]
  simp only [inside, decide_true, Bool.true_and]
  by_cases nextInside : position + 1 < 17
  · rw [predecessor_bit selection position inside,
      predecessor_bit selection (position + 1) nextInside]
    simp only [preceding_or_current selection position]
    by_cases earlier : ∃ bit < position,
      selection.getLsbD bit = true
    · cases current : selection.getLsbD position <;>
        cases following : selection.getLsbD (position + 1) <;>
        simp_all
    · cases current : selection.getLsbD position <;>
        cases following : selection.getLsbD (position + 1) <;>
        simp_all
  · have last : position = 16 := by omega
    have outOfRange :
        selection.getLsbD (position + 1) = false :=
      BitVec.getLsbD_of_ge selection _ (by omega)
    have precedingOutOfRange :
        (selection - 1).getLsbD (position + 1) = false :=
      BitVec.getLsbD_of_ge _ _ (by omega)
    rw [outOfRange, precedingOutOfRange,
      predecessor_bit selection position inside]
    have existsBit : ∃ bit < 17,
        selection.getLsbD bit = true :=
      ⟨selection.ctz.toNat,
        (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero,
        BitVec.getLsbD_true_ctz_of_ne_zero nonzero⟩
    by_cases earlier : ∃ bit < position,
      selection.getLsbD bit = true
    · cases current : selection.getLsbD position <;> simp_all
    · have current : selection.getLsbD position = true := by
        obtain ⟨bit, bound, on⟩ := existsBit
        by_cases before : bit < position
        · exact False.elim (earlier ⟨bit, before, on⟩)
        · have same : bit = position := by omega
          exact same ▸ on
      simp [earlier, current]

theorem lowbit_is_ctz_bit (selection : BitVec 17)
    (nonzero : selection ≠ 0) :
    selection &&& -selection =
      (1 : BitVec 17) <<< selection.ctz.toNat := by
  have ctzBound : selection.ctz.toNat < 17 :=
    (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero
  let ctzIndex : Fin 17 := ⟨selection.ctz.toNat, ctzBound⟩
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let index : Fin 17 := ⟨position, inside⟩
  change (selection &&& -selection).getLsbD index.val =
    (((1 : BitVec 17) <<< ctzIndex.val).getLsbD index.val)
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

/-- Each positive scan index changes exactly the basis position computed
    by the hosts' trailing-zero/lowest-set-bit operation. -/
theorem gray_step_flip (selection : BitVec 17)
    (nonzero : selection ≠ 0) :
    encode selection =
      encode (selection - 1) ^^^
        ((1 : BitVec 17) <<< selection.ctz.toNat) := by
  have difference := gray_difference_lowbit selection nonzero
  rw [lowbit_is_ctz_bit selection nonzero] at difference
  calc
    encode selection =
        (encode selection ^^^ encode (selection - 1)) ^^^
          encode (selection - 1) := by
            simp [BitVec.xor_assoc]
    _ = encode (selection - 1) ^^^
          ((1 : BitVec 17) <<< selection.ctz.toNat) := by
            rw [difference]
            exact BitVec.xor_comm _ _

/-- The literal loop bounds `1 .. (1 << 17)-1` contain the index for every
    nonzero basis selection exactly once. -/
theorem full_seventeen_scan_covers (choice : BitVec 17)
    (nonzero : choice ≠ 0) :
    ∃ index : Nat, 0 < index ∧ index < 2 ^ 17 ∧
      encode (BitVec.ofNat 17 index) = choice := by
  obtain ⟨index, positive, covered⟩ :=
    every_nonzero_selection_is_enumerated choice nonzero
  refine ⟨index.toNat, BitVec.toNat_pos_of_ne_zero positive,
    index.toFin.isLt, ?_⟩
  simpa using covered

def selectedXor (basis : Fin 17 → BitVec 2176)
    (selection : BitVec 17) :
    List (Fin 17) → BitVec 2176
  | [] => 0
  | index :: rest =>
      (if selection.getLsbD index.val then basis index else 0) ^^^
        selectedXor basis selection rest

def selectedTweak (basis : Fin 17 → BitVec 2176)
    (selection : BitVec 17) : BitVec 2176 :=
  selectedXor basis selection (List.finRange 17)

theorem selectedXor_xor (basis : Fin 17 → BitVec 2176)
    (left right : BitVec 17) (items : List (Fin 17)) :
    selectedXor basis (left ^^^ right) items =
      selectedXor basis left items ^^^ selectedXor basis right items := by
  induction items with
  | nil => simp [selectedXor]
  | cons index rest ih =>
      simp only [selectedXor, BitVec.getLsbD_xor, ih]
      cases first : left.getLsbD index.val <;>
        cases second : right.getLsbD index.val <;>
        simp_all <;> try ac_rfl
      have cancellation (firstRest secondRest selectedBit : BitVec 2176) :
          firstRest ^^^ secondRest =
            selectedBit ^^^ firstRest ^^^ (selectedBit ^^^ secondRest) := by
        calc
          firstRest ^^^ secondRest =
              (selectedBit ^^^ selectedBit) ^^^
                (firstRest ^^^ secondRest) := by simp
          _ = selectedBit ^^^ firstRest ^^^
                (selectedBit ^^^ secondRest) := by ac_rfl
      exact cancellation _ _ _

theorem selectedTweak_xor (basis : Fin 17 → BitVec 2176)
    (left right : BitVec 17) :
    selectedTweak basis (left ^^^ right) =
      selectedTweak basis left ^^^ selectedTweak basis right :=
  selectedXor_xor basis left right _

theorem selectedTweak_zero (basis : Fin 17 → BitVec 2176) :
    selectedTweak basis 0 = 0 := by
  have same := selectedTweak_xor basis (0 : BitVec 17) 0
  simpa using same

private def selectedOnehot (selection : BitVec 17) :
    List (Fin 17) → BitVec 17
  | [] => 0
  | index :: rest =>
      (if selection.getLsbD index.val then
        (1 : BitVec 17) <<< index.val else 0) ^^^
        selectedOnehot selection rest

private theorem selectedOnehot_bit (selection : BitVec 17)
    (items : List (Fin 17)) (nodup : items.Nodup)
    (index : Fin 17) :
    (selectedOnehot selection items).getLsbD index.val =
      (selection.getLsbD index.val && decide (index ∈ items)) := by
  induction items with
  | nil => simp [selectedOnehot]
  | cons head tail ih =>
      obtain ⟨absent, tailNodup⟩ := List.nodup_cons.mp nodup
      rw [selectedOnehot, BitVec.getLsbD_xor, ih tailNodup]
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

private theorem selectedOnehot_all (selection : BitVec 17) :
    selectedOnehot selection (List.finRange 17) = selection := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let index : Fin 17 := ⟨position, inside⟩
  change (selectedOnehot selection (List.finRange 17)).getLsbD
    index.val = selection.getLsbD index.val
  rw [selectedOnehot_bit selection (List.finRange 17)
    (List.nodup_finRange 17) index]
  simp

private theorem signature_selectedXor
    (basis : Fin 17 → BitVec 2176)
    (signature : BitVec 2176 → BitVec 17)
    (signatureXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (signatureZero : signature 0 = 0)
    (signatureBasis : ∀ index : Fin 17,
      signature (basis index) = (1 : BitVec 17) <<< index.val)
    (selection : BitVec 17) (items : List (Fin 17)) :
    signature (selectedXor basis selection items) =
      selectedOnehot selection items := by
  induction items with
  | nil => simpa [selectedXor, selectedOnehot] using signatureZero
  | cons index rest ih =>
      simp only [selectedXor, selectedOnehot, signatureXor, ih]
      cases observed : selection.getLsbD index.val with
      | false =>
          simp only [Bool.false_eq_true, ite_false]
          rw [signatureZero]
      | true =>
          simp [signatureBasis]

theorem onehot_signature_selectedTweak
    (basis : Fin 17 → BitVec 2176)
    (signature : BitVec 2176 → BitVec 17)
    (signatureXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (signatureZero : signature 0 = 0)
    (signatureBasis : ∀ index : Fin 17,
      signature (basis index) = (1 : BitVec 17) <<< index.val)
    (selection : BitVec 17) :
    signature (selectedTweak basis selection) = selection := by
  rw [selectedTweak,
    signature_selectedXor basis signature signatureXor signatureZero
      signatureBasis selection (List.finRange 17),
    selectedOnehot_all]

theorem onehot_signature_injective
    (basis : Fin 17 → BitVec 2176)
    (signature : BitVec 2176 → BitVec 17)
    (signatureXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (signatureZero : signature 0 = 0)
    (signatureBasis : ∀ index : Fin 17,
      signature (basis index) = (1 : BitVec 17) <<< index.val) :
    Function.Injective
      (fun selection : BitVec 17 => signature (selectedTweak basis selection)) := by
  intro left right same
  change signature (selectedTweak basis left) =
    signature (selectedTweak basis right) at same
  rw [onehot_signature_selectedTweak basis signature signatureXor
      signatureZero signatureBasis left,
    onehot_signature_selectedTweak basis signature signatureXor
      signatureZero signatureBasis right] at same
  exact same

theorem zero_on_selectedTweak {count : Nat}
    (basis : Fin 17 → BitVec 2176)
    (effect : BitVec 2176 → BitVec count)
    (effectXor : ∀ left right,
      effect (left ^^^ right) = effect left ^^^ effect right)
    (effectZero : effect 0 = 0)
    (basisZero : ∀ index : Fin 17, effect (basis index) = 0)
    (selection : BitVec 17) :
    effect (selectedTweak basis selection) = 0 := by
  have selectedZero (items : List (Fin 17)) :
      effect (selectedXor basis selection items) = 0 := by
    induction items with
    | nil => simpa [selectedXor] using effectZero
    | cons index rest ih =>
        simp only [selectedXor, effectXor]
        cases observed : selection.getLsbD index.val with
        | false =>
            simp only [Bool.false_eq_true, ite_false]
            rw [effectZero, ih]
            simp
        | true =>
            simp only [ite_true]
            rw [basisZero, ih]
            simp
  exact selectedZero (List.finRange 17)

theorem selectedXor_onehot (basis : Fin 17 → BitVec 2176)
    (selected : Fin 17) (items : List (Fin 17))
    (nodup : items.Nodup) :
    selectedXor basis ((1 : BitVec 17) <<< selected.val) items =
      if selected ∈ items then basis selected else 0 := by
  induction items with
  | nil => simp [selectedXor]
  | cons head tail ih =>
      obtain ⟨absent, tailNodup⟩ := List.nodup_cons.mp nodup
      simp only [selectedXor, onehot_bit]
      by_cases atHead : head = selected
      · subst head
        have tailAbsent : selected ∉ tail := absent
        rw [ih tailNodup]
        simp [tailAbsent]
      · rw [ih tailNodup]
        have reverse : selected ≠ head := Ne.symm atHead
        simp [atHead, reverse]

theorem selectedTweak_onehot (basis : Fin 17 → BitVec 2176)
    (selected : Fin 17) :
    selectedTweak basis ((1 : BitVec 17) <<< selected.val) =
      basis selected := by
  rw [selectedTweak, selectedXor_onehot basis selected
    (List.finRange 17) (List.nodup_finRange 17)]
  simp

/-- The XOR accumulator used by both hosts after scan index `selection`
    equals the previous Gray-code tweak with precisely the ctz-selected
    basis vector toggled. -/
theorem selectedTweak_gray_step (basis : Fin 17 → BitVec 2176)
    (selection : BitVec 17) (nonzero : selection ≠ 0) :
    selectedTweak basis (encode selection) =
      selectedTweak basis (encode (selection - 1)) ^^^
        basis ⟨selection.ctz.toNat, by
          exact (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero⟩ := by
  rw [gray_step_flip selection nonzero, selectedTweak_xor]
  exact congrArg (fun value : BitVec 2176 =>
    selectedTweak basis (encode (selection - 1)) ^^^ value)
      (selectedTweak_onehot basis
        ⟨selection.ctz.toNat, by
          exact (BitVec.ctz_lt_iff_ne_zero (x := selection)).mpr nonzero⟩)

/-- Any acceptable nonzero window choice appears among at most 131,071
    positive scan indices. The predicate can include both tag acceptance and
    the public rank-progress check. -/
theorem scan_finds_acceptable (basis : Fin 17 → BitVec 2176)
    (acceptable : BitVec 2176 → Prop)
    (choice : BitVec 17) (nonzero : choice ≠ 0)
    (accepted : acceptable (selectedTweak basis choice)) :
    ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
      acceptable
        (selectedTweak basis (encode (BitVec.ofNat 17 index))) := by
  obtain ⟨index, positive, bounded, equal⟩ :=
    full_seventeen_scan_covers choice nonzero
  refine ⟨index, positive, ?_, ?_⟩
  · have : 2 ^ 17 = 131072 := by decide
    omega
  · rw [equal]
    exact accepted

/-- A source-shaped rank-certified window has seventeen binary choices and
only sixteen forced tag bits. The exact Gray scan therefore reaches a
nonzero accepted combination that advances the public rank, provided the
window's identity minor certifies progress for each nonzero combination. -/
theorem rank_certified_gray_scan_finds_progress
    (basis : Fin 17 → BitVec 2176)
    (tag : BitVec 2176 → BitVec 16)
    (tagXor : ∀ left right,
      tag (left ^^^ right) = tag left ^^^ tag right)
    (progress : BitVec 2176 → Prop)
    (rankCertified : ∀ choice : BitVec 17, choice ≠ 0 →
      progress (selectedTweak basis choice)) :
    ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
      tag (selectedTweak basis (encode (BitVec.ofNat 17 index))) = 0 ∧
      progress (selectedTweak basis (encode (BitVec.ofNat 17 index))) := by
  let observed : Fin (2 ^ 17) → Fin (2 ^ 16) :=
    fun index => (tag (selectedTweak basis (BitVec.ofFin index))).toFin
  have smaller : Fintype.card (Fin (2 ^ 16)) <
      Fintype.card (Fin (2 ^ 17)) := by
    simp only [Fintype.card_fin]
    decide
  obtain ⟨leftIndex, rightIndex, different, sameFin⟩ :=
    Fintype.exists_ne_map_eq_of_card_lt observed smaller
  let left := BitVec.ofFin leftIndex
  let right := BitVec.ofFin rightIndex
  have distinct : left ≠ right := by
    intro equal
    exact different (by
      have sameIndex := congrArg BitVec.toFin equal
      simpa [left, right] using sameIndex)
  have sameTag : tag (selectedTweak basis left) =
      tag (selectedTweak basis right) := by
    apply BitVec.eq_of_toFin_eq
    exact sameFin
  let choice := left ^^^ right
  have nonzero : choice ≠ 0 := by
    intro zero
    exact distinct (BitVec.xor_eq_zero_iff.mp zero)
  have accepted : tag (selectedTweak basis choice) = 0 := by
    change tag (selectedTweak basis (left ^^^ right)) = 0
    rw [selectedTweak_xor, tagXor]
    rw [sameTag]
    exact BitVec.xor_self
  obtain ⟨index, positive, bounded, found⟩ :=
    scan_finds_acceptable basis
      (fun tweak => tag tweak = 0 ∧ progress tweak)
      choice nonzero ⟨accepted, rankCertified choice nonzero⟩
  exact ⟨index, positive, bounded, found.1, found.2⟩

/-- The identity minor of a selected window yields an injective public
signature map. This is the convenient interface for the source-word window
certificate: the Gray scan's accepted choice necessarily changes that
public signature. -/
theorem injective_signature_gray_scan_finds_progress
    (basis : Fin 17 → BitVec 2176)
    (tag : BitVec 2176 → BitVec 16)
    (tagXor : ∀ left right,
      tag (left ^^^ right) = tag left ^^^ tag right)
    (signature : BitVec 2176 → BitVec 17)
    (signatureZero : signature 0 = 0)
    (signatureInjective : Function.Injective
      (fun choice : BitVec 17 => signature (selectedTweak basis choice))) :
    ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
      tag (selectedTweak basis (encode (BitVec.ofNat 17 index))) = 0 ∧
      signature (selectedTweak basis
        (encode (BitVec.ofNat 17 index))) ≠ 0 := by
  apply rank_certified_gray_scan_finds_progress basis tag tagXor
    (fun tweak => signature tweak ≠ 0)
  intro choice nonzero zeroSignature
  have atZero : signature (selectedTweak basis (0 : BitVec 17)) = 0 := by
    rw [selectedTweak_zero, signatureZero]
  have same : signature (selectedTweak basis choice) =
      signature (selectedTweak basis (0 : BitVec 17)) := by
    rw [zeroSignature, atZero]
  exact nonzero (signatureInjective same)

/-- The selected window's identity minor supplies the injection premise,
so its actual Gray scan finds an accepted rank-advancing tweak. -/
theorem onehot_signature_gray_scan_finds_progress
    (basis : Fin 17 → BitVec 2176)
    (tag : BitVec 2176 → BitVec 16)
    (tagXor : ∀ left right,
      tag (left ^^^ right) = tag left ^^^ tag right)
    (signature : BitVec 2176 → BitVec 17)
    (signatureXor : ∀ left right,
      signature (left ^^^ right) = signature left ^^^ signature right)
    (signatureZero : signature 0 = 0)
    (identityMinor : ∀ index : Fin 17,
      signature (basis index) = (1 : BitVec 17) <<< index.val) :
    ∃ index : Nat, 0 < index ∧ index ≤ 131071 ∧
      tag (selectedTweak basis (encode (BitVec.ofNat 17 index))) = 0 ∧
      signature (selectedTweak basis
        (encode (BitVec.ofNat 17 index))) ≠ 0 := by
  exact injective_signature_gray_scan_finds_progress basis tag tagXor
    signature signatureZero
    (onehot_signature_injective basis signature signatureXor
      signatureZero identityMinor)

end Cryptopals.GCM64GrayScan
