import GCM64SourceProgress

/-! Encode the seventeen 128-bit ciphertext edits in the same power-major
    2,176-bit integer layout as the Python and C# Challenge 64 hosts. -/
namespace Cryptopals.GCM64PackedEdit

open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64CandidateEffect
open Cryptopals.GCM64PackedDependency

set_option autoImplicit false

def packEdits (edits : Fin 17 → GF128Bit.Word) : Nat :=
  packBooleanRow (fun position : Fin 2176 =>
    (edits (variablePower position)).getLsbD (variableBit position).val)

theorem packEdits_lt (edits : Fin 17 → GF128Bit.Word) :
    packEdits edits < 2 ^ 2176 :=
  packBooleanRow_lt_two_pow _

theorem packEdits_testBit (edits : Fin 17 → GF128Bit.Word)
    (power : Fin 17) (bit : Fin 128) :
    (packEdits edits).testBit (variableIndex power bit).val =
      (edits power).getLsbD bit.val := by
  rw [packEdits, packBooleanRow_testBit]
  simp only [variablePower_index, variableBit_index]

theorem selectedBitsFromPack_mem (edits : Fin 17 → GF128Bit.Word)
    (power : Fin 17) (bit : Fin 128) :
    (power, bit) ∈ selectedBitsFromTweak (packEdits edits) ↔
      (edits power).getLsbD bit.val = true := by
  rw [selectedBitsFromTweak_mem, packEdits_testBit]

theorem packEdits_injective : Function.Injective packEdits := by
  intro left right equal
  funext power
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro bit inside
  have atBit := congrArg
    (fun value : Nat => value.testBit
      (variableIndex power ⟨bit, inside⟩).val) equal
  simpa only [packEdits_testBit] using atBit

theorem singleWordEdit_bit (power index : Fin 17) (delta bit : Fin 128) :
    (singleWordEdit power delta index).getLsbD bit.val =
      decide (index = power ∧ bit = delta) := by
  by_cases samePower : index = power
  · subst index
    simp only [singleWordEdit, ↓reduceIte, inputBitWord,
      BitVec.getLsbD_shiftLeft]
    by_cases sameBit : bit = delta
    · subst bit
      simp
    · have different : bit.val ≠ delta.val :=
        fun equal => sameBit (Fin.ext equal)
      simp [sameBit]
      omega
  · simp [singleWordEdit, samePower]

theorem editsOfList_bit (selected : List (Fin 17 × Fin 128))
    (power : Fin 17) (bit : Fin 128) :
    GF128Polynomial.bitCoeff
        ((editsOfList selected power).getLsbD bit.val) =
      (selected.map fun item =>
        if item = (power, bit) then (1 : ZMod 2) else 0).sum := by
  induction selected with
  | nil => simp [editsOfList, GF128Polynomial.bitCoeff]
  | cons item rest ih =>
      rcases item with ⟨itemPower, itemBit⟩
      simp only [editsOfList, BitVec.getLsbD_xor,
        GF128Polynomial.bitCoeff_xor, List.map_cons,
        List.sum_cons, ih]
      rw [singleWordEdit_bit]
      by_cases same : (itemPower, itemBit) = (power, bit)
      · rcases Prod.mk.inj same with ⟨hp, hb⟩
        subst itemPower
        subst itemBit
        simp [GF128Polynomial.bitCoeff]
      · have different : ¬(power = itemPower ∧ bit = itemBit) := by
          intro ⟨hp, hb⟩
          exact same (by rw [hp, hb])
        simp [same, different, GF128Polynomial.bitCoeff]

theorem selectedBitsFromTweak_nodup (tweak : Nat) :
    (selectedBitsFromTweak tweak).Nodup := by
  unfold selectedBitsFromTweak selectedPositions
  apply List.Nodup.map
    (f := fun position : Fin 2176 =>
      (variablePower position, variableBit position))
  · intro left right equal
    have indexed := congrArg (fun pair : Fin 17 × Fin 128 =>
      variableIndex pair.1 pair.2) equal
    simpa only [variableIndex_components] using indexed
  · exact (List.nodup_finRange 2176).filter _

theorem editsOfList_nodup_bit
    (selected : List (Fin 17 × Fin 128)) (nodup : selected.Nodup)
    (power : Fin 17) (bit : Fin 128) :
    GF128Polynomial.bitCoeff
        ((editsOfList selected power).getLsbD bit.val) =
      if (power, bit) ∈ selected then 1 else 0 := by
  rw [editsOfList_bit,
    ← List.sum_toFinset _ nodup]
  simp

theorem unpack_pack_edits (edits : Fin 17 → GF128Bit.Word) :
    editsOfList (selectedBitsFromTweak (packEdits edits)) = edits := by
  funext power
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro bit inside
  let index : Fin 128 := ⟨bit, inside⟩
  have decoded := editsOfList_nodup_bit
    (selectedBitsFromTweak (packEdits edits))
      (selectedBitsFromTweak_nodup (packEdits edits)) power index
  simp only [selectedBitsFromPack_mem] at decoded
  change GF128Polynomial.bitCoeff
    ((editsOfList (selectedBitsFromTweak (packEdits edits)) power).getLsbD
      index.val) =
        (if (edits power).getLsbD index.val = true then 1 else 0) at decoded
  cases observed : (edits power).getLsbD index.val <;>
    cases actual : (editsOfList
      (selectedBitsFromTweak (packEdits edits)) power).getLsbD index.val <;>
    simp [GF128Polynomial.bitCoeff, observed, actual] at decoded ⊢
  all_goals simp_all [index]

/-- The host's packed dependency dot is exactly the 32-bit GHASH effect of
    the original seventeen-word edit, for every candidate key. -/
theorem packed_edit_effect (edits : Fin 17 → GF128Bit.Word)
    (candidate : GF128Bit.Word) (output : Fin 32) :
    ((manualPackedDot 2176
      (candidateEquation output candidate.toNat) (packEdits edits) : Nat) :
        ZMod 2) =
      Cryptopals.GCM64UniversalWordWindow.wordEffect edits candidate output := by
  rw [packed_tweak_manual_dot_effect, unpack_pack_edits]

/-- The source-word progress edit is represented by a concrete packed host
    tweak whose 32 visible dependency dots vanish on the actual key and
    whose public effect on a surviving candidate is nonzero. -/
theorem universal_packed_progress {n : ℕ}
    (atLeastTwo : 2 ≤ n)
    (candidates : Fin n → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun i => Cryptopals.GF128Rabin.wordToField (candidates i)))
    (actual : GF128Bit.Word)
    (actualInSpan : Cryptopals.GF128Rabin.wordToField actual ∈
      Submodule.span (ZMod 2)
        (Set.range (fun i =>
          Cryptopals.GF128Rabin.wordToField (candidates i)))) :
    ∃ tweak : Nat,
      0 < tweak ∧ tweak < 2 ^ 2176 ∧
      (∀ output : Fin 32,
        ((manualPackedDot 2176
          (candidateEquation output actual.toNat) tweak : Nat) : ZMod 2) = 0) ∧
      (∃ candidate : Fin n, ∃ output : Fin 32,
        ((manualPackedDot 2176
          (candidateEquation output (candidates candidate).toNat) tweak : Nat) :
            ZMod 2) ≠ 0) := by
  obtain ⟨edits, _nonzero, invisible, candidate, output, visible⟩ :=
    Cryptopals.GCM64SourceProgress.universal_source_edit_progress
      atLeastTwo candidates independent actual actualInSpan
  have tweakNonzero : 0 < packEdits edits := by
    by_contra notPositive
    have zero : packEdits edits = 0 := by omega
    have observed := visible
    rw [← packed_edit_effect edits (candidates candidate) output] at observed
    rw [zero, manualPackedDot_eq_bit_sum] at observed
    simp at observed
  refine ⟨packEdits edits, tweakNonzero, packEdits_lt edits,
    ?_, ⟨candidate, output, ?_⟩⟩
  · intro row
    rw [packed_edit_effect]
    exact invisible row
  · rw [packed_edit_effect]
    exact visible

/-- Every independent candidate space of dimension at least two admits
    seventeen in-range packed host tweaks in the fixed sixteen-bit forced
    kernel. Their selected public signatures are the identity matrix. -/
theorem universal_packed_independent_window {n : ℕ}
    (atLeastTwo : 2 ≤ n)
    (candidates : Fin n → GF128Bit.Word)
    (independent : LinearIndependent (ZMod 2)
      (fun i => Cryptopals.GF128Rabin.wordToField (candidates i))) :
    ∃ tweaks : Fin 17 → Nat,
      ∃ slots : Fin 17 → Fin n × Fin 32,
        (∀ choice : Fin 17, 0 < tweaks choice ∧ tweaks choice < 2 ^ 2176) ∧
        (∀ choice : Fin 17, ∀ candidate : Fin n,
          ∀ output : Fin 32, output.val < 16 →
            ((manualPackedDot 2176
              (candidateEquation output (candidates candidate).toNat)
              (tweaks choice) : Nat) : ZMod 2) = 0) ∧
        (∀ choice other : Fin 17,
          ((manualPackedDot 2176
            (candidateEquation (slots other).2
              (candidates (slots other).1).toNat)
            (tweaks choice) : Nat) : ZMod 2) =
              if choice = other then 1 else 0) := by
  obtain ⟨choices, slots, forced, identity⟩ :=
    Cryptopals.GCM64UniversalWordWindow.universal_seventeen_effect_window
      atLeastTwo candidates independent
  refine ⟨fun choice => packEdits (choices choice), slots, ?_, ?_, ?_⟩
  · intro choice
    constructor
    · by_contra notPositive
      change ¬0 < packEdits (choices choice) at notPositive
      have zero : packEdits (choices choice) = 0 := by omega
      have diagonal := identity choice choice
      rw [← packed_edit_effect] at diagonal
      rw [zero, manualPackedDot_eq_bit_sum] at diagonal
      simp at diagonal
    · exact packEdits_lt _
  · intro choice candidate output low
    rw [packed_edit_effect]
    exact forced choice candidate output low
  · intro choice other
    rw [packed_edit_effect]
    exact identity choice other

end Cryptopals.GCM64PackedEdit
