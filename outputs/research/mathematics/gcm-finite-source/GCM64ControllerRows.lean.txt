import GCM64CandidateBasis

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 4096

/-! Actual XOR assembly of the new packed key equations and recomputation
of the candidate kernel. The field map is proved from the assembled rows. -/
namespace Cryptopals.GCM64ControllerRows

open GF128Rabin GCMLengthExtension GCM64PackedSignatureSpan GCM64RrefNullspace
open GCM64CandidateBasis GCM64PackedDependency GCM64CandidateEffect GCM64RankRefinement

noncomputable def rowFunctional (row : Nat) : GCMField →ₗ[ZMod 2] ZMod 2 :=
  (LinearMap.proj (0 : Fin 1)).comp (equations [row])

theorem row_functional_apply (row : Nat) (value : GCMField) :
    rowFunctional row value = dot (unpackBits 128 row) (coordinates value) := rfl

theorem row_functional_zero : rowFunctional 0 = 0 := by
  ext value
  simp [row_functional_apply, PackedMatrixSemantics.unpack_zero, dot]

theorem row_functional_xor (left right : Nat) :
    rowFunctional (left ^^^ right) = rowFunctional left + rowFunctional right := by
  ext value
  exact (congrArg (fun row => dot row (coordinates value)) (unpackBits_xor 128 left right)).trans
    (dot_add_rows _ _ _)

theorem single_row_effect (output : Fin 32) (power : Fin 17) (delta : Fin 128) :
    rowFunctional (mapRow output power delta) =
      GCM64SourceProgress.wordEffectLinear (singleWordEdit power delta) output := by
  apply bitBasis.ext
  intro input
  rw [row_functional_apply]
  have unit : coordinates (bitBasis input) = Pi.single input 1 := by
    ext column
    simp [coordinates, Module.Basis.equivFun_self, Pi.single_apply, eq_comm]
  rw [unit, bit_basis_word, GCM64SourceProgress.wordEffectLinear_word]
  simp only [dot, Pi.single_apply, mul_ite, mul_one, mul_zero, Finset.sum_ite_eq',
    Finset.mem_univ, ite_true]
  rw [unpackBits, mapRow_testBit]
  unfold GCM64UniversalWordWindow.wordEffect
  rw [sourceWordMap_singleWordEdit, GCM64SmallCandidateRank.firstThirtyTwoCoordinates_word_bit]
  rfl

def assembledRow (bits : List (Fin 17 × Fin 128)) (output : Fin 32) : Nat :=
  bits.foldl (fun row selected => row ^^^ mapRow output selected.1 selected.2) 0

theorem folded_row_effect (bits : List (Fin 17 × Fin 128)) (output : Fin 32)
    (accumulator : Nat) (value : GCMField) :
    rowFunctional (bits.foldl (fun row selected => row ^^^ mapRow output selected.1 selected.2)
      accumulator) value = rowFunctional accumulator value +
        (bits.map fun selected => GCM64SourceProgress.wordEffectLinear
          (singleWordEdit selected.1 selected.2) output value).sum := by
  induction bits generalizing accumulator with
  | nil => simp
  | cons head tail ih =>
    rw [List.foldl_cons, ih, row_functional_xor]
    simp only [LinearMap.add_apply, single_row_effect, List.map_cons, List.sum_cons]
    abel

theorem assembled_row_effect (tweak : Nat) (value : GCMField) (output : Fin 32) :
    rowFunctional (assembledRow (selectedBitsFromTweak tweak) output) value = keyEffect tweak value output := by
  rw [assembledRow, folded_row_effect, row_functional_zero, LinearMap.zero_apply, zero_add]
  obtain ⟨word, rfl⟩ := wordToField_bijective.surjective value
  simp_rw [GCM64SourceProgress.wordEffectLinear_word]
  rw [key_effect_word, GCM64CandidateEffect.wordEffect_editsOfList]

theorem equations_zero_iff (rows : List Nat) (value : GCMField) :
    equations rows value = 0 ↔ ∀ row ∈ rows, rowFunctional row value = 0 := by
  change rowMap _ (coordinates value) = 0 ↔ _
  rw [rowMap_zero_iff]
  change (∀ index, rowFunctional (rows.get index) value = 0) ↔ _
  exact (List.forall_mem_iff_get (l := rows) (p := fun row => rowFunctional row value = 0)).symm

def append (rows : List Nat) (tweak : Nat) : List Nat :=
  rows ++ List.ofFn (assembledRow (selectedBitsFromTweak tweak))

theorem appended_kernel (rows : List Nat) (tweak : Nat) :
    LinearMap.ker (equations (append rows tweak)) =
      LinearMap.ker ((equations rows).prod (keyEffect tweak)) := by
  ext value
  rw [combined_kernel]
  change equations (append rows tweak) value = 0 ↔ equations rows value = 0 ∧ keyEffect tweak value = 0
  rw [equations_zero_iff, equations_zero_iff]
  constructor
  · intro zero
    refine ⟨fun row member => zero row (List.mem_append_left _ member), ?_⟩
    funext output
    exact (assembled_row_effect tweak value output).symm.trans
      (zero _ (List.mem_append_right _ (List.mem_ofFn.mpr ⟨output, rfl⟩)))
  · rintro ⟨old, extra⟩ row member
    rcases List.mem_append.mp member with before | added
    · exact old row before
    · obtain ⟨output, rfl⟩ := List.mem_ofFn.mp added
      exact (assembled_row_effect tweak value output).trans (congrFun extra output)

theorem recomputed_count_decreases (rows : List Nat) (active : 2 ≤ count rows)
    (actual : GF128Bit.Word) (retained : wordToField actual ∈ LinearMap.ker (equations rows)) :
    ∃ index,
      (GCM64ComputedScan.scan (vectors rows) active (computed_independent rows)
        (GCM64RankRefinement.actualConstraint actual)).answer = some index ∧
      wordToField actual ∈ LinearMap.ker (equations
        (append rows (GCM64ComputedScan.tweak (vectors rows) active (computed_independent rows) index))) ∧
      count (append rows (GCM64ComputedScan.tweak (vectors rows) active (computed_independent rows) index)) <
        count rows := by
  let _ : Module.Finite (ZMod 2) GCMField := GF128Polynomial.modulus_monic.finite_adjoinRoot
  obtain ⟨index, result, _, cap, preserved, progress⟩ := first_accepted_preserves_and_progresses
    (vectors rows) active (computed_independent rows) (equations rows) (vector_retained rows)
    actual (actual_in_span rows actual retained)
  refine ⟨index, result, ?_, ?_⟩
  · rwa [appended_kernel]
  · have previousCount := count_eq_nullity rows
    have nextCount := count_eq_nullity
      (append rows (GCM64ComputedScan.tweak (vectors rows) active (computed_independent rows) index))
    rw [appended_kernel] at nextCount
    have before := (equations rows).finrank_range_add_finrank_ker
    have after := ((equations rows).prod (keyEffect
      (GCM64ComputedScan.tweak (vectors rows) active (computed_independent rows) index))).finrank_range_add_finrank_ker
    omega

end Cryptopals.GCM64ControllerRows
