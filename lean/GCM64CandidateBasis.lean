import GCM64RankRefinement

set_option autoImplicit false
set_option exponentiation.threshold 4096
set_option maxRecDepth 10000

/-! The actual manual kernel vectors, interpreted in the field's bit basis.
No candidate basis, rank certificate or successful trace is supplied. -/
namespace Cryptopals.GCM64CandidateBasis

open GF128Rabin GCMLengthExtension GCM64PackedSignatureSpan GCM64RrefNullspace
open PackedPivotRefinement

noncomputable def bitBasis : Module.Basis (Fin 128) (ZMod 2) GCMField :=
  fieldBasis.reindex (finCongr GF128Polynomial.modulus_natDegree)

noncomputable def coordinates : GCMField ≃ₗ[ZMod 2] (Fin 128 → ZMod 2) :=
  bitBasis.equivFun

theorem coordinates_word (word : GF128Bit.Word) :
    coordinates (wordToField word) = unpackBits 128 word.toNat := by
  funext index
  change bitBasis.repr (wordToField word) index = _
  rw [bitBasis, Module.Basis.repr_reindex_apply]
  change fieldBasis.coord _ (wordToField word) = _
  rw [fieldCoordinate_eq_wordBit]
  simp [GF128Polynomial.bitCoeff, unpackBits, BitVec.testBit_toNat, finCongr]

theorem bit_basis_word (index : Fin 128) :
    bitBasis index = wordToField (inputBitWord index) := by
  rw [bitBasis, Module.Basis.reindex_apply]
  exact (inputBitWord_is_powerBasis _).symm

def count (rows : List Nat) : Nat :=
  (BinaryFreeColumns.freeList (CompleteBinaryController.result 128 rows.get).pivots).length

def vectors (rows : List Nat) : Fin (count rows) → GF128Bit.Word :=
  fun index => BitVec.ofNat 128 (ComputedBinaryKernel.basis 128 rows.get index)

noncomputable def equations (rows : List Nat) :
    GCMField →ₗ[ZMod 2] (Fin rows.length → ZMod 2) :=
  (rowMap (unpackMatrix 128 rows.get)).comp coordinates.toLinearMap

theorem coordinates_vector (rows : List Nat) (index : Fin (count rows)) :
    coordinates (wordToField (vectors rows index)) =
      unpackBits 128 (ComputedBinaryKernel.basis 128 rows.get index) := by
  rw [coordinates_word]
  exact PackedMatrixSemantics.unpack_mod _ _

theorem computed_independent (rows : List Nat) :
    LinearIndependent (ZMod 2) (fun index => wordToField (vectors rows index)) := by
  apply LinearIndependent.of_comp coordinates.toLinearMap
  change LinearIndependent (ZMod 2) (fun index => coordinates (wordToField (vectors rows index)))
  rw [show (fun index => coordinates (wordToField (vectors rows index))) =
    (fun index : Fin (count rows) => unpackBits 128 (ComputedBinaryKernel.basis 128 rows.get index))
    from funext (coordinates_vector rows)]
  exact ComputedBinaryKernel.basis_independent 128 rows.get

theorem computed_spans (rows : List Nat) :
    Submodule.span (ZMod 2) (Set.range (fun index => wordToField (vectors rows index))) =
      LinearMap.ker (equations rows) := by
  have image : coordinates '' Set.range (fun index => wordToField (vectors rows index)) =
      Set.range (fun index => unpackBits 128 (ComputedBinaryKernel.basis 128 rows.get index)) := by
    ext value
    simp only [Set.mem_image, Set.mem_range]
    constructor
    · rintro ⟨_, ⟨index, rfl⟩, rfl⟩
      exact ⟨index, (coordinates_vector rows index).symm⟩
    · rintro ⟨index, rfl⟩
      exact ⟨_, ⟨index, rfl⟩, coordinates_vector rows index⟩
  ext value
  rw [← Submodule.apply_mem_span_image_iff_mem_span
      (f := coordinates.toLinearMap) coordinates.injective]
  change coordinates value ∈ Submodule.span (ZMod 2)
    (coordinates '' Set.range (fun index => wordToField (vectors rows index))) ↔ _
  rw [image, ComputedBinaryKernel.basis_spans_kernel]
  rfl

theorem count_eq_nullity (rows : List Nat) :
    count rows = Module.finrank (ZMod 2) (LinearMap.ker (equations rows)) := by
  rw [← computed_spans]
  simpa only [Fintype.card_fin] using (finrank_span_eq_card (computed_independent rows)).symm

theorem count_le (rows : List Nat) : count rows ≤ 128 := by
  have total := BinaryFreeColumns.computed_count 128 rows.get
  change _ + count rows = 128 at total
  omega

theorem vector_retained (rows : List Nat) (index : Fin (count rows)) :
    wordToField (vectors rows index) ∈ LinearMap.ker (equations rows) := by
  rw [← computed_spans]
  exact Submodule.subset_span ⟨index, rfl⟩

theorem actual_in_span (rows : List Nat) (actual : GF128Bit.Word)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows)) :
    wordToField actual ∈
      Submodule.span (ZMod 2) (Set.range (fun index => wordToField (vectors rows index))) := by
  rwa [computed_spans]

theorem vector_nonzero (rows : List Nat) (index : Fin (count rows)) :
    vectors rows index ≠ 0 := by
  intro zero
  have encoded := congrArg BitVec.toNat zero
  change ComputedBinaryKernel.basis 128 rows.get index % 2 ^ 128 = 0 at encoded
  rw [Nat.mod_eq_of_lt (ComputedBinaryKernel.basis_bounded 128 rows.get index)] at encoded
  exact ComputedBinaryKernel.basis_nonzero 128 rows.get index encoded

end Cryptopals.GCM64CandidateBasis
