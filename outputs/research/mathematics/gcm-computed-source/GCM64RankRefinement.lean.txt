import GCM64ComputedScan
import Mathlib.LinearAlgebra.FiniteDimensional.Lemmas

set_option autoImplicit false
set_option exponentiation.threshold 4096

/-! Strict rank progress from the actual first accepted computed tweak.
The old equations are a linear map, not a supplied successful rank trace.
The candidate-space and correct-observation domain remains explicit. -/
namespace Cryptopals.GCM64RankRefinement

section General

variable {K V W Q : Type*} [Field K]
variable [AddCommGroup V] [Module K V]
variable [AddCommGroup W] [Module K W] [AddCommGroup Q] [Module K Q]

theorem combined_kernel (old : V →ₗ[K] W) (extra : V →ₗ[K] Q) :
    LinearMap.ker (old.prod extra) = LinearMap.ker old ⊓ LinearMap.ker extra := by
  ext value
  change (old value, extra value) = (0, 0) ↔ old value = 0 ∧ extra value = 0
  constructor
  · intro equal
    exact ⟨congrArg Prod.fst equal, congrArg Prod.snd equal⟩
  · rintro ⟨left, right⟩
    rw [left, right]

theorem informative_equations_strict_kernel (old : V →ₗ[K] W) (extra : V →ₗ[K] Q)
    (witness : V) (oldZero : witness ∈ LinearMap.ker old) (detected : extra witness ≠ 0) :
    LinearMap.ker (old.prod extra) < LinearMap.ker old := by
  rw [combined_kernel]
  apply lt_iff_le_not_ge.mpr
  refine ⟨inf_le_left, ?_⟩
  intro includes
  exact detected (includes oldZero).2

theorem informative_equations_lower_nullity [FiniteDimensional K V]
    (old : V →ₗ[K] W) (extra : V →ₗ[K] Q)
    (witness : V) (oldZero : witness ∈ LinearMap.ker old) (detected : extra witness ≠ 0) :
    Module.finrank K (LinearMap.ker (old.prod extra)) < Module.finrank K (LinearMap.ker old) :=
  Submodule.finrank_lt_finrank_of_lt (informative_equations_strict_kernel old extra witness oldZero detected)

theorem informative_equations_raise_rank [FiniteDimensional K V]
    (old : V →ₗ[K] W) (extra : V →ₗ[K] Q)
    (witness : V) (oldZero : witness ∈ LinearMap.ker old) (detected : extra witness ≠ 0) :
    Module.finrank K (LinearMap.range old) < Module.finrank K (LinearMap.range (old.prod extra)) := by
  have lower := informative_equations_lower_nullity old extra witness oldZero detected
  have before := old.finrank_range_add_finrank_ker
  have after := (old.prod extra).finrank_range_add_finrank_ker
  omega

theorem correct_equations_preserve_actual (old : V →ₗ[K] W) (extra : V →ₗ[K] Q)
    (actual : V) (oldZero : actual ∈ LinearMap.ker old) (observation : extra actual = 0) :
    actual ∈ LinearMap.ker (old.prod extra) := by
  rw [combined_kernel]
  exact ⟨oldZero, observation⟩

end General

open GF128Rabin GCM64ComputedWindow GCM64ComputedScan GCM64PackedSignatureEffect

noncomputable def keyEffect (value : Nat) : GCMField →ₗ[ZMod 2] (Fin 32 → ZMod 2) :=
  LinearMap.pi (fun output => GCM64SourceProgress.wordEffectLinear
    (GCM64CandidateEffect.editsOfList (GCM64CandidateEffect.selectedBitsFromTweak value)) output)

theorem key_effect_word (value : Nat) (candidate : GF128Bit.Word) (output : Fin 32) :
    keyEffect value (wordToField candidate) output =
      GCM64UniversalWordWindow.wordEffect
        (GCM64CandidateEffect.editsOfList (GCM64CandidateEffect.selectedBitsFromTweak value))
        candidate output := by
  exact GCM64SourceProgress.wordEffectLinear_word _ output candidate

theorem source_nonzero_detects_candidate {count : Nat}
    (rows : Fin count → GF128Bit.Word) (value : Nat) (bounded : value < 2 ^ 2176)
    (nonzero : sourceRowSignature rows value ≠ 0) :
    ∃ candidate : Fin count, keyEffect value (wordToField (rows candidate)) ≠ 0 := by
  obtain ⟨output, candidate, one⟩ := source_signature_has_word_effect rows value bounded nonzero
  refine ⟨candidate, ?_⟩
  intro zero
  have cell := congrFun zero (GCM64HostSignatureRows.highOutput output)
  rw [key_effect_word, one] at cell
  exact one_ne_zero cell

theorem computed_tweak_bounded {count : Nat}
    (rows : Fin count → GF128Bit.Word) (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => wordToField (rows index)))
    (index : Nat) : tweak rows atLeastTwo independent index < 2 ^ 2176 := by
  exact GCM64HostGrayAccumulator.host_nat_bounded _
    (SourceSelectedWindow64.selected_window_bounded rows (kernelVectors rows)
      (computed_window_has_seventeen atLeastTwo rows independent) (computed_vectors_bounded rows)) index

theorem first_accepted_strict_rank {W : Type*} [AddCommGroup W] [Module (ZMod 2) W]
    {count : Nat} (rows : Fin count → GF128Bit.Word) (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => wordToField (rows index)))
    (old : GCMField →ₗ[ZMod 2] W) (candidatesRetained : ∀ index, wordToField (rows index) ∈ LinearMap.ker old)
    (constraint : BitVec 2176 → BitVec 16)
    (linear : ∀ left right, constraint (left ^^^ right) = constraint left ^^^ constraint right) :
    ∃ index, (scan rows atLeastTwo independent constraint).answer = some index ∧
      (scan rows atLeastTwo independent constraint).queries = index ∧ index ≤ 131071 ∧
      Module.finrank (ZMod 2) (LinearMap.range old) <
        Module.finrank (ZMod 2) (LinearMap.range
          (old.prod (keyEffect (tweak rows atLeastTwo independent index)))) := by
  let _ : Module.Finite (ZMod 2) GCMField := GF128Polynomial.modulus_monic.finite_adjoinRoot
  obtain ⟨index, result, _, cap, _, signature, calls, _⟩ :=
    computed_scan_correct rows atLeastTwo independent constraint linear
  obtain ⟨candidate, detected⟩ := source_nonzero_detects_candidate rows
    (tweak rows atLeastTwo independent index) (computed_tweak_bounded rows atLeastTwo independent index) signature
  exact ⟨index, result, calls, cap, informative_equations_raise_rank old _
    (wordToField (rows candidate)) (candidatesRetained candidate) detected⟩

open GCM64SourceWindow SourceSelectedWindow64 GCM64HostGrayAccumulator GCM64GrayScan
open GCM64HostSignatureRows GCM64PackedGrayWindow GCM64CandidateEffect

theorem selected_window_from_computed {count : Nat}
    (rows : Fin count → GF128Bit.Word)
    (enough : (returnedWindow rows (kernelVectors rows)).length = 17) (choice : Fin 17) :
    ∃ source, selectedWindow rows (kernelVectors rows) enough choice = kernelVectors rows source := by
  have member := SelectedPackedWindow.pairAt_mem (sourcePairs rows (kernelVectors rows))
    (selected_pairs_length rows (kernelVectors rows) enough) choice
  change _ ∈ List.ofFn (fun index : Fin (freeCount rows) =>
    (kernelVectors rows index, sourceRowSignature rows (kernelVectors rows index))) at member
  obtain ⟨source, equal⟩ := List.mem_ofFn.mp member
  exact ⟨source, (congrArg Prod.fst equal).symm⟩

theorem selected_window_forced_zero {count : Nat}
    (rows : Fin count → GF128Bit.Word)
    (enough : (returnedWindow rows (kernelVectors rows)).length = 17) (choice : Fin 17) :
    packedRows (GCM64HostSignatureRows.forcedRows rows)
      (BitVec.ofNat 2176 (selectedWindow rows (kernelVectors rows) enough choice)) = 0 := by
  apply packed_basis_zero (GCM64HostSignatureRows.forcedRows rows)
    (selectedWindow rows (kernelVectors rows) enough)
    (selected_window_bounded rows (kernelVectors rows) enough (computed_vectors_bounded rows))
    ?_ choice
  intro index row
  obtain ⟨source, equal⟩ := selected_window_from_computed rows enough index
  rw [equal, computed_vectors_annihilate]
  rfl

theorem computed_tweak_forced_zero {count : Nat}
    (rows : Fin count → GF128Bit.Word) (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => wordToField (rows index)))
    (index : Nat) (cap : index ≤ 131071) :
    packedRows (GCM64HostSignatureRows.forcedRows rows)
      (BitVec.ofNat 2176 (tweak rows atLeastTwo independent index)) = 0 := by
  have within : index < 2 ^ 17 := by omega
  unfold tweak
  rw [host_nat_eq_selected _ index within]
  exact zero_on_selectedTweak _ _ (packedRows_xor _) (packedRows_zero _)
    (selected_window_forced_zero rows (computed_window_has_seventeen atLeastTwo rows independent)) _

theorem forced_word_effect_zero {count : Nat}
    (rows : Fin count → GF128Bit.Word) (value : Nat) (bounded : value < 2 ^ 2176)
    (zero : packedRows (GCM64HostSignatureRows.forcedRows rows) (BitVec.ofNat 2176 value) = 0)
    (candidate : Fin count) (output : Fin 16) :
    GCM64UniversalWordWindow.wordEffect (editsOfList (selectedBitsFromTweak value))
      (rows candidate) (lowOutput output) = 0 := by
  have rowZero := packedRows_zero_has_zero_row (GCM64HostSignatureRows.forcedRows rows)
    (BitVec.ofNat 2176 value) zero (finProdFinEquiv (output, candidate))
  rw [forcedRows_nested_index] at rowZero
  have encoded : (BitVec.ofNat 2176 value).toNat = value := by
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt bounded]
  have effect := manualPackedDot_eq_dotZ
    (GCM64PackedDependency.candidateEquation (lowOutput output) (rows candidate).toNat)
    (BitVec.ofNat 2176 value)
  rw [encoded, packed_tweak_manual_dot_effect] at effect
  exact effect.trans rowZero

theorem actual_forced_zero_from_span {count : Nat}
    (rows : Fin count → GF128Bit.Word) (actual : GF128Bit.Word)
    (retained : wordToField actual ∈ Submodule.span (ZMod 2) (Set.range (fun i => wordToField (rows i))))
    (value : Nat) (bounded : value < 2 ^ 2176)
    (zero : packedRows (GCM64HostSignatureRows.forcedRows rows) (BitVec.ofNat 2176 value) = 0) :
    packedRows (GCM64PackedGrayWindow.forcedRows actual) (BitVec.ofNat 2176 value) = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro position inside
  let output : Fin 16 := ⟨position, inside⟩
  have wordZero := GCM64SourceProgress.wordEffect_zero_on_candidate_span
    (editsOfList (selectedBitsFromTweak value)) rows actual (lowOutput output) retained
    (fun candidate => forced_word_effect_zero rows value bounded zero candidate output)
  have encoded : (BitVec.ofNat 2176 value).toNat = value := by
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt bounded]
  have effect := manualPackedDot_eq_dotZ
    (GCM64PackedDependency.candidateEquation (lowOutput output) actual.toNat)
    (BitVec.ofNat 2176 value)
  rw [encoded, packed_tweak_manual_dot_effect] at effect
  have dotZero := effect.symm.trans wordZero
  change (packedRows (GCM64PackedGrayWindow.forcedRows actual) _).getLsbD output.val =
    (0 : BitVec 16).getLsbD output.val
  rw [packedRows_bit]
  change decide (dotZ (GCM64PackedDependency.candidateEquation (lowOutput output) actual.toNat)
    (BitVec.ofNat 2176 value) = 1) = (0 : BitVec 16).getLsbD output.val
  simp [dotZero]

def actualConstraint (actual : GF128Bit.Word) : BitVec 2176 → BitVec 16 :=
  packedRows (GCM64PackedGrayWindow.residualRows actual)

theorem actual_constraint_xor (actual : GF128Bit.Word) (left right : BitVec 2176) :
    actualConstraint actual (left ^^^ right) =
      actualConstraint actual left ^^^ actualConstraint actual right := packedRows_xor _ left right

theorem full_tag_zero_key_effect (actual : GF128Bit.Word) (value : Nat)
    (bounded : value < 2 ^ 2176)
    (zero : packedRows (fullRows actual) (BitVec.ofNat 2176 value) = 0) :
    keyEffect value (wordToField actual) = 0 := by
  funext output
  rw [key_effect_word]
  have rowZero := packedRows_zero_has_zero_row (fullRows actual) _ zero output
  have encoded : (BitVec.ofNat 2176 value).toNat = value := by
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt bounded]
  have effect := manualPackedDot_eq_dotZ
    (GCM64PackedDependency.candidateEquation output actual.toNat) (BitVec.ofNat 2176 value)
  rw [encoded, packed_tweak_manual_dot_effect] at effect
  exact effect.trans rowZero

theorem accepted_scan_preserves_actual {count : Nat}
    (rows : Fin count → GF128Bit.Word) (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => wordToField (rows index)))
    (actual : GF128Bit.Word)
    (retained : wordToField actual ∈ Submodule.span (ZMod 2) (Set.range (fun i => wordToField (rows i))))
    (index : Nat)
    (result : (scan rows atLeastTwo independent (actualConstraint actual)).answer = some index) :
    keyEffect (tweak rows atLeastTwo independent index) (wordToField actual) = 0 := by
  have sound := FiniteFirstAccepted.answer_sound _ 1 131071 index result
  have cap : index ≤ 131071 := by omega
  have high : actualConstraint actual
      (BitVec.ofNat 2176 (tweak rows atLeastTwo independent index)) = 0 := by
    simpa only [test, decide_eq_true_eq] using sound.2.2
  have bounded := computed_tweak_bounded rows atLeastTwo independent index
  have low := actual_forced_zero_from_span rows actual retained _ bounded
    (computed_tweak_forced_zero rows atLeastTwo independent index cap)
  exact full_tag_zero_key_effect actual _ bounded (full_tag_zero_of_halves actual _ low high)

theorem first_accepted_preserves_and_progresses {W : Type*} [AddCommGroup W] [Module (ZMod 2) W]
    {count : Nat} (rows : Fin count → GF128Bit.Word) (atLeastTwo : 2 ≤ count)
    (independent : LinearIndependent (ZMod 2) (fun index => wordToField (rows index)))
    (old : GCMField →ₗ[ZMod 2] W) (candidatesRetained : ∀ index, wordToField (rows index) ∈ LinearMap.ker old)
    (actual : GF128Bit.Word)
    (retained : wordToField actual ∈ Submodule.span (ZMod 2) (Set.range (fun i => wordToField (rows i)))) :
    ∃ index, (scan rows atLeastTwo independent (actualConstraint actual)).answer = some index ∧
      (scan rows atLeastTwo independent (actualConstraint actual)).queries = index ∧ index ≤ 131071 ∧
      wordToField actual ∈ LinearMap.ker (old.prod (keyEffect (tweak rows atLeastTwo independent index))) ∧
      Module.finrank (ZMod 2) (LinearMap.range old) <
        Module.finrank (ZMod 2) (LinearMap.range (old.prod (keyEffect (tweak rows atLeastTwo independent index)))) := by
  obtain ⟨index, result, calls, cap, progress⟩ := first_accepted_strict_rank rows atLeastTwo independent old
    candidatesRetained (actualConstraint actual) (actual_constraint_xor actual)
  have oldRetained : wordToField actual ∈ LinearMap.ker old := by
    apply (show Submodule.span (ZMod 2) (Set.range (fun i => wordToField (rows i))) ≤ LinearMap.ker old from ?_) retained
    apply Submodule.span_le.mpr
    rintro _ ⟨candidate, rfl⟩
    exact candidatesRetained candidate
  exact ⟨index, result, calls, cap, correct_equations_preserve_actual old _ _ oldRetained
    (accepted_scan_preserves_actual rows atLeastTwo independent actual retained index result), progress⟩

end Cryptopals.GCM64RankRefinement
