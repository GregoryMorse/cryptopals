import GCM64VariableWindow
import Mathlib.LinearAlgebra.Matrix.Rank
import HighestPivotPairedSelector

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000
set_option exponentiation.threshold 4096

/-! Public arithmetic validation of optimized windows. Signature rank is
computed by manual elimination, not supplied as an independence premise. -/
namespace Cryptopals.GCM64OptimizedSelection

open GF128Rabin GCMLengthExtension GCM64CandidateBasis GCM64ControllerRows
open GCM64RankRefinement GCM64PackedGrayWindow GCM64PackedDependency
open GCM64PackedSignatureSpan GCM64RrefNullspace PackedPivotRefinement
open PackedBinaryIndependence

theorem computed_rank_span {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    (CompleteBinaryController.result width source).rank =
      Module.finrank (ZMod 2) (Submodule.span (ZMod 2) (Set.range (unpackMatrix width source))) := by
  let matrix : Matrix (Fin rows) (Fin width) (ZMod 2) := unpackMatrix width source
  have maps : rowMap matrix = matrix.mulVecLin := by
    ext vector row
    rfl
  calc
    _ = Module.finrank (ZMod 2) (LinearMap.range (rowMap matrix)) :=
      (CompleteBinaryController.result_rank_exact width source).symm
    _ = matrix.rank := by rw [maps]; rfl
    _ = _ := matrix.rank_eq_finrank_span_row

theorem computed_independent_iff {rows : Nat} (width : Nat) (source : Fin rows → Nat) :
    LinearIndependent (ZMod 2) (unpackMatrix width source) ↔
      (CompleteBinaryController.result width source).rank = rows := by
  rw [linearIndependent_iff_card_eq_finrank_span]
  simp only [Fintype.card_fin, Set.finrank]
  rw [← computed_rank_span]
  exact eq_comm

abbrev Level := Fin 16

def base : Level := ⟨0, by decide⟩

def forced (level : Level) : Nat := 16 + level.val
def remaining (level : Level) : Nat := 16 - level.val
def width (level : Level) : Nat := remaining level + 1

theorem profile_bounds (level : Level) :
    16 ≤ forced level ∧ forced level ≤ 31 ∧ 1 ≤ remaining level ∧ remaining level ≤ 16 ∧
      forced level + remaining level = 32 ∧ 2 ≤ width level ∧ width level ≤ 17 := by
  have := level.isLt
  simp only [forced, remaining, width]
  omega

def low (level : Level) (output : Fin (forced level)) : Fin 32 :=
  ⟨output.val, by have := profile_bounds level; have := output.isLt; omega⟩

def high (level : Level) (output : Fin (remaining level)) : Fin 32 :=
  ⟨forced level + output.val, by have := profile_bounds level; have := output.isLt; omega⟩

def prefixRows (rows : List Nat) (level : Level) : Fin (forced level * count rows) → Nat :=
  fun index => candidateEquation (low level (finProdFinEquiv.symm index).1)
    (vectors rows (finProdFinEquiv.symm index).2).toNat

def suffixRows (rows : List Nat) (level : Level) : Fin (remaining level * count rows) → Nat :=
  fun index => candidateEquation (high level (finProdFinEquiv.symm index).1)
    (vectors rows (finProdFinEquiv.symm index).2).toNat

def signature (rows : List Nat) (level : Level) : BitVec 2176 → BitVec (remaining level * count rows) :=
  packedRows (suffixRows rows level)

structure Proposal where
  level : Level
  entries : List Nat

def Valid (rows : List Nat) (proposal : Proposal) : Prop :=
  proposal.entries.length = width proposal.level ∧
  (∀ index : Fin proposal.entries.length,
    0 < proposal.entries.get index ∧ proposal.entries.get index < 2 ^ 2176) ∧
  (∀ index : Fin proposal.entries.length, ∀ equation : Fin (forced proposal.level * count rows),
    manualPackedDot 2176 (prefixRows rows proposal.level equation) (proposal.entries.get index) = 0) ∧
  (CompleteBinaryController.result (remaining proposal.level * count rows)
    (fun index : Fin proposal.entries.length =>
      (signature rows proposal.level (BitVec.ofNat 2176 (proposal.entries.get index))).toNat)).rank = width proposal.level

instance validDecidable (rows : List Nat) (proposal : Proposal) : Decidable (Valid rows proposal) := by
  unfold Valid
  infer_instance

def validate (rows : List Nat) (proposal : Proposal) : Bool := decide (Valid rows proposal)

theorem validate_iff (rows : List Nat) (proposal : Proposal) : validate rows proposal = true ↔ Valid rows proposal :=
  by simp [validate]

structure Window (rows : List Nat) where
  proposal : Proposal
  valid : Valid rows proposal

def basis {rows : List Nat} (window : Window rows) : Fin window.proposal.entries.length → Nat :=
  window.proposal.entries.get

theorem window_width {rows : List Nat} (window : Window rows) :
    remaining window.proposal.level < window.proposal.entries.length ∧ window.proposal.entries.length ≤ 17 := by
  have size := window.valid.1
  have bounds := profile_bounds window.proposal.level
  unfold width at size
  omega

theorem validated_independent {rows : List Nat} (window : Window rows) :
    LinearIndependent (ZMod 2) (fun index =>
      bits (signature rows window.proposal.level (BitVec.ofNat 2176 (basis window index)))) := by
  have rank := window.valid.2.2.2
  rw [← window.valid.1] at rank
  have independent := (computed_independent_iff (remaining window.proposal.level * count rows)
    (fun index => (signature rows window.proposal.level
      (BitVec.ofNat 2176 (basis window index))).toNat)).mpr rank
  exact independent

theorem packed_zero_iff {size : Nat} (rows : Fin size → Nat) (vector : BitVec 2176) :
    packedRows rows vector = 0 ↔ ∀ output, dotZ (rows output) vector = 0 := by
  constructor
  · intro zero output
    exact packedRows_zero_has_zero_row rows vector zero output
  · intro zero
    apply BitVec.eq_of_getLsbD_eq_iff.mpr
    intro position inside
    let output : Fin size := ⟨position, inside⟩
    change (packedRows rows vector).getLsbD output.val = (0 : BitVec size).getLsbD output.val
    rw [packedRows_bit, zero]
    simp

theorem dot_effect (value : Nat) (bounded : value < 2 ^ 2176)
    (candidate : GF128Bit.Word) (output : Fin 32) :
    dotZ (candidateEquation output candidate.toNat) (BitVec.ofNat 2176 value) =
      keyEffect value (wordToField candidate) output := by
  rw [← manualPackedDot_eq_dotZ]
  have encoded : (BitVec.ofNat 2176 value).toNat = value := Nat.mod_eq_of_lt bounded
  rw [encoded, GCM64CandidateEffect.packed_tweak_manual_dot_effect, key_effect_word]

theorem prefix_on_basis {rows : List Nat} (window : Window rows) (choice : Fin window.proposal.entries.length) :
    packedRows (prefixRows rows window.proposal.level) (BitVec.ofNat 2176 (basis window choice)) = 0 := by
  apply (packed_zero_iff _ _).mpr
  intro output
  rw [← manualPackedDot_eq_dotZ]
  have encoded : (BitVec.ofNat 2176 (basis window choice)).toNat = basis window choice :=
    Nat.mod_eq_of_lt (window.valid.2.1 choice).2
  have zero : manualPackedDot 2176 (prefixRows rows window.proposal.level output) (basis window choice) = 0 :=
    window.valid.2.2.1 choice output
  rw [encoded, zero, Nat.cast_zero]

theorem prefix_emitted {rows : List Nat} (window : Window rows) (index : Nat)
    (inside : index < 2 ^ window.proposal.entries.length) :
    packedRows (prefixRows rows window.proposal.level)
      (BitVec.ofNat 2176 (GCM64VariableWindow.emitted (basis window) index)) = 0 := by
  have larger : index < 2 ^ 17 := inside.trans_le (Nat.pow_le_pow_right (by decide) (window_width window).2)
  rw [GCM64VariableWindow.emitted, GCM64HostGrayAccumulator.host_nat_eq_selected _ index larger]
  apply GCM64GrayScan.zero_on_selectedTweak _ _ (packedRows_xor _) (packedRows_zero _)
  intro choice
  change packedRows (prefixRows rows window.proposal.level)
    (BitVec.ofNat 2176 (GCM64VariableWindow.padded (basis window) choice)) = 0
  unfold GCM64VariableWindow.padded
  split
  · exact prefix_on_basis window _
  · exact packedRows_zero _

abbrev kernelCount (rows : List Nat) (level : Level) : Nat :=
  (BinaryFreeColumns.freeList (CompleteBinaryController.result 2176 (prefixRows rows level)).pivots).length

def kernel (rows : List Nat) (level : Level) : Fin (kernelCount rows level) → Nat :=
  ComputedBinaryKernel.basis 2176 (prefixRows rows level)

def pairs (rows : List Nat) (level : Level) : List (Nat × Nat) :=
  List.ofFn (fun index => (kernel rows level index,
    (signature rows level (BitVec.ofNat 2176 (kernel rows level index))).toNat))

def chosenPairs (rows : List Nat) (level : Level) : List (Nat × Nat) :=
  (HighestPivotPairedSelector.select (width level)
    (HighestPivotPairedSelector.initial Nat (remaining level * count rows)) (pairs rows level)).selected

def fastProposal (rows : List Nat) (level : Level) : Proposal :=
  ⟨level, (chosenPairs rows level).map Prod.fst⟩

theorem chosen_pair_mem (rows : List Nat) (level : Level) (pair : Nat × Nat)
    (member : pair ∈ chosenPairs rows level) : pair ∈ pairs rows level :=
  (HighestPivotPairedSelector.selected_sublist (remaining level * count rows)
    (width level) (pairs rows level)).subset member

theorem pair_signature (rows : List Nat) (level : Level) (pair : Nat × Nat)
    (member : pair ∈ pairs rows level) :
    pair.2 = (signature rows level (BitVec.ofNat 2176 pair.1)).toNat := by
  obtain ⟨index, rfl⟩ := List.mem_ofFn.mp member
  rfl

theorem fast_entry_kernel (rows : List Nat) (level : Level)
    (choice : Fin (fastProposal rows level).entries.length) :
    ∃ index : Fin (kernelCount rows level), (fastProposal rows level).entries.get choice = kernel rows level index := by
  have member := List.get_mem (fastProposal rows level).entries choice
  change _ ∈ (chosenPairs rows level).map Prod.fst at member
  obtain ⟨pair, selected, equal⟩ := List.mem_map.mp member
  obtain ⟨index, rfl⟩ := List.mem_ofFn.mp (chosen_pair_mem rows level pair selected)
  exact ⟨index, equal.symm⟩

theorem projected_independent {size : Nat} (items : List (Nat × Nat)) (effect : Nat → BitVec size)
    (correct : ∀ pair ∈ items, pair.2 = (effect pair.1).toNat)
    (independent : LinearIndependent (ZMod 2) (HighestPivotPairedSelector.family size items)) :
    LinearIndependent (ZMod 2) (fun choice : Fin (items.map Prod.fst).length =>
      bits (effect ((items.map Prod.fst).get choice))) := by
  have lengthEq : (items.map Prod.fst).length = items.length := List.length_map _
  have same : (fun choice : Fin (items.map Prod.fst).length => bits (effect ((items.map Prod.fst).get choice))) =
      (HighestPivotPairedSelector.family size items ∘ Fin.cast lengthEq) := by
    funext choice
    let pair := items.get (Fin.cast lengthEq choice)
    have source := correct pair (List.get_mem _ _)
    have label : (items.map Prod.fst).get choice = pair.1 := by
      change (items.map Prod.fst).get choice = (items.get (Fin.cast lengthEq choice)).1
      simpa only [List.get_eq_getElem, Fin.val_cast] using
        (List.getElem_map Prod.fst (l := items) (i := choice.val) (h := choice.isLt))
    change unpackBits _ (effect _).toNat = unpackBits _ pair.2
    rw [label, source]
  rw [same]
  exact independent.comp _ (Fin.cast_injective _)

theorem fast_independent (rows : List Nat) (level : Level) :
    LinearIndependent (ZMod 2) (fun choice : Fin (fastProposal rows level).entries.length =>
      bits (signature rows level (BitVec.ofNat 2176 ((fastProposal rows level).entries.get choice)))) := by
  apply projected_independent (chosenPairs rows level) (fun value => signature rows level (BitVec.ofNat 2176 value))
  · intro pair member
    exact pair_signature rows level pair (chosen_pair_mem rows level pair member)
  · exact HighestPivotPairedSelector.selected_originals_independent
      (remaining level * count rows) (width level) (pairs rows level)

theorem fast_valid_of_length (rows : List Nat) (level : Level)
    (size : (fastProposal rows level).entries.length = width level) : Valid rows (fastProposal rows level) := by
  have independent := fast_independent rows level
  refine ⟨size, ?_, ?_, ?_⟩
  · intro choice
    obtain ⟨index, equal⟩ := fast_entry_kernel rows level choice
    refine ⟨?_, equal ▸ ComputedBinaryKernel.basis_bounded 2176 (prefixRows rows level) index⟩
    have nonzero := independent.ne_zero choice
    by_contra notPositive
    have zero : (fastProposal rows level).entries.get choice = 0 := by omega
    apply nonzero
    rw [zero]
    change bits (packedRows (suffixRows rows level) (0 : BitVec 2176)) = 0
    rw [packedRows_zero]
    exact bits_zero _
  · intro choice equation
    obtain ⟨index, equal⟩ := fast_entry_kernel rows level choice
    rw [equal]
    exact ComputedBinaryKernel.basis_manual_dot_zero 2176 (prefixRows rows level) index equation
  · exact ((computed_independent_iff (remaining level * count rows) _).mp independent).trans size

theorem base_prefix (rows : List Nat) : prefixRows rows base = GCM64HostSignatureRows.forcedRows (vectors rows) := rfl

theorem base_suffix (rows : List Nat) : suffixRows rows base = GCM64HostSignatureRows.residualRows (vectors rows) := by
  funext index
  change candidateEquation (high base (finProdFinEquiv.symm index).1) _ =
    candidateEquation (GCM64HostSignatureRows.highOutput (finProdFinEquiv.symm index).1) _
  congr 1
  apply Fin.ext
  exact Nat.add_comm _ _

theorem base_kernel (rows : List Nat) : kernel rows base = GCM64ComputedWindow.kernelVectors (vectors rows) := rfl

theorem base_input_rank (rows : List Nat) (active : 2 ≤ count rows) :
    17 ≤ Module.finrank (ZMod 2)
      (HighestPivotScan.inputSpace (remaining base * count rows) ((pairs rows base).map Prod.snd)) := by
  let candidates := vectors rows
  let selected : Fin 17 → Nat := SourceSelectedWindow64.selectedWindow candidates
    (GCM64ComputedWindow.kernelVectors candidates)
    (GCM64ComputedWindow.computed_window_has_seventeen active candidates (computed_independent rows))
  have independent : LinearIndependent (ZMod 2) (fun choice => bits (signature rows base (BitVec.ofNat 2176 (selected choice)))) := by
    unfold signature
    rw [base_suffix]
    exact SourceSelectedWindow64.selected_window_signature_independent
      candidates (GCM64ComputedWindow.kernelVectors candidates)
      (GCM64ComputedWindow.computed_window_has_seventeen active candidates (computed_independent rows))
  have contained : Submodule.span (ZMod 2) (Set.range
      (fun choice => bits (signature rows base (BitVec.ofNat 2176 (selected choice))))) ≤
      HighestPivotScan.inputSpace (remaining base * count rows) ((pairs rows base).map Prod.snd) := by
    apply Submodule.span_le.mpr
    rintro _ ⟨choice, rfl⟩
    obtain ⟨index, equal⟩ := GCM64RankRefinement.selected_window_from_computed candidates
      (GCM64ComputedWindow.computed_window_has_seventeen active candidates (computed_independent rows)) choice
    change selected choice = GCM64ComputedWindow.kernelVectors candidates index at equal
    change bits (signature rows base (BitVec.ofNat 2176 (selected choice))) ∈ _
    rw [equal]
    let vector := GCM64ComputedWindow.kernelVectors candidates index
    let entry : Nat × Nat := (vector, (signature rows base (BitVec.ofNat 2176 vector)).toNat)
    have entryMem : entry ∈ pairs rows base := by
      apply List.mem_ofFn.mpr
      exact ⟨index, rfl⟩
    have signatureMem : entry.2 ∈ (pairs rows base).map Prod.snd := List.mem_map.mpr ⟨entry, entryMem, rfl⟩
    have unpackMem : unpackBits (remaining base * count rows) entry.2 ∈
        ((pairs rows base).map Prod.snd).map (unpackBits (remaining base * count rows)) :=
      List.mem_map.mpr ⟨entry.2, signatureMem, rfl⟩
    apply Submodule.subset_span
    exact List.mem_toFinset.mpr unpackMem
  have bound := Submodule.finrank_mono contained
  rw [finrank_span_eq_card independent, Fintype.card_fin] at bound
  exact bound

theorem fast_full_of_rank (rows : List Nat) (level : Level)
    (enough : width level ≤ Module.finrank (ZMod 2)
      (HighestPivotScan.inputSpace (remaining level * count rows) ((pairs rows level).map Prod.snd))) :
    (fastProposal rows level).entries.length = width level := by
  rw [fastProposal, List.length_map]
  exact HighestPivotPairedSelector.selected_count_eq_limit _ _ _ enough

def fallback (rows : List Nat) (active : 2 ≤ count rows) : Window rows :=
  ⟨fastProposal rows base, fast_valid_of_length rows base
    (fast_full_of_rank rows base (base_input_rank rows active))⟩

def select (rows : List Nat) (active : 2 ≤ count rows) (preferred : Level) : Window rows :=
  let proposal := fastProposal rows preferred
  if accepted : validate rows proposal = true then ⟨proposal, (validate_iff rows proposal).mp accepted⟩
  else fallback rows active

theorem select_valid (rows : List Nat) (active : 2 ≤ count rows) (preferred : Level) :
    Valid rows (select rows active preferred).proposal := (select rows active preferred).valid

end Cryptopals.GCM64OptimizedSelection
