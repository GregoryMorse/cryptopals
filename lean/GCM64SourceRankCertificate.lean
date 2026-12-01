import GCM64OptimizedSelection
import HighestPivotOutput
import PackedAffineController

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Relate the Python source's highest-pivot row count to the `Valid`
window certificate's independent complete-controller rank. -/
namespace Cryptopals.GCM64SourceRankCertificate

open Cryptopals.GCM64OptimizedSelection
open Cryptopals.HighestPivotScan
open Cryptopals.HighestPivotOutput
open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.PackedMatrixSemantics
open Cryptopals.GCM64RrefNullspace
open Cryptopals.PackedPivotRefinement
open Cryptopals.PackedBinaryIndependence
open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64PackedGrayWindow
open Cryptopals.GCM64PackedDependency
open Cryptopals.GCMLengthExtension

theorem input_space_eq_matrix_range (width : Nat) (inputs : List Nat) :
    inputSpace width inputs =
      Submodule.span (ZMod 2)
        (Set.range (unpackMatrix width inputs.get)) := by
  unfold inputSpace
  congr 1
  ext value
  simp only [Finset.mem_coe, List.mem_toFinset, List.mem_map,
    Set.mem_range]
  constructor
  · rintro ⟨input, member, rfl⟩
    obtain ⟨index, rfl⟩ := List.mem_iff_get.mp member
    exact ⟨index, rfl⟩
  · rintro ⟨index, rfl⟩
    exact ⟨inputs.get index, List.get_mem _ _, rfl⟩

theorem highest_pivot_rank_eq_complete_rank (width : Nat)
    (inputs : List Nat) :
    (independentRows width inputs).length =
      (Cryptopals.CompleteBinaryController.result width inputs.get).rank := by
  have source := (complete_helper width inputs).2.2.1
  rw [input_space_eq_matrix_range] at source
  rw [computed_rank_span]
  exact source

theorem highest_pivot_full_rank_iff (width : Nat)
    (inputs : List Nat) (target : Nat) :
    (independentRows width inputs).length = target ↔
      (Cryptopals.CompleteBinaryController.result width inputs.get).rank =
        target := by
  rw [highest_pivot_rank_eq_complete_rank]

def windowSignatureList (rows : List Nat) (proposal : Proposal) : List Nat :=
  List.ofFn (fun index : Fin proposal.entries.length =>
    (signature rows proposal.level
      (BitVec.ofNat 2176 (proposal.entries.get index))).toNat)

theorem complete_rank_ofFn_get {n : Nat} (width : Nat)
    (source : Fin n → Nat) :
    (Cryptopals.CompleteBinaryController.result width (List.ofFn source).get).rank =
      (Cryptopals.CompleteBinaryController.result width source).rank := by
  have rangeEq :
      Set.range (unpackMatrix width (List.ofFn source).get) =
        Set.range (unpackMatrix width source) := by
    ext value
    constructor
    · rintro ⟨index, rfl⟩
      refine ⟨Fin.cast (by simp) index, ?_⟩
      funext column
      simp [unpackMatrix, Fin.cast]
    · rintro ⟨index, rfl⟩
      refine ⟨Fin.cast (by simp) index, ?_⟩
      funext column
      simp [unpackMatrix, Fin.cast]
  rw [computed_rank_span width (List.ofFn source).get,
    computed_rank_span width source, rangeEq]

theorem valid_of_python_source_checks (rows : List Nat)
    (proposal : Proposal)
    (length : proposal.entries.length = width proposal.level)
    (bounded : ∀ index : Fin proposal.entries.length,
      0 < proposal.entries.get index ∧
        proposal.entries.get index < 2 ^ 2176)
    (forcedZero : ∀ index : Fin proposal.entries.length,
      ∀ equation : Fin (forced proposal.level * count rows),
        manualPackedDot 2176 (prefixRows rows proposal.level equation)
          (proposal.entries.get index) = 0)
    (rankChecked :
      (independentRows (remaining proposal.level * count rows)
        (windowSignatureList rows proposal)).length = width proposal.level) :
    Valid rows proposal := by
  have rank := highest_pivot_rank_eq_complete_rank
    (remaining proposal.level * count rows) (windowSignatureList rows proposal)
  refine ⟨length, bounded, forcedZero, ?_⟩
  have reshaped := complete_rank_ofFn_get
    (remaining proposal.level * count rows)
    (fun index : Fin proposal.entries.length =>
      (signature rows proposal.level
        (BitVec.ofNat 2176 (proposal.entries.get index))).toNat)
  exact reshaped.symm.trans (rank.symm.trans rankChecked)

theorem packed_rank_eq_complete_rank (width : Nat) (inputs : List Nat) :
    (Cryptopals.PackedAffineController.result width inputs.get
      (fun _ => 0)).rank =
        (Cryptopals.CompleteBinaryController.result width inputs.get).rank := by
  rw [← Cryptopals.PackedAffineController.result_rank_exact,
    ← Cryptopals.CompleteBinaryController.result_rank_exact]
  rfl

theorem valid_of_csharp_source_checks (rows : List Nat)
    (proposal : Proposal)
    (length : proposal.entries.length = width proposal.level)
    (bounded : ∀ index : Fin proposal.entries.length,
      0 < proposal.entries.get index ∧
        proposal.entries.get index < 2 ^ 2176)
    (forcedZero : ∀ index : Fin proposal.entries.length,
      ∀ equation : Fin (forced proposal.level * count rows),
        manualPackedDot 2176 (prefixRows rows proposal.level equation)
          (proposal.entries.get index) = 0)
    (rankChecked :
      (Cryptopals.PackedAffineController.result
        (remaining proposal.level * count rows)
        (windowSignatureList rows proposal).get (fun _ => 0)).rank =
          width proposal.level) :
    Valid rows proposal := by
  have same := packed_rank_eq_complete_rank
    (remaining proposal.level * count rows)
    (windowSignatureList rows proposal)
  have pythonRank :
      (independentRows (remaining proposal.level * count rows)
        (windowSignatureList rows proposal)).length = width proposal.level := by
    rw [highest_pivot_rank_eq_complete_rank, ← same]
    exact rankChecked
  exact valid_of_python_source_checks rows proposal
    length bounded forcedZero pythonRank

end Cryptopals.GCM64SourceRankCertificate
