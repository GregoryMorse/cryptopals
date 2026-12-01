import BinaryProvenanceReplay
import PackedAffineController

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Replay the packed affine solver's actual row operations on original-row
provenance masks. The solver processes coefficient columns only, so the
result is a partial-column reduction of the augmented matrix. -/
namespace Cryptopals.PackedAffineProvenance

open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.GCM64RowProvenanceCertificate
open Cryptopals.BinaryRowSpan
open Cryptopals.PackedPivotRefinement
open Cryptopals.BinaryInputPreparation
open Cryptopals.PackedAffineInput
open Cryptopals.CompleteBinaryController
open Cryptopals.BinaryProvenanceReplay

def resultMasks {rows : Nat} (columns : Nat)
    (matrix values : Fin rows → Nat) :
    Fin (kept (columns + 1) (source columns matrix values)).length → Nat :=
  applyMasks (provenanceMask (columns + 1) (source columns matrix values))
    (Cryptopals.PackedAffineController.semantic columns matrix values).operations

theorem result_masks_bounded {rows : Nat} (columns : Nat)
    (matrix values : Fin rows → Nat) (row :
      Fin (kept (columns + 1) (source columns matrix values)).length) :
    resultMasks columns matrix values row < 2 ^ rows := by
  exact masks_bounded rows _ _
    (provenance_mask_bounded (columns + 1) (source columns matrix values)) row

theorem result_provenance {rows : Nat} (columns : Nat)
    (matrix values : Fin rows → Nat) :
    unpackMatrix (columns + 1)
        (Cryptopals.PackedAffineController.result columns matrix values).matrix =
      combinedRows (unpackMatrix (columns + 1) (source columns matrix values))
        (unpackMatrix rows (resultMasks columns matrix values)) := by
  rw [Cryptopals.PackedAffineController.result_executes]
  have maskCoefficients :
      unpackMatrix rows (resultMasks columns matrix values) =
        applyOperations (embedding (columns + 1) (source columns matrix values))
          (Cryptopals.PackedAffineController.semantic columns matrix values).operations := by
    rw [resultMasks, unpack_masks, initial_mask_embedding]
  rw [maskCoefficients, ← operations_combined]
  exact congrArg (fun input => applyOperations input
      (Cryptopals.PackedAffineController.semantic columns matrix values).operations)
    (prepared_combination (columns + 1) (source columns matrix values)).symm

theorem replay_result {rows : Nat} (columns : Nat)
    (matrix values : Fin rows → Nat)
    (row : Fin (kept (columns + 1) (source columns matrix values)).length) :
    recompute (source columns matrix values)
        (resultMasks columns matrix values row) =
      (Cryptopals.PackedAffineController.result columns matrix values).matrix row := by
  apply unpackBits_injective_bounded (columns + 1) _ _
    (recompute_bounded (columns + 1) (source columns matrix values) _
      (source_bounded columns matrix values))
    (Cryptopals.PackedAffineController.result_bounded columns matrix values row)
  exact (unpack_recompute (columns + 1) (source columns matrix values) _).trans
    (congrFun (result_provenance columns matrix values) row).symm

end Cryptopals.PackedAffineProvenance
