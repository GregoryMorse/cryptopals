import BinaryComputedPivotCertificate
import GCM64PackedSolverFallback

set_option autoImplicit false
set_option maxRecDepth 20000

/-! The computed homogeneous basis and computed pivot provenance jointly pass
the finite source-shaped certificate on every candidate list. -/
namespace Cryptopals.GCM64ComputedBasisCertificate

open Cryptopals.GCM64PackedSolverFallback
open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64PackedSignatureSpan
open Cryptopals.GCM64RrefNullspace
open Cryptopals.BinaryComputedPivotCertificate
open Cryptopals.PackedAffineKernel
open Cryptopals.BinaryFreeColumns
open Cryptopals.GCMLengthExtension

theorem forced_matrix_bounded (rows : List Nat)
    (row : Fin (16 * count rows)) : forcedMatrix rows row < 2 ^ 2176 := by
  unfold forcedMatrix Cryptopals.GCM64HostSignatureRows.forcedRows
    Cryptopals.GCM64PackedDependency.candidateEquation
  exact packBooleanRow_lt_two_pow _

theorem two_computed_ranks_agree (rows : List Nat) :
    (Cryptopals.CompleteBinaryController.result 2176
      (forcedMatrix rows)).rank = (solverState rows).rank := by
  have complete := Cryptopals.CompleteBinaryController.result_rank_exact
    2176 (forcedMatrix rows)
  have affine := Cryptopals.PackedAffineController.result_rank_exact
    2176 (forcedMatrix rows) (fun _ => 0)
  change Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (fun row => unpackBits 2176
        (forcedMatrix rows row)))) =
      (Cryptopals.CompleteBinaryController.result 2176
        (forcedMatrix rows)).rank at complete
  exact complete.symm.trans affine

theorem solver_free_columns_nodup (rows : List Nat) :
    (List.ofFn (fun index => (solverFreeColumns rows index).val)).Nodup := by
  apply List.nodup_ofFn.mpr
  intro left right same
  apply free_index_injective (pivots (solverState rows) (solverPrefix rows))
  exact Fin.ext same

theorem solver_certificate_accepts (rows : List Nat) :
    Cryptopals.BinaryKernelCertificate.check (forcedMatrix rows)
      (computedData (forcedMatrix rows) (solverFreeColumns rows)
        (solverBasis rows)) = true := by
  apply computed_check
  · exact forced_matrix_bounded rows
  · rw [two_computed_ranks_agree]
    exact rank_nullity (solverState rows) (solverPrefix rows)
  · exact solver_free_columns_nodup rows
  · exact solver_basis_bounded rows
  · exact solver_basis_free_bit rows
  · exact solver_basis_annihilates rows

end Cryptopals.GCM64ComputedBasisCertificate
