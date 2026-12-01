import GCM64CandidateBasis
import PackedAffineComplete

set_option autoImplicit false

/-! The finite controller and the packed affine solver may use different
elimination routines. Their ranks, and therefore their nullspace sizes,
agree because they represent the same binary row map. -/
namespace Cryptopals.GCM64PackedCandidateCountBridge

open Cryptopals.GCM64CandidateBasis
open Cryptopals.PackedAffineComplete

theorem controller_packed_rank_eq (rows : List Nat) :
    (Cryptopals.CompleteBinaryController.result 128 rows.get).rank =
      (Cryptopals.PackedAffineController.result 128 rows.get
        (fun _ => 0)).rank := by
  rw [← Cryptopals.CompleteBinaryController.result_rank_exact,
    ← Cryptopals.PackedAffineController.result_rank_exact]
  rfl

theorem candidate_count_eq_packed_basis_length (rows : List Nat) :
    count rows = (basisList 128 rows.get (fun _ => 0)).length := by
  have controller := Cryptopals.BinaryFreeColumns.computed_count 128 rows.get
  have packed := basis_list_count 128 rows.get (fun _ => 0)
  have ranks := controller_packed_rank_eq rows
  change (Cryptopals.CompleteBinaryController.result 128 rows.get).rank +
    count rows = 128 at controller
  omega

end Cryptopals.GCM64PackedCandidateCountBridge
