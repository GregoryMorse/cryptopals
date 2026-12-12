import Rsa39GeneralSampler
import FiniteTwoLossFraction

set_option autoImplicit false
set_option Elab.async false

/-! Generic first-accepted sampler partition, kept symbolic in the
candidate alphabet and table width. -/
namespace Cryptopals.Rsa39UpperTablePartition

open Cryptopals.Rsa39FirstPrimeLaw
open Cryptopals.Rsa39GeneralSampler
open Cryptopals.FiniteTwoLossFraction

theorem success_rejection_partition
    (H M bound : Nat) :
    (successEvent
      (fun raw : Fin (H * (2 * M)) =>
        decide (raw.val % (2 * M) < bound)) 256).card +
      (rawUpperRejectedTable H M bound).card =
        (H * (2 * M)) ^ 256 := by
  classical
  have complement :
      (Finset.univ \ successEvent
          (fun raw : Fin (H * (2 * M)) =>
            decide (raw.val % (2 * M) < bound)) 256) =
        rawUpperRejectedTable H M bound := by
    ext table
    simp only [Finset.mem_sdiff, Finset.mem_univ, true_and,
      successEvent, Finset.mem_filter, not_not]
    exact firstGood_none_iff_upper_table H M bound table
  have partition := accepted_rejected_partition
    (successEvent
      (fun raw : Fin (H * (2 * M)) =>
        decide (raw.val % (2 * M) < bound)) 256)
  rw [complement] at partition
  simpa only [Fintype.card_pi_const, Fintype.card_fin] using partition

end Cryptopals.Rsa39UpperTablePartition
