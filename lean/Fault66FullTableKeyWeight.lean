import Fault66FullTableRoom
import Rsa39UpperTablePartition

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Relate the exact number of raw tables producing one scalar to the
entire raw-table space, including tables that reject all 256 words. -/
namespace Cryptopals.Fault66FullTableKeyWeight

open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66ScalarSamplerChoice
open Cryptopals.Fault66UniformScalarSampler
open Cryptopals.Fault66FullTableRoom

theorem full_table_key_weight (key : Fin scalarBound) :
    (2 * half) ^ 256 -
        (Cryptopals.Rsa39GeneralSampler.rawUpperRejectedTable
          1 half scalarBound).card =
      scalarBound * (keyTables key).card := by
  have partition :=
    Cryptopals.Rsa39UpperTablePartition.success_rejection_partition
      1 half scalarBound
  have perKey := accepted_key_exact_conditional_count key
  have sameSuccess :
      (Cryptopals.Rsa39FirstPrimeLaw.successEvent
        (fun raw : Fin (1 * (2 * half)) =>
          decide (raw.val % (2 * half) < scalarBound)) 256).card =
      (Cryptopals.Rsa39FirstPrimeLaw.successEvent
        (Cryptopals.Rsa39FirstAcceptedLabel.rawGood
          1 half scalarBound) 256).card := by rfl
  have weight :
      scalarBound * (keyTables key).card =
        (Cryptopals.Rsa39FirstPrimeLaw.successEvent
          (Cryptopals.Rsa39FirstAcceptedLabel.rawGood
            1 half scalarBound) 256).card := perKey
  have combined :
      scalarBound * (keyTables key).card +
          (Cryptopals.Rsa39GeneralSampler.rawUpperRejectedTable
            1 half scalarBound).card =
        (2 * half) ^ 256 := by
    rw [weight, ← sameSuccess]
    simpa only [one_mul] using partition
  omega

end Cryptopals.Fault66FullTableKeyWeight
