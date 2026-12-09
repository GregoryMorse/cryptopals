import Fault66JointTableMeasure
import Fault66DirectSampledTrace

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option linter.constructorNameAsVariable false

/-! The exact accepted-table fiber selects the same scalar as the bounded
rejection sampler. No source-distribution premise is used. -/
namespace Cryptopals.Fault66AcceptedTableSampledKey

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66ScalarSamplerChoice
open Cryptopals.Fault66DirectSampledTrace

private abbrev order : Nat := challenge60Order
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

theorem accepted_table_sampled_key
    (key : Fin (order - 1)) (table : RawTable)
    (inFiber : table ∈ keyTables key) :
    sampledKey table = key := by
  have first : Cryptopals.Rsa39FirstPrimeLaw.firstGood goodRaw
      (List.ofFn table) = some (rawOfKey key) := by
    simp only [keyTables, Cryptopals.Rsa39FirstPrimeLaw.outputEvent,
      Finset.mem_filter, Finset.mem_univ, true_and] at inFiber
    exact inFiber
  have goodEq : goodRaw = Cryptopals.Fault66DirectSampledTrace.good := by
    funext raw
    change decide (raw.val % (2 * 2 ^ 124) < order - 1) =
      decide (raw.val < order - 1)
    rw [Nat.mod_eq_of_lt raw.isLt]
  have chosen : chosenRaw table = some (rawOfKey key) := by
    change Cryptopals.Rsa39FirstPrimeLaw.firstGood
      Cryptopals.Fault66DirectSampledTrace.good (List.ofFn table) =
        some (rawOfKey key)
    rw [← goodEq]
    exact first
  apply Fin.ext
  simpa only [rawOfKey] using
    sampled_key_matches_first_good table (rawOfKey key) chosen

end Cryptopals.Fault66AcceptedTableSampledKey
