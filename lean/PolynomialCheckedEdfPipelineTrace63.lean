import PolynomialCheckedEdfExecutionTrace63
import PolynomialCheckedSourceSelectorAggregateBitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Lift the single-bucket checked EDF trace over the exact cached-DDF
buckets and square-free layers used by the source factorization pipeline. -/
namespace Cryptopals.PolynomialCheckedEdfPipelineTrace63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open PolynomialFactorPipeline63 PolynomialDdfDegreeBudget63
open PolynomialCheckedEdfExecutionTrace63
open PolynomialCheckedSourceSelectorAggregateBitWork63
open PolynomialCheckedSourceEdfAggregate63

abbrev Layer := SquareFreeSource63.Entry

def bucketsWithWork :
    (entries : List DdfCachedLoop63.Entry) →
    (∀ entry ∈ entries, DdfCachedLoop63.Classified entry) →
    List EDFBucket × Nat
  | [], _ => ([], 0)
  | entry :: rest, classified =>
      let first := classified entry List.mem_cons_self
      let current := runWithWork (bucket entry first)
      let later := bucketsWithWork rest (fun other member =>
        classified other (List.mem_cons_of_mem entry member))
      (current.1.leaves ++ later.1, current.2 + later.2)

theorem buckets_result (entries : List DdfCachedLoop63.Entry)
    (classified : ∀ entry ∈ entries, DdfCachedLoop63.Classified entry) :
    (bucketsWithWork entries classified).1 =
      bucketsRun entries classified := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let later : ∀ other ∈ rest, DdfCachedLoop63.Classified other :=
        fun other member => classified other
          (List.mem_cons_of_mem entry member)
      simp only [bucketsWithWork, bucketsRun]
      rw [run_result, ih later]

theorem buckets_charge (entries : List DdfCachedLoop63.Entry)
    (classified : ∀ entry ∈ entries, DdfCachedLoop63.Classified entry) :
    (bucketsWithWork entries classified).2 =
      ddfSelectorCharges entries classified + ddfCharges entries classified := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let later : ∀ other ∈ rest, DdfCachedLoop63.Classified other :=
        fun other member => classified other
          (List.mem_cons_of_mem entry member)
      have tail := ih later
      simp only [bucketsWithWork, ddfSelectorCharges, ddfCharges]
      rw [run_charge]
      unfold bucketSelectorCharge bucketCharge
      dsimp only
      omega

def layersWithWork :
    (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) →
    List (EDFBucket × Nat) × Nat
  | [], _ => ([], 0)
  | entry :: rest, good =>
      let first := good entry List.mem_cons_self
      let state := stateFor entry first
      let current := bucketsWithWork
        (DdfCachedLoop63.factorDegrees state)
        (DdfCachedLoop63.total_classified state)
      let later := layersWithWork rest (fun other member =>
        good other (List.mem_cons_of_mem entry member))
      (current.1.map (fun leaf => (leaf, entry.2)) ++ later.1,
        current.2 + later.2)

theorem layers_result (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (layersWithWork entries good).1 = layersRun entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ other ∈ rest, SquareFreeSource63.Good other :=
        fun other member => good other
          (List.mem_cons_of_mem entry member)
      simp only [layersWithWork, layersRun]
      rw [buckets_result, ih later]
      rfl

theorem layers_charge (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (layersWithWork entries good).2 =
      layerSelectorCharges entries good + layerCharges entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ other ∈ rest, SquareFreeSource63.Good other :=
        fun other member => good other
          (List.mem_cons_of_mem entry member)
      have tail := ih later
      simp only [layersWithWork, layerSelectorCharges, layerCharges]
      rw [buckets_charge]
      omega

def checkedEdfWithWork (input : SquareFreeSource63.Input) :
    List (EDFBucket × Nat) × Nat :=
  layersWithWork (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem checked_result (input : SquareFreeSource63.Input) :
    (checkedEdfWithWork input).1 = monicRun input := by
  exact layers_result _ _

theorem checked_charge (input : SquareFreeSource63.Input) :
    (checkedEdfWithWork input).2 =
      checkedSourceSelectorBitCharge input +
        checkedSourceEdfCharge input := by
  exact layers_charge _ _

theorem checked_charge_le_degree_four (input : SquareFreeSource63.Input)
    (small : (denote input.value).natDegree ≤ 4) :
    (checkedEdfWithWork input).2 ≤
      2542052761313280 +
        2 * (denote input.value).natDegree *
          localCap (denote input.value).natDegree := by
  rw [checked_charge]
  exact Nat.add_le_add
    (checked_source_selector_bit_charge_le_degree_four input small)
    (checked_source_edf_charge_le_degree input)

end Cryptopals.PolynomialCheckedEdfPipelineTrace63