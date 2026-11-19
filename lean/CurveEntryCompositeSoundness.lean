import SEAEntrySampledValue
import CurveEntryRawOrderProbability
import Rsa39StrongQuarter

set_option autoImplicit false
set_option Elab.async false

/-! Large-field Miller–Rabin reliability for the actual bounded predicate.
A composite can fail classification through false acceptance or sampler
exhaustion. The original deterministic small-field branch is separate. -/
namespace Cryptopals.CurveEntryCompositeSoundness

open SEAEntryByteLaw (sourceTable splitTable rawEvent)
open SEAEntrySamplerWork (range)
open SEAEntryAdmissionProbability (MaskTable)
open CurveEntryRawOrderProbability (Draws)
open Rsa39WitnessTable (passingTable passingTable_iff passingTable_card passingSamples)

def lowWords (n rounds cap : Nat) (bytes : Draws n rounds cap) : MaskTable n rounds cap :=
  (splitTable (n - 3) rounds cap bytes).2

theorem row_value (n rounds cap : Nat) (bytes : Draws n rounds cap) (row : Fin rounds)
    (positive : 0 < n - 3) :
    (SEAEntrySamplerWork.compute (n - 3) cap (sourceTable bytes row.val)).value =
      UniformBelowProduct.outputs (n - 3) (range (n - 3)) cap rounds (lowWords n rounds cap bytes) row := by
  have words : List.ofFn (fun column : Fin cap =>
      (SEAEntryByteWork.compute (sourceTable bytes row.val column.val)).value % range (n - 3)) =
      (List.ofFn (lowWords n rounds cap bytes row)).map Fin.val := by
    rw [List.map_ofFn]
    exact congrArg List.ofFn (funext (SEAEntryByteLaw.source_table_mask bytes row))
  rw [SEAEntrySampledValue.sampler_value (n - 3) cap _ positive, words]
  rfl

noncomputable def passingMasks (n rounds cap : Nat) : Finset (MaskTable n rounds cap) :=
  UniformBelowProduct.selectedEvent (n - 3) (range (n - 3)) cap rounds (passingTable n rounds)

theorem sampled_selected_iff (csharp : Bool) (n rounds cap : Nat) (bytes : Draws n rounds cap)
    (positive : 0 < n - 3) :
    (SEAEntryPrimalityWork.sampled csharp n (SEAEntrySplitWork.compute (n - 1)).odd
      (SEAEntrySplitWork.compute (n - 1)).shifts cap rounds rounds (sourceTable bytes)).value = some true ↔
      lowWords n rounds cap bytes ∈ passingMasks n rounds cap := by
  classical
  rw [SEAEntrySampledValue.sampled_success_iff csharp n rounds cap rounds _ (by omega) le_rfl,
    passingMasks, UniformBelowProduct.selected_event_mem]
  constructor
  · intro all
    have answer (row : Fin rounds) : ∃ sample : Fin (n - 3),
        UniformBelowProduct.outputs (n - 3) (range (n - 3)) cap rounds
          (lowWords n rounds cap bytes) row = some sample.val ∧
        Rsa39MillerRabinSource.witnessPass n (2 + sample.val) = true := by
      obtain ⟨value, drawn, passed⟩ := all row.val (by omega) row.isLt
      have within := SEAEntrySamplerWork.compute_some_range (n - 3) cap
        (sourceTable bytes row.val) value drawn
      exact ⟨⟨value, within⟩, (row_value n rounds cap bytes row positive).symm.trans drawn, passed⟩
    choose samples tested using answer
    exact ⟨samples, (passingTable_iff n rounds samples).mpr (fun row => (tested row).2),
      fun row => (tested row).1⟩
  · rintro ⟨samples, passes, answers⟩ index _ upper
    let row : Fin rounds := ⟨index, upper⟩
    exact ⟨(samples row).val, (row_value n rounds cap bytes row positive).trans (answers row),
      (passingTable_iff n rounds samples).mp passes row⟩

theorem large_field_value (csharp : Bool) (n rounds cap : Nat) (table : SEAEntryPrimalityWork.Tables)
    (large : 2 ^ 64 ≤ n) (positive : 0 < rounds) :
    (SEAEntryPrimalityWork.compute csharp n rounds cap table).value =
      if (SEAEntryScreenWork.scan true n SEAEntryScreenWork.small).found then some false else
        (SEAEntryPrimalityWork.sampled csharp n (SEAEntrySplitWork.compute (n - 1)).odd
          (SEAEntrySplitWork.compute (n - 1)).shifts cap rounds rounds table).value := by
  simp only [SEAEntryPrimalityWork.compute, Nat.ne_of_gt positive, ite_false,
    SEAEntrySampledValue.large_screen n (by omega), Nat.not_lt.mpr large]
  by_cases divided : (SEAEntryScreenWork.scan true n SEAEntryScreenWork.small).found = true
  · simp only [divided, ite_true]
  · simp only [divided, Bool.false_eq_true, ite_false]

theorem accepted_mask (csharp : Bool) (n rounds cap : Nat) (bytes : Draws n rounds cap)
    (large : 2 ^ 64 ≤ n) (positive : 0 < rounds)
    (accepted : (SEAEntryPrimalityWork.compute csharp n rounds cap (sourceTable bytes)).value = some true) :
    lowWords n rounds cap bytes ∈ passingMasks n rounds cap := by
  rw [large_field_value csharp n rounds cap _ large positive] at accepted
  split at accepted
  · cases accepted
  · exact (sampled_selected_iff csharp n rounds cap bytes (by omega)).mp accepted

theorem exhausted_mask (csharp : Bool) (n rounds cap : Nat) (bytes : Draws n rounds cap)
    (large : 2 ^ 64 ≤ n) (positive : 0 < rounds)
    (absent : (SEAEntryPrimalityWork.compute csharp n rounds cap (sourceTable bytes)).value = none) :
    lowWords n rounds cap bytes ∈ UniformBelowTransfer.anyFailure
      (n - 3) (range (n - 3)) cap rounds := by
  rw [large_field_value csharp n rounds cap _ large positive] at absent
  split at absent
  · cases absent
  · obtain ⟨index, _, within, missing⟩ :=
      SEAEntrySampledValue.sampled_none csharp n _ _ rounds cap rounds (sourceTable bytes) le_rfl absent
    let row : Fin rounds := ⟨index, within⟩
    exact (UniformBelowTransfer.any_failure_mem _ _ _ _ _).mpr
      ⟨row, (row_value n rounds cap bytes row (by omega)).symm.trans missing⟩

theorem composite_passing_masks_bound (n rounds cap bits : Nat) (large : 3 < n)
    (odd : n % 2 = 1) (composite : ¬n.Prime) (enough : bits ≤ 2 * rounds) :
    (passingMasks n rounds cap).card * 2 ^ bits ≤ Fintype.card (MaskTable n rounds cap) := by
  have positive : 0 < n - 3 := by omega
  have quarter := Rsa39WitnessTable.source_quarter_of_full_quarter n (by omega)
    (Rsa39StrongQuarter.full_source_quarter n (by omega) odd composite)
  rw [UniformBelowTransfer.raw_source_card]
  apply UniformBelowTransfer.selected_budget _ _ _ _ _ (SEAEntryAdmissionProbability.half_range _ positive).1 positive
  rw [passingTable_card]
  calc
    _ ≤ (passingSamples n).card ^ rounds * 2 ^ (2 * rounds) :=
      Nat.mul_le_mul_left _ (Nat.pow_le_pow_right (by decide) enough)
    _ = (4 * (passingSamples n).card) ^ rounds := by
      rw [pow_mul, show (2 : Nat) ^ 2 = 4 by decide, ← mul_pow, Nat.mul_comm]
    _ ≤ _ := Nat.pow_le_pow_left quarter rounds

noncomputable def classificationFailures (csharp : Bool) (n rounds cap : Nat) :
    Finset (Draws n rounds cap) :=
  CurveEntryRawOrderProbability.failures n rounds cap
    (fun table => (SEAEntryPrimalityWork.compute csharp n rounds cap table).value = some (decide n.Prime))

theorem composite_failure_subset (csharp : Bool) (n rounds cap : Nat)
    (large : 2 ^ 64 ≤ n) (positive : 0 < rounds) (composite : ¬n.Prime) :
    classificationFailures csharp n rounds cap ⊆ rawEvent
      (passingMasks n rounds cap ∪ UniformBelowTransfer.anyFailure (n - 3) (range (n - 3)) cap rounds) := by
  classical
  intro bytes member
  have failed : (SEAEntryPrimalityWork.compute csharp n rounds cap (sourceTable bytes)).value ≠ some false := by
    simpa only [classificationFailures, CurveEntryRawOrderProbability.failures, Finset.mem_filter,
      Finset.mem_univ, true_and, composite, decide_false] using member
  rw [SEAEntryByteLaw.mem_raw_event, Finset.mem_union]
  cases outcome : (SEAEntryPrimalityWork.compute csharp n rounds cap (sourceTable bytes)).value with
  | none => exact Or.inr (exhausted_mask csharp n rounds cap bytes large positive outcome)
  | some verdict =>
      cases verdict with
      | false => exact False.elim (failed outcome)
      | true => exact Or.inl (accepted_mask csharp n rounds cap bytes large positive outcome)

theorem large_field_decision_bound (csharp : Bool) (n rounds cap bits slack : Nat)
    (large : 2 ^ 64 ≤ n) (positive : 0 < rounds) (roundBound : rounds ≤ 2 ^ slack)
    (witnessBudget : bits + 1 ≤ 2 * rounds) (sampleBudget : bits + 1 + slack ≤ cap) :
    (classificationFailures csharp n rounds cap).card * 2 ^ bits ≤ Fintype.card (Draws n rounds cap) := by
  classical
  by_cases prime : n.Prime
  · refine CurveEntryRawOrderProbability.raw_failure_bound n rounds cap bits slack _ (fun table => ?_)
      roundBound (by omega)
    simpa only [prime, decide_true] using
      SEAEntryPrimeCompleteness.prime_value_iff csharp n rounds cap table prime positive
  by_cases even : n % 2 = 0
  · have empty : classificationFailures csharp n rounds cap = ∅ := by
      ext bytes
      simp [classificationFailures, CurveEntryRawOrderProbability.failures, prime,
        SEAEntrySampledValue.large_even_rejected csharp n rounds cap (sourceTable bytes) large positive even]
    simp [empty]
  have subset := composite_failure_subset csharp n rounds cap large positive prime
  refine (Nat.mul_le_mul_right _ (Finset.card_le_card subset)).trans ?_
  apply SEAEntryByteLaw.raw_mass_bound
  exact UniformBelowTransfer.two_half_union _ _ bits _
    (composite_passing_masks_bound n rounds cap (bits + 1) (by omega) (by omega) prime witnessBudget)
    (SEAEntryAdmissionProbability.mask_failure_budget (n - 3) rounds cap (bits + 1) slack (by omega)
      roundBound sampleBudget)

theorem large_field_decision_128 (csharp : Bool) (n rounds cap : Nat) (large : 2 ^ 64 ≤ n)
    (lowRounds : 65 ≤ rounds) (highRounds : rounds ≤ 256) (enoughDraws : 137 ≤ cap) :
    (classificationFailures csharp n rounds cap).card * 2 ^ 128 ≤ Fintype.card (Draws n rounds cap) :=
  large_field_decision_bound csharp n rounds cap 128 8 large (by omega) highRounds (by omega) enoughDraws

theorem original_admissions_reject (csharp : Bool) (n : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (table : SEAEntryPrimalityWork.Tables)
    (rejected : (SEAEntryPrimalityWork.compute csharp n rounds cap table).value = some false) :
    (SchoofClassicalAdmissionWork.compute csharp n a b rounds cap table).accepted = false ∧
      (SEAObservationEntryWork.compute csharp n a b raw rounds cap table).accepted = false := by
  constructor <;> apply Bool.eq_false_iff.mpr
  · intro accepted
    have tested := ((SchoofClassicalAdmissionWork.accepted_iff csharp n a b rounds cap table).mp accepted).2
    rw [rejected] at tested
    cases tested
  · intro accepted
    have tested := ((SEAObservationEntryWork.accepted_iff csharp n a b raw rounds cap table).mp accepted).2.1
    rw [rejected] at tested
    cases tested

end Cryptopals.CurveEntryCompositeSoundness
