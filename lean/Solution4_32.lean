import Solution4_31

/-! Noise recovery is conditional on a separated aggregate score. No network-noise guarantee. -/
namespace Cryptopals.NoisyTiming
open Cryptopals.FixedXor Cryptopals.SingleByteXor Cryptopals.HMACTiming

def pairedDifference (baseline signal candidateNoise controlNoise : Int) : Int :=
  (baseline + signal + candidateNoise) - (baseline + controlNoise)

theorem paired_baseline_cancels (baseline signal candidateNoise controlNoise : Int) :
    pairedDifference baseline signal candidateNoise controlNoise =
      signal + candidateNoise - controlNoise := by
  unfold pairedDifference
  omega

def median (values : List Int) : Int :=
  let sorted := values.mergeSort (· ≤ ·)
  sorted.getD (values.length / 2) 0

theorem constant_samples_median (value : Int) (count : Nat) (positive : 0 < count) :
    median (List.replicate count value) = value := by
  unfold median
  rw [List.mergeSort_of_pairwise]
  · simp only [List.length_replicate]
    have half : count / 2 < count := Nat.div_lt_self positive (by decide)
    simp [List.getD_eq_getElem?_getD, half]
  · exact List.pairwise_replicate.mpr (Or.inr (by simp))

private theorem order_statistic_lower (values : List Int) (index : Nat)
    (inside : index < values.length) (sorted : values.Pairwise (· ≤ ·)) (lower : Int)
    (few : values.countP (fun value => decide (value < lower)) ≤ index) :
    lower ≤ values[index] := by
  by_cases good : lower ≤ values[index]
  · exact good
  · have bad : values[index] < lower := by omega
    have allBelow : (values.take (index + 1)).countP (fun value => decide (value < lower)) =
        (values.take (index + 1)).length := by
      apply List.countP_eq_length.mpr
      intro value member
      obtain ⟨position, bound, same⟩ := List.mem_iff_getElem.mp member
      have small : position ≤ index := by
        simp only [List.length_take] at bound
        omega
      have available : position < values.length := by omega
      have rewriteValue : values[position] = value := by simpa using same
      have ordered : values[position] ≤ values[index] := by
        by_cases equal : position = index
        · subst position
          exact Int.le_refl _
        · exact sorted.rel_getElem_of_lt available inside (by omega)
      simp only [decide_eq_true_eq]
      omega
    have subset := (List.take_sublist (index + 1) values).countP_le
      (p := fun value => decide (value < lower))
    have lengthTake : (values.take (index + 1)).length = index + 1 := by
      rw [List.length_take]
      exact Nat.min_eq_left (by omega)
    omega

private theorem order_statistic_upper (values : List Int) (index : Nat)
    (inside : index < values.length) (sorted : values.Pairwise (· ≤ ·)) (upper : Int)
    (few : values.countP (fun value => decide (upper < value)) < values.length - index) :
    values[index] ≤ upper := by
  by_cases good : values[index] ≤ upper
  · exact good
  · have bad : upper < values[index] := by omega
    have allAbove : (values.drop index).countP (fun value => decide (upper < value)) =
        (values.drop index).length := by
      apply List.countP_eq_length.mpr
      intro value member
      obtain ⟨position, bound, same⟩ := List.mem_iff_getElem.mp member
      have available : index + position < values.length := by
        simp only [List.length_drop] at bound
        omega
      have rewriteValue : values[index + position] = value := by simpa [Nat.add_comm] using same
      have ordered : values[index] ≤ values[index + position] := by
        by_cases equal : position = 0
        · subst position
          simp
        · exact sorted.rel_getElem_of_lt inside available (by omega)
      simp only [decide_eq_true_eq]
      omega
    have subset := (List.drop_sublist index values).countP_le
      (p := fun value => decide (upper < value))
    simp only [List.length_drop] at allAbove
    omega

theorem median_majority_bounds (values : List Int) (lower upper : Int)
    (positive : 0 < values.length)
    (fewBelow : 2 * values.countP (fun value => decide (value < lower)) < values.length)
    (fewAbove : 2 * values.countP (fun value => decide (upper < value)) < values.length) :
    lower ≤ median values ∧ median values ≤ upper := by
  let ordered := values.mergeSort (· ≤ ·)
  have lengthOrdered : ordered.length = values.length := List.length_mergeSort _
  have sortedBool := List.pairwise_mergeSort
    (le := fun a b : Int => decide (a ≤ b))
    (by intro a b c ab bc; simp only [decide_eq_true_eq] at *; omega)
    (by intro a b; simp only [Bool.or_eq_true, decide_eq_true_eq]; omega) values
  have sorted : ordered.Pairwise (· ≤ ·) := by
    apply List.pairwise_iff_getElem.mpr
    intro i j hi hj ij
    exact of_decide_eq_true (sortedBool.rel_getElem_of_lt hi hj ij)
  have inside : values.length / 2 < ordered.length := by
    rw [lengthOrdered]
    exact Nat.div_lt_self positive (by decide)
  have belowCount := (List.mergeSort_perm values (· ≤ ·)).countP_eq
    (fun value => decide (value < lower))
  have aboveCount := (List.mergeSort_perm values (· ≤ ·)).countP_eq
    (fun value => decide (upper < value))
  have lowerFew : ordered.countP (fun value => decide (value < lower)) ≤ values.length / 2 := by
    change (values.mergeSort (· ≤ ·)).countP _ ≤ _
    rw [belowCount]
    omega
  have upperFew : ordered.countP (fun value => decide (upper < value)) < ordered.length - values.length / 2 := by
    rw [lengthOrdered]
    change (values.mergeSort (· ≤ ·)).countP _ < _
    rw [aboveCount]
    omega
  have lowerBound := order_statistic_lower ordered (values.length / 2) inside sorted lower lowerFew
  have upperBound := order_statistic_upper ordered (values.length / 2) inside sorted upper upperFew
  change lower ≤ ordered.getD (values.length / 2) 0 ∧ ordered.getD (values.length / 2) 0 ≤ upper
  simpa only [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem inside, Option.getD_some]
    using And.intro lowerBound upperBound

theorem separated_scores_recover (score : Byte → Int) (correct : Byte)
    (strict : ∀ candidate, candidate ≠ correct → score candidate < score correct) :
    best score 0 keys = correct :=
  best_recovers_unique _ _ _ _ (all_keys correct) strict

theorem bounded_score_error_separates (score : Byte → Int) (correct : Byte)
    (signal baseline error : Int) (gap : 2 * error < signal)
    (correctLower : baseline + signal - error ≤ score correct)
    (wrongUpper : ∀ candidate, candidate ≠ correct → score candidate ≤ baseline + error) :
    best score 0 keys = correct := by
  apply separated_scores_recover
  intro candidate different
  have bound := wrongUpper candidate different
  omega

theorem median_certificate_recovers (samples : Byte → List Int) (correct : Byte)
    (signal baseline error : Int) (gap : 2 * error < signal)
    (correctLower : baseline + signal - error ≤ median (samples correct))
    (wrongUpper : ∀ candidate, candidate ≠ correct → median (samples candidate) ≤ baseline + error) :
    best (fun byte => median (samples byte)) 0 keys = correct :=
  bounded_score_error_separates _ _ _ _ _ gap correctLower wrongUpper

theorem majority_samples_recover (samples : Byte → List Int) (ideal : Byte → Int)
    (correct : Byte) (signal baseline error : Int) (gap : 2 * error < signal)
    (correctSignal : baseline + signal ≤ ideal correct)
    (wrongSignal : ∀ candidate, candidate ≠ correct → ideal candidate ≤ baseline)
    (positive : ∀ candidate, 0 < (samples candidate).length)
    (fewBelow : ∀ candidate, 2 * (samples candidate).countP
      (fun value => decide (value < ideal candidate - error)) < (samples candidate).length)
    (fewAbove : ∀ candidate, 2 * (samples candidate).countP
      (fun value => decide (ideal candidate + error < value)) < (samples candidate).length) :
    best (fun byte => median (samples byte)) 0 keys = correct := by
  apply median_certificate_recovers samples correct signal baseline error gap
  · have bound := (median_majority_bounds (samples correct)
      (ideal correct - error) (ideal correct + error)
      (positive correct) (fewBelow correct) (fewAbove correct)).1
    omega
  · intro candidate different
    have bound := (median_majority_bounds (samples candidate)
      (ideal candidate - error) (ideal candidate + error)
      (positive candidate) (fewBelow candidate) (fewAbove candidate)).2
    have idealBound := wrongSignal candidate different
    omega

theorem zero_signal_cannot_separate (error signal : Int) (nonnegative : 0 ≤ error)
    (noSignal : signal = 0) : ¬ (2 * error < signal) := by omega

def run : IO Unit := IO.println "Noisy timing: paired medians recover when their score gap exceeds aggregate error."
end Cryptopals.NoisyTiming
