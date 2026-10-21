import Solution4_31
import Mathlib.Data.List.Sort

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

/-- The Python/C# handwritten insertion-sort route and their library-sort
    route select the same middle order statistic for every observation list. -/
def medianInsertion (values : List Int) : Int :=
  (values.insertionSort (· ≤ ·)).getD (values.length / 2) 0

theorem median_sort_routes_agree (values : List Int) :
    medianInsertion values = median values := by
  simp only [medianInsertion, median, List.mergeSort_eq_insertionSort]

/-- The byte scan updates only for a strict improvement, matching the
    first-maximum tie rule used by both host implementations. -/
theorem best_ties_keep_incumbent (score : Byte → Int)
    (values : List Byte) (incumbent : Byte)
    (ties : ∀ value ∈ values, score value = score incumbent) :
    best score incumbent values = incumbent := by
  induction values generalizing incumbent with
  | nil => rfl
  | cons head tail ih =>
      have equal : score head = score incumbent := ties head (by simp)
      have rest : ∀ value ∈ tail, score value = score incumbent := by
        intro value member
        exact ties value (by simp [member])
      simp only [best]
      have noImprovement : ¬ score incumbent < score head := by omega
      simp only [ite_eq_right noImprovement]
      exact ih incumbent rest

theorem candidate_keys_nodup : keys.Nodup := by decide +kernel

theorem shuffled_round_complete (order : List Byte)
    (permutation : order.Perm keys) (candidate : Byte) :
    candidate ∈ order ∧ order.count candidate = 1 := by
  have member : candidate ∈ order :=
    permutation.mem_iff.mpr (all_keys candidate)
  have nodup : order.Nodup := permutation.nodup_iff.mpr candidate_keys_nodup
  exact ⟨member, List.count_eq_one_of_mem nodup member⟩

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

/-- The host's position loop uses the median table indexed by the bytes
already selected. `remaining` is ghost state for the correctness proof. -/
def recoverByScores (score : List Byte → Byte → Int) :
    (known remaining : List Byte) → List Byte
  | known, [] => known
  | known, _ :: rest =>
      let selected := best (score known) 0 keys
      recoverByScores score (known ++ [selected]) rest

theorem score_gaps_recover (score : List Byte → Byte → Int)
    (expected known remaining : List Byte)
    (sameExpected : expected = known ++ remaining)
    (strict : ∀ knownPrefix correct suffix,
      expected = knownPrefix ++ correct :: suffix →
      ∀ candidate, candidate ≠ correct →
        score knownPrefix candidate < score knownPrefix correct) :
    recoverByScores score known remaining = known ++ remaining := by
  induction remaining generalizing known with
  | nil => simp [recoverByScores]
  | cons correct rest ih =>
      have selected : best (score known) 0 keys = correct :=
        best_recovers_unique _ _ _ _ (all_keys correct)
          (strict known correct rest (by simpa using sameExpected))
      simp only [recoverByScores, selected]
      simpa [List.append_assoc] using
        ih (known ++ [correct]) (by simpa [List.append_assoc] using sameExpected)

/-- One candidate's paired median can deviate by at most `error`; a signal
larger than twice that error gives a unique winner at every position. -/
theorem bounded_medians_recover (score : List Byte → Byte → Int)
    (expected : List Byte) (baseline signal error : Int)
    (gap : 2 * error < signal)
    (correctLower : ∀ knownPrefix correct suffix,
      expected = knownPrefix ++ correct :: suffix →
      baseline + signal - error ≤ score knownPrefix correct)
    (wrongUpper : ∀ knownPrefix correct suffix,
      expected = knownPrefix ++ correct :: suffix →
      ∀ candidate, candidate ≠ correct →
        score knownPrefix candidate ≤ baseline + error) :
    recoverByScores score [] expected = expected := by
  simpa using score_gaps_recover score expected [] expected rfl (by
    intro knownPrefix correct suffix equation candidate different
    have lower := correctLower knownPrefix correct suffix equation
    have upper := wrongUpper knownPrefix correct suffix equation
      candidate different
    omega)

/-- Exact final verification in the implemented virtual service. The
two attempts may use different score tables because sampling continues. -/
def twoAttemptDecision (expected : List Byte)
    (first second : List Byte → Byte → Int) : Option (List Byte) :=
  if recoverByScores first [] expected = expected then some expected
  else if recoverByScores second [] expected = expected then some expected
  else none

theorem two_attempt_sound (expected : List Byte)
    (first second : List Byte → Byte → Int) (answer : List Byte)
    (accepted : twoAttemptDecision expected first second = some answer) :
    answer = expected := by
  by_cases firstCorrect : recoverByScores first [] expected = expected
  · simp [twoAttemptDecision, firstCorrect] at accepted
    exact accepted.symm
  · by_cases secondCorrect : recoverByScores second [] expected = expected
    · simp [twoAttemptDecision, firstCorrect, secondCorrect] at accepted
      exact accepted.symm
    · simp [twoAttemptDecision, firstCorrect, secondCorrect] at accepted

theorem two_attempt_complete_from_first (expected : List Byte)
    (first second : List Byte → Byte → Int)
    (recovered : recoverByScores first [] expected = expected) :
    twoAttemptDecision expected first second = some expected := by
  simp [twoAttemptDecision, recovered]

theorem two_attempt_complete_from_second (expected : List Byte)
    (first second : List Byte → Byte → Int)
    (recovered : recoverByScores second [] expected = expected) :
    twoAttemptDecision expected first second = some expected := by
  by_cases firstCorrect : recoverByScores first [] expected = expected
  · simp [twoAttemptDecision, firstCorrect]
  · simp [twoAttemptDecision, firstCorrect, recovered]

/-- Both Python and C# use 65 paired samples, then 195 on retry. Each
candidate/sample pair makes two measurements; each pass may make one final
verification query. Early accepted tags reduce the count. -/
def cappedQueries (samples attempts tagBytes : Nat) : Nat :=
  (List.range attempts).foldl
    (fun total attempt =>
      total + tagBytes * 256 * samples * (2 * attempt + 1) * 2 + 1) 0

theorem challenge32_query_cap : cappedQueries 65 2 20 = 2662402 := by decide

/-- The statistically configured route uses one pass of 1,025 paired
observations per candidate. Early acceptance only lowers this cap. -/
theorem challenge32_statistical_query_cap :
    cappedQueries 1025 1 20 = 10496001 := by decide

def oneAttemptDecision (expected : List Byte)
    (scores : List Byte → Byte → Int) : Option (List Byte) :=
  if recoverByScores scores [] expected = expected then some expected else none

theorem one_attempt_sound (expected : List Byte)
    (scores : List Byte → Byte → Int) (answer : List Byte)
    (accepted : oneAttemptDecision expected scores = some answer) :
    answer = expected := by
  by_cases recovered : recoverByScores scores [] expected = expected
  · simpa [oneAttemptDecision, recovered] using accepted.symm
  · simp [oneAttemptDecision, recovered] at accepted

theorem one_attempt_total_under_gap
    (expected : List Byte) (scores : List Byte → Byte → Int)
    (baseline signal error : Int) (gap : 2 * error < signal)
    (correctLower : ∀ knownPrefix correct suffix,
      expected = knownPrefix ++ correct :: suffix →
      baseline + signal - error ≤ scores knownPrefix correct)
    (wrongUpper : ∀ knownPrefix correct suffix,
      expected = knownPrefix ++ correct :: suffix →
      ∀ candidate, candidate ≠ correct →
        scores knownPrefix candidate ≤ baseline + error) :
    oneAttemptDecision expected scores = some expected ∧
      cappedQueries 1025 1 20 = 10496001 := by
  have recovered := bounded_medians_recover scores expected baseline signal error
    gap correctLower wrongUpper
  exact ⟨by simp [oneAttemptDecision, recovered],
    challenge32_statistical_query_cap⟩

theorem two_attempt_total_under_second_gap
    (expected : List Byte) (first second : List Byte → Byte → Int)
    (baseline signal error : Int) (gap : 2 * error < signal)
    (correctLower : ∀ knownPrefix correct suffix,
      expected = knownPrefix ++ correct :: suffix →
      baseline + signal - error ≤ second knownPrefix correct)
    (wrongUpper : ∀ knownPrefix correct suffix,
      expected = knownPrefix ++ correct :: suffix →
      ∀ candidate, candidate ≠ correct →
        second knownPrefix candidate ≤ baseline + error) :
    twoAttemptDecision expected first second = some expected ∧
      cappedQueries 65 2 20 = 2662402 := by
  exact ⟨two_attempt_complete_from_second expected first second
      (bounded_medians_recover second expected baseline signal error gap
        correctLower wrongUpper),
    challenge32_query_cap⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
/-- The fixed video's virtual service target, computed by the handwritten
SHA-1/HMAC model rather than imported as an opaque expected digest. -/
theorem timing_lab_tag :
    stateBytes (hmac (ascii "Timing lab secret") (ascii "foo")) =
      [0xc3, 0xee, 0x4d, 0x7e, 0xac, 0x8d, 0xa0, 0x94, 0x50, 0x10,
       0x71, 0x49, 0x7c, 0x73, 0x9e, 0x1b, 0xe0, 0xea, 0x19, 0x2e] := by
  decide +kernel

def run : IO Unit := IO.println "Noisy timing: paired medians recover when their score gap exceeds aggregate error."
end Cryptopals.NoisyTiming
