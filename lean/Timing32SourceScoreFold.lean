import Timing32SourceHost
import Timing32SourceOrder

/-! The host appends one paired observation to the visited candidate's
score list. These lemmas turn the mutable byte-indexed append loop into the
round-indexed source samples used by the median theorem. -/
namespace Cryptopals.NoisyTimingBudget

open Cryptopals.FixedXor Cryptopals.HMACTiming Cryptopals.NoisyTiming
open MeasureTheory ProbabilityTheory
open scoped ENNReal

set_option maxRecDepth 2048

def appendScoreValues (scores : Byte → List ℤ)
    (visits : List (Byte × ℤ)) : Byte → List ℤ :=
  visits.foldl (fun table visit =>
    Function.update table visit.1 (table visit.1 ++ [visit.2])) scores

theorem append_score_values_correct (scores : Byte → List ℤ)
    (visits : List (Byte × ℤ)) (candidate : Byte) :
    appendScoreValues scores visits candidate =
      scores candidate ++
        (visits.filter (fun visit => visit.1 = candidate)).map Prod.snd := by
  induction visits generalizing scores with
  | nil => simp [appendScoreValues]
  | cons visit rest ih =>
      simp only [appendScoreValues, List.foldl_cons]
      change appendScoreValues
        (Function.update scores visit.1 (scores visit.1 ++ [visit.2]))
        rest candidate = _
      rw [ih]
      by_cases same : visit.1 = candidate
      · subst candidate
        simp [Function.update_self]
      · have different : candidate ≠ visit.1 := Ne.symm same
        simp [Function.update_of_ne different, same]

def sourceRoundVisits (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) : List (Byte × ℤ) :=
  List.ofFn (fun slot : Fin 256 =>
    (sourceRoundOrder table position round slot,
      sourcePairNoise table position round slot))

private theorem nodup_all_equal_singleton {α : Type*} [DecidableEq α]
    (items : List α) (target : α)
    (nodup : items.Nodup) (member : target ∈ items)
    (all : ∀ item ∈ items, item = target) : items = [target] := by
  cases items with
  | nil => simp at member
  | cons head tail =>
      have headEq : head = target := all head (by simp)
      subst head
      cases tail with
      | nil => rfl
      | cons second rest =>
          have secondEq : second = target := all second (by simp)
          subst second
          simp at nodup

private theorem equiv_round_candidate_filter
    (order : Fin 256 ≃ Byte) (value : Fin 256 → ℤ)
    (candidate : Byte) :
    (List.ofFn (fun slot : Fin 256 => (order slot, value slot))).filter
      (fun visit => visit.1 = candidate) =
      [(candidate, value (order.symm candidate))] := by
  classical
  let target : Byte × ℤ :=
    (candidate, value (order.symm candidate))
  have injective : Function.Injective
      (fun slot : Fin 256 => (order slot, value slot)) := by
    intro left right equal
    have keys : order left = order right :=
      congrArg (fun pair : Byte × ℤ => pair.1) equal
    exact order.injective keys
  have nodupVisits : (List.ofFn
      (fun slot : Fin 256 => (order slot, value slot))).Nodup := by
    exact List.nodup_ofFn.mpr injective
  have nodupFilter : ((List.ofFn
      (fun slot : Fin 256 => (order slot, value slot))).filter
      (fun visit => visit.1 = candidate)).Nodup := nodupVisits.filter _
  have member : target ∈ (List.ofFn
      (fun slot : Fin 256 => (order slot, value slot))).filter
      (fun visit => visit.1 = candidate) := by
    apply List.mem_filter.mpr
    constructor
    · apply List.mem_ofFn.mpr
      exact ⟨order.symm candidate, by simp [target]⟩
    · simp [target]
  have all : ∀ visit ∈ (List.ofFn
      (fun slot : Fin 256 => (order slot, value slot))).filter
      (fun visit => visit.1 = candidate), visit = target := by
    intro visit inside
    obtain ⟨inVisits, key⟩ := List.mem_filter.mp inside
    obtain ⟨slot, equal⟩ := List.mem_ofFn.mp inVisits
    have slotEq : slot = order.symm candidate := by
      have keyEq : order slot = candidate := by
        exact (congrArg (fun pair : Byte × ℤ => pair.1) equal).trans
          (of_decide_eq_true key)
      exact order.injective (by simpa using keyEq)
    subst slot
    simpa [target] using equal.symm
  have result := nodup_all_equal_singleton _ target nodupFilter member all
  exact result

theorem source_round_candidate_filter (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (candidate : Byte) :
    (sourceRoundVisits table position round).filter
      (fun visit => visit.1 = candidate) =
      [(candidate, sourcePairNoise table position round
        (sourceTableCandidateSlots table position candidate round))] := by
  unfold sourceRoundVisits sourceTableCandidateSlots sourcePositionOrders
  exact equiv_round_candidate_filter
    (sourceRoundOrder table position round)
    (sourcePairNoise table position round) candidate

theorem source_round_append_value (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025)
    (scores : Byte → List ℤ) (candidate : Byte) :
    appendScoreValues scores (sourceRoundVisits table position round) candidate =
      scores candidate ++
        [sourcePairNoise table position round
          (sourceTableCandidateSlots table position candidate round)] := by
  rw [append_score_values_correct,
    source_round_candidate_filter]
  rfl

def sourceScoresAfterRounds (table : SourceResidueTable)
    (position : Fin 20) (rounds : List (Fin 1025))
    (scores : Byte → List ℤ) : Byte → List ℤ :=
  rounds.foldl (fun tableScores round =>
    appendScoreValues tableScores (sourceRoundVisits table position round)) scores

theorem source_scores_after_rounds_correct (table : SourceResidueTable)
    (position : Fin 20) (rounds : List (Fin 1025))
    (scores : Byte → List ℤ) (candidate : Byte) :
    sourceScoresAfterRounds table position rounds scores candidate =
      scores candidate ++ rounds.map (fun round =>
        sourcePairNoise table position round
          (sourceTableCandidateSlots table position candidate round)) := by
  induction rounds generalizing scores with
  | nil => simp [sourceScoresAfterRounds]
  | cons round rest ih =>
      simp only [sourceScoresAfterRounds, List.foldl_cons,
        List.map_cons]
      change sourceScoresAfterRounds table position rest
        (appendScoreValues scores (sourceRoundVisits table position round))
        candidate = _
      rw [ih, source_round_append_value]
      simp only [List.append_assoc, List.singleton_append]

theorem source_full_scores_eq_samples (table : SourceResidueTable)
    (position : Fin 20) (candidate : Byte) :
    sourceScoresAfterRounds table position (List.finRange 1025)
      (fun _ => []) candidate =
      sourceNoiseSamples table position candidate := by
  rw [source_scores_after_rounds_correct]
  simp only [List.nil_append, sourceNoiseSamples, List.ofFn_eq_map]

private theorem ofFn_byte_equiv_eq_list (order : List Byte)
    (length : order.length = 256)
    (once : ∀ candidate : Byte, order.count candidate = 1) :
    List.ofFn ((finCongr length.symm).trans
      (List.getEquivOfForallCountEqOne order once)) = order := by
  apply List.ext_getElem
  · simp only [List.length_ofFn, length]
  · intro index left right
    simp only [List.getElem_ofFn, Equiv.trans_apply,
      List.getEquivOfForallCountEqOne_apply]
    rfl

theorem source_round_order_matches_shuffle (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) :
    List.ofFn (sourceRoundOrder table position round) =
      (timingShuffleOrder (sourceRoundWords table position round)).toList.map
        (BitVec.ofNat 8) := by
  let words := sourceRoundWords table position round
  have hwords := source_round_words_length table position round
  have length := Cryptopals.NoisyTiming.byte_order_length words hwords
  have once := Cryptopals.NoisyTiming.timing_shuffle_byte_candidate_once
    words hwords
  exact ofFn_byte_equiv_eq_list _ length once

theorem source_round_visits_match_host_order (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) :
    (sourceRoundVisits table position round).map Prod.fst =
      (timingShuffleOrder (sourceRoundWords table position round)).toList.map
        (BitVec.ofNat 8) := by
  simpa only [sourceRoundVisits, List.map_ofFn, Function.comp_def,
    Prod.fst] using
    source_round_order_matches_shuffle table position round

def sourceObservedVisits (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025)
    (ideal : Byte → ℤ) : List (Byte × ℤ) :=
  List.ofFn (fun slot : Fin 256 =>
    let candidate := sourceRoundOrder table position round slot
    (candidate, ideal candidate + sourcePairNoise table position round slot))

theorem source_observed_round_append (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (ideal : Byte → ℤ)
    (scores : Byte → List ℤ) (candidate : Byte) :
    appendScoreValues scores
      (sourceObservedVisits table position round ideal) candidate =
      scores candidate ++ [ideal candidate +
        sourcePairNoise table position round
          (sourceTableCandidateSlots table position candidate round)] := by
  rw [append_score_values_correct]
  have filter := equiv_round_candidate_filter
    (sourceRoundOrder table position round)
    (fun slot => ideal (sourceRoundOrder table position round slot) +
      sourcePairNoise table position round slot) candidate
  unfold sourceObservedVisits
  rw [filter]
  simp only [List.map_singleton, sourceTableCandidateSlots,
    sourcePositionOrders, Equiv.apply_symm_apply]

def sourceObservedScoresAfterRounds (table : SourceResidueTable)
    (position : Fin 20) (ideal : Byte → ℤ)
    (rounds : List (Fin 1025)) (scores : Byte → List ℤ) :
    Byte → List ℤ :=
  rounds.foldl (fun tableScores round =>
    appendScoreValues tableScores
      (sourceObservedVisits table position round ideal)) scores

theorem source_observed_scores_after_rounds_correct
    (table : SourceResidueTable) (position : Fin 20)
    (ideal : Byte → ℤ) (rounds : List (Fin 1025))
    (scores : Byte → List ℤ) (candidate : Byte) :
    sourceObservedScoresAfterRounds table position ideal rounds scores
        candidate =
      scores candidate ++ rounds.map (fun round => ideal candidate +
        sourcePairNoise table position round
          (sourceTableCandidateSlots table position candidate round)) := by
  induction rounds generalizing scores with
  | nil => simp [sourceObservedScoresAfterRounds]
  | cons round rest ih =>
      simp only [sourceObservedScoresAfterRounds, List.foldl_cons,
        List.map_cons]
      change sourceObservedScoresAfterRounds table position ideal rest
        (appendScoreValues scores (sourceObservedVisits table position round ideal))
        candidate = _
      rw [ih, source_observed_round_append]
      simp only [List.append_assoc, List.singleton_append]

theorem source_observed_full_scores_eq_model
    (table : SourceResidueTable) (position : Fin 20)
    (ideal : Byte → ℤ) (candidate : Byte) :
    sourceObservedScoresAfterRounds table position ideal
      (List.finRange 1025) (fun _ => []) candidate =
      (sourceNoiseSamples table position candidate).map
        (fun noise => ideal candidate + noise) := by
  rw [source_observed_scores_after_rounds_correct]
  simp only [List.nil_append, sourceNoiseSamples, List.ofFn_eq_map,
    List.map_map, Function.comp_def]

def sourceFoldScore (table : SourceResidueTable)
    (ideal : List Byte → Byte → ℤ) (known : List Byte)
    (candidate : Byte) : ℤ :=
  median (sourceObservedScoresAfterRounds table
    (sourcePrefixPosition known) (ideal known)
    (List.finRange 1025) (fun _ => []) candidate)

theorem source_fold_score_eq_median_score (table : SourceResidueTable)
    (ideal : List Byte → Byte → ℤ) :
    sourceFoldScore table ideal = sourceMedianScore table ideal := by
  funext known candidate
  unfold sourceFoldScore sourceMedianScore
  rw [source_observed_full_scores_eq_model]

def sourceVirtualElapsed (expected : List Byte)
    (table : SourceResidueTable) (query : Fin 10496001)
    (probe : List Byte) : ℤ :=
  ((10000 + 5000 * prefixLength expected probe : ℕ) : ℤ) +
    sourceMeasurementNoise table query

/-- Each score appended by either host loop is exactly the virtual
candidate-minus-control elapsed time: the common baseline cancels and the
consecutive noise calls supply the already modelled paired difference. -/
theorem source_virtual_observed_pair_eq
    (expected known : List Byte) (candidate : Byte)
    (table : SourceResidueTable)
    (position : Fin 20) (round : Fin 1025) (slot : Fin 256) :
    sourceVirtualElapsed expected table
        (sourceQuery position round slot ⟨0, by decide⟩)
        (known ++ candidate :: sourceProbeSuffix known) -
      sourceVirtualElapsed expected table
        (sourceQuery position round slot ⟨1, by decide⟩)
        (known ++ sourceControl candidate :: sourceProbeSuffix known) =
      sourceIdealPair expected known candidate +
        sourcePairNoise table position round slot := by
  have noise := source_measurement_pair_eq table position round slot
  unfold sourceVirtualElapsed sourceIdealPair
  omega

def sourceFoldHostDecision (expected : List Byte)
    (table : SourceResidueTable)
    (early : Option (SourceStop × List Byte)) : Option (List Byte) :=
  match early with
  | none => oneAttemptDecision expected
      (sourceFoldScore table (sourceIdealPair expected))
  | some (_, candidate) =>
      if candidate.length = 20 ∧ prefixLength expected candidate = 20 then
        some candidate
      else oneAttemptDecision expected
        (sourceFoldScore table (sourceIdealPair expected))

theorem source_fold_host_decision_eq (expected : List Byte)
    (table : SourceResidueTable)
    (early : Option (SourceStop × List Byte)) :
    sourceFoldHostDecision expected table early =
      sourceHostDecision expected table early := by
  have scoreEq := source_fold_score_eq_median_score table
    (sourceIdealPair expected)
  cases early with
  | none =>
      simp only [sourceFoldHostDecision, sourceHostDecision, scoreEq]
  | some visit =>
      rcases visit with ⟨stop, candidate⟩
      by_cases accepted : candidate.length = 20 ∧
          prefixLength expected candidate = 20
      · simp [sourceFoldHostDecision, sourceHostDecision, accepted]
      · simp only [sourceFoldHostDecision, sourceHostDecision,
          accepted, ↓reduceIte, scoreEq]

def sourceFoldHostFailure {Ω : Type*}
    (words : SourceDraw → Ω → ℕ)
    (expected : List Byte)
    (early : Ω → Option (SourceStop × List Byte)) : Set Ω :=
  {ω | ω ∉ wideAcceptedTable words sourceWideBound ∨
    sourceFoldHostDecision expected (sourceWideResidues words ω)
      (early ω) ≠ some expected}

theorem source_fold_host_failure_eq
    {Ω : Type*} (words : SourceDraw → Ω → ℕ)
    (expected : List Byte)
    (early : Ω → Option (SourceStop × List Byte)) :
    sourceFoldHostFailure words expected early =
      sourceHostFailure words expected early := by
  ext ω
  simp only [sourceFoldHostFailure, sourceHostFailure,
    Set.mem_ofPred_eq, source_fold_host_decision_eq]

theorem source_fold_host_failure_lt_2pow_128
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (words : SourceDraw → Ω → ℕ)
    (measurableWords : ∀ draw, Measurable (words draw))
    (independent : iIndepFun words P)
    (uniform : ∀ draw, HasLaw (words draw)
      (uniformOn (wideWordSpace : Set ℕ)) P)
    (expected : List Byte) (tagLength : expected.length = 20)
    (early : Ω → Option (SourceStop × List Byte)) :
    P (sourceFoldHostFailure words expected early) <
      (1 / 2 : ENNReal) ^ 128 := by
  rw [source_fold_host_failure_eq]
  exact source_host_failure_lt_2pow_128
    P words measurableWords independent uniform expected tagLength early

end Cryptopals.NoisyTimingBudget
