import CurveFieldSequentialProbability
import UniformBelowEarlyStop
import FinitePrefixPair

set_option autoImplicit false
set_option Elab.async false

/-! Two large-field decisions may share one uniform byte stream. The
second window begins after the first decision's actual read count. -/
namespace Cryptopals.CurveFieldSharedStream

open CurveFieldSequentialLaw (RawWord RawStream rawRelayout rawTrace summarize)
open CurveFieldSequentialProbability (classifyStream streamFailures stream_failures_map)
open FinitePrefixPair (firstResult nextWords)
open UniformBelowEarlyStop (tracePrefix)
open UniformBelowSource (Sample)

private def noMoreWitnesses (n : Nat) (report : Sample) : Bool :=
  match report.answer with
  | none => true
  | some value => !Rsa39MillerRabinSource.witnessPass n (2 + value)

theorem summary_of_stopped_trace (n : Nat) (reports : List Sample) :
    let cut := tracePrefix (noMoreWitnesses n) reports
    ((summarize n cut.outputs).1, cut.used) = summarize n reports := by
  induction reports with
  | nil => rfl
  | cons first rest ih =>
      cases answer : first.answer with
      | none => simp [tracePrefix, noMoreWitnesses, summarize, answer]
      | some value =>
          cases passed : Rsa39MillerRabinSource.witnessPass n (2 + value) with
          | false => simp [tracePrefix, noMoreWitnesses, summarize, answer, passed]
          | true =>
              simpa [tracePrefix, noMoreWitnesses, summarize, answer, passed] using
                congrArg (fun result : Option Bool × Nat => (result.1, first.used + result.2)) ih

private def sampledRead (n rounds cap : Nat) (words : RawStream (n - 3) rounds cap) :
    UniformBelowSchedule.Run :=
  UniformBelowEarlyStop.runWords
    (fun bytes => (SEAEntryByteWork.compute (List.ofFn bytes)).value % SEAEntrySamplerWork.range (n - 3))
    (noMoreWitnesses n) (List.replicate rounds ⟨n - 3, cap⟩) words

private def screened (n : Nat) : Bool :=
  (SEAEntryScreenWork.scan true n SEAEntryScreenWork.small).found

def readStream (n rounds cap : Nat) (words : RawStream (n - 3) rounds cap) : Option Bool × Nat :=
  if screened n then (some false, 0)
  else
    let cut := sampledRead n rounds cap words
    ((summarize n cut.outputs).1, cut.used)

theorem stream_read_uses_trace (n rounds cap : Nat) (words : RawStream (n - 3) rounds cap) :
    readStream n rounds cap words =
      if screened n then (some false, 0) else summarize n (rawTrace (n - 3) rounds cap words) := by
  have same : sampledRead n rounds cap words =
      tracePrefix (noMoreWitnesses n) (rawTrace (n - 3) rounds cap words) := by
    unfold sampledRead UniformBelowEarlyStop.runWords UniformBelowEarlyStop.runUntil rawTrace
      UniformBelowStreamEquiv.streamTrace
    rw [List.map_ofFn]
    rfl
  rw [readStream, same, summary_of_stopped_trace]

theorem read_verdict (n rounds cap : Nat) (words : RawStream (n - 3) rounds cap) :
    (readStream n rounds cap words).1 = classifyStream n rounds cap words := by
  rw [stream_read_uses_trace]
  unfold classifyStream
  change (if screened n then (some false, 0) else _ : Option Bool × Nat).1 =
    if screened n then some false else _
  by_cases divided : screened n = true
  · simp only [ite_eq_left divided]
  · simp only [ite_eq_right divided]

theorem read_original (csharp : Bool) (n rounds cap : Nat) (bytes : CurveEntryRawOrderProbability.Draws n rounds cap)
    (large : 2 ^ 64 ≤ n) (positive : 0 < rounds) :
    let report := SEAEntryPrimalityWork.compute csharp n rounds cap (SEAEntryByteLaw.sourceTable bytes)
    readStream n rounds cap (rawRelayout (n - 3) rounds cap bytes) = (report.value, report.draws) := by
  rw [stream_read_uses_trace]
  unfold screened
  simp only [SEAEntryPrimalityWork.compute, Nat.ne_of_gt positive, ite_false,
    SEAEntrySampledValue.large_screen n (by omega), Nat.not_lt.mpr large]
  by_cases divided : (SEAEntryScreenWork.scan true n SEAEntryScreenWork.small).found = true
  · simp only [divided, ite_true]
  · simp only [divided, Bool.false_eq_true, ite_false]
    exact (CurveFieldSequentialLaw.sampled_stream_report csharp n rounds cap bytes (by omega)).symm

private theorem request_budget (bound rounds cap : Nat) :
    UniformBelowSchedule.budget (List.replicate rounds ⟨bound, cap⟩) = cap * rounds := by
  induction rounds with
  | zero => simp [UniformBelowSchedule.budget]
  | succ rounds ih =>
      simp only [List.replicate_succ, UniformBelowSchedule.budget, ih, Nat.mul_succ, Nat.add_comm]

theorem read_budget (n rounds cap : Nat) (words : RawStream (n - 3) rounds cap) :
    (readStream n rounds cap words).2 ≤ cap * rounds := by
  unfold readStream
  split
  · exact Nat.zero_le _
  · unfold sampledRead UniformBelowEarlyStop.runWords
    exact (UniformBelowEarlyStop.run_used_le_budget _ _ _).trans (request_budget (n - 3) rounds cap).le

theorem read_prefix_determines (n rounds cap : Nat) (before after : RawStream (n - 3) rounds cap)
    (agrees : ∀ i : Fin (cap * rounds), i.val < (readStream n rounds cap before).2 → after i = before i) :
    readStream n rounds cap after = readStream n rounds cap before := by
  by_cases resolved : screened n = true
  · simp only [readStream, ite_eq_left resolved]
  · simp only [readStream, ite_eq_right resolved] at agrees ⊢
    exact congrArg (fun cut : UniformBelowSchedule.Run => ((summarize n cut.outputs).1, cut.used))
      (UniformBelowEarlyStop.run_words_prefix_determines _ _ _ before after agrees)

abbrev SharedWords (n leftRounds leftCap rightRounds rightCap : Nat) :=
  Fin (leftCap * leftRounds + rightCap * rightRounds) → RawWord (n - 3)

def firstDecision (n leftRounds leftCap rightRounds rightCap : Nat)
    (words : SharedWords n leftRounds leftCap rightRounds rightCap) : Option Bool × Nat :=
  firstResult (readStream n leftRounds leftCap) words

def secondWindow (n leftRounds leftCap rightRounds rightCap : Nat)
    (words : SharedWords n leftRounds leftCap rightRounds rightCap) : RawStream (n - 3) rightRounds rightCap :=
  nextWords (readStream n leftRounds leftCap) (read_budget n leftRounds leftCap) words

theorem two_decision_event_count (n leftRounds leftCap rightRounds rightCap : Nat)
    (left right : Option Bool × Nat → Prop) :
    Nat.card {words : SharedWords n leftRounds leftCap rightRounds rightCap //
        left (firstDecision n leftRounds leftCap rightRounds rightCap words) ∧
        right (readStream n rightRounds rightCap
          (secondWindow n leftRounds leftCap rightRounds rightCap words))} =
      Nat.card {words : RawStream (n - 3) leftRounds leftCap // left (readStream n leftRounds leftCap words)} *
        Nat.card {words : RawStream (n - 3) rightRounds rightCap // right (readStream n rightRounds rightCap words)} :=
  FinitePrefixPair.joint_result_count (readStream n leftRounds leftCap) (read_budget n leftRounds leftCap)
    (read_prefix_determines n leftRounds leftCap) left (fun words => right (readStream n rightRounds rightCap words))

noncomputable def expectedVerdict (n : Nat) : Option Bool := by
  classical
  exact some (decide n.Prime)

theorem read_failure_bound (csharp : Bool) (n rounds cap bits slack : Nat)
    (large : 2 ^ 64 ≤ n) (positive : 0 < rounds) (roundBound : rounds ≤ 2 ^ slack)
    (witnessBudget : bits + 1 ≤ 2 * rounds) (drawBudget : bits + 1 + slack ≤ cap) :
    Nat.card { words : RawStream (n - 3) rounds cap //
        (readStream n rounds cap words).1 ≠ expectedVerdict n } * 2 ^ bits ≤
      Nat.card (RawStream (n - 3) rounds cap) := by
  classical
  have same : { words : RawStream (n - 3) rounds cap //
        (readStream n rounds cap words).1 ≠ expectedVerdict n } ≃ ↥(streamFailures n rounds cap) :=
    Equiv.subtypeEquivRight fun words => by
      simp only [streamFailures, expectedVerdict, Finset.mem_filter, Finset.mem_univ, true_and, read_verdict]
  rw [Nat.card_congr same, Nat.card_eq_fintype_card, Fintype.card_coe,
    stream_failures_map csharp n rounds cap large positive, Finset.card_map, Nat.card_eq_fintype_card,
    ← Fintype.card_congr (rawRelayout (n - 3) rounds cap)]
  exact CurveEntryCompositeSoundness.large_field_decision_bound csharp n rounds cap bits slack
    large positive roundBound witnessBudget drawBudget

theorem two_decision_failure_128 (leftCsharp rightCsharp : Bool) (n leftRounds leftCap rightRounds rightCap : Nat)
    (large : 2 ^ 64 ≤ n) (leftLow : 65 ≤ leftRounds) (leftHigh : leftRounds ≤ 256) (leftDraws : 138 ≤ leftCap)
    (rightLow : 65 ≤ rightRounds) (rightHigh : rightRounds ≤ 256) (rightDraws : 138 ≤ rightCap) :
    Nat.card { words : SharedWords n leftRounds leftCap rightRounds rightCap //
        (firstDecision n leftRounds leftCap rightRounds rightCap words).1 ≠ expectedVerdict n ∨
        (readStream n rightRounds rightCap (secondWindow n leftRounds leftCap rightRounds rightCap words)).1 ≠
          expectedVerdict n } * 2 ^ 128 ≤
      Nat.card (SharedWords n leftRounds leftCap rightRounds rightCap) :=
  FinitePrefixPair.union_bound_from_halves (readStream n leftRounds leftCap) (read_budget n leftRounds leftCap)
    (read_prefix_determines n leftRounds leftCap) (fun result => result.1 ≠ expectedVerdict n)
    (fun words => (readStream n rightRounds rightCap words).1 ≠ expectedVerdict n) 128
    (read_failure_bound leftCsharp n leftRounds leftCap 129 8 large (by omega) leftHigh (by omega) leftDraws)
    (read_failure_bound rightCsharp n rightRounds rightCap 129 8 large (by omega) rightHigh (by omega) rightDraws)

end Cryptopals.CurveFieldSharedStream
