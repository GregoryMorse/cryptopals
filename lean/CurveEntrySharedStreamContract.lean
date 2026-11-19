import CurveEntryPairedContract
import CurveFieldSharedStream

set_option autoImplicit false
set_option Elab.async false

/-! On an admitted prime-field curve, both original counters return the
exact order whenever their field decisions succeed. On a shared stream
the second decision starts at the draw count of the first. -/
namespace Cryptopals.CurveEntrySharedStreamContract

open CurveEntryPairedContract (Input DrawPair succeeds combinedWork combinedBudget)
open CurveEntryRawOrderProbability (failures)
open CurveFieldSequentialLaw (RawWord RawStream rawRelayout)
open CurveFieldSharedStream (SharedWords readStream firstDecision secondWindow)
open SEAEntryByteLaw (sourceTable)
open FinitePrefixPair (splitWords)

variable {p : Nat} [Fact (Nat.Prime p)]

private def classicalInput (input : Input p) :
    SchoofCheckedCounterWork.Input p (SEAObservationCurveEntry.height p input.sea.a input.sea.b) :=
  CurveOriginalSignedInputs.input input.schoofCsharp input.elementary input.oddOnly p input.sea.a input.sea.b

theorem succeeds_iff_raw_decisions (input : Input p) (rounds cap : Nat) (bytes : DrawPair p rounds cap)
    (positive : 0 < rounds)
    (schoofCurve : SchoofCurveGuardWork.accepts p input.sea.a input.sea.b = true)
    (seaCurve : (SEAObservationCurveEntry.compute input.sea.csharp p input.sea.a input.sea.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p input.matching) :
    succeeds input rounds cap bytes ↔
      (SEAEntryPrimalityWork.compute input.schoofCsharp p rounds cap (sourceTable bytes.1)).value = some true ∧
      (SEAEntryPrimalityWork.compute input.sea.csharp p rounds cap (sourceTable bytes.2)).value = some true := by
  have room : input.sea.csharp = true → 4 * SchoofCompactPrimeBound.cutoff p ≤ 2147483647 := by
    intro host
    exact (Nat.mul_le_mul_left 4 (SchoofCompactPrimeBound.cutoff_strictly_smaller p).le).trans
      (CurveCounterEntryDomains.selector_room input.sea.csharp p input.matching input.seaSupported host)
  have left := (CurveEntryRawOrderProbability.schoof_order_iff (classicalInput input) input.schoofSupported
    rounds cap (sourceTable bytes.1) positive schoofCurve).trans
      (SEAEntryPrimeCompleteness.prime_value_iff input.schoofCsharp p rounds cap
        (sourceTable bytes.1) Fact.out positive).symm
  have right := (CurveEntryRawOrderProbability.sea_order_iff p input.sea input.matching rounds cap
    (sourceTable bytes.2) positive seaCurve matching room).trans
      (SEAEntryPrimeCompleteness.prime_value_iff input.sea.csharp p rounds cap
        (sourceTable bytes.2) Fact.out positive).symm
  simp only [CurveEntryPairedContract.succeeds,
    CurveEntryPairedContract.combined_work_bound input rounds cap bytes, and_true]
  exact and_congr left right

theorem small_prime_succeeds (input : Input p) (rounds cap : Nat) (bytes : DrawPair p rounds cap)
    (small : p < 2 ^ 64) (positive : 0 < rounds)
    (schoofCurve : SchoofCurveGuardWork.accepts p input.sea.a input.sea.b = true)
    (seaCurve : (SEAObservationCurveEntry.compute input.sea.csharp p input.sea.a input.sea.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p input.matching) :
    succeeds input rounds cap bytes :=
  (succeeds_iff_raw_decisions input rounds cap bytes positive schoofCurve seaCurve matching).mpr
    ⟨(SEAEntryPrimeCompleteness.prime_value_iff input.schoofCsharp p rounds cap
      (sourceTable bytes.1) Fact.out positive).mpr (Or.inl small),
      (SEAEntryPrimeCompleteness.prime_value_iff input.sea.csharp p rounds cap
        (sourceTable bytes.2) Fact.out positive).mpr (Or.inl small)⟩

abbrev SharedStream (p rounds cap : Nat) := SharedWords p rounds cap rounds cap

private def firstWindow (p rounds cap : Nat) (words : SharedStream p rounds cap) :
    RawStream (p - 3) rounds cap :=
  (splitWords (RawWord (p - 3)) (cap * rounds) (cap * rounds) words).1

def streamDraws (p rounds cap : Nat) (words : SharedStream p rounds cap) : DrawPair p rounds cap :=
  let transfer := rawRelayout (p - 3) rounds cap
  (transfer.symm (firstWindow p rounds cap words),
    transfer.symm (secondWindow p rounds cap rounds cap words))

theorem stream_work_bound (input : Input p) (rounds cap : Nat)
    (words : SharedStream p rounds cap) :
    combinedWork input rounds cap (streamDraws p rounds cap words) ≤ combinedBudget input rounds cap :=
  CurveEntryPairedContract.combined_work_bound input rounds cap (streamDraws p rounds cap words)

theorem succeeds_iff_stream_decisions (input : Input p) (rounds cap : Nat) (words : SharedStream p rounds cap)
    (large : 2 ^ 64 ≤ p) (positive : 0 < rounds)
    (schoofCurve : SchoofCurveGuardWork.accepts p input.sea.a input.sea.b = true)
    (seaCurve : (SEAObservationCurveEntry.compute input.sea.csharp p input.sea.a input.sea.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p input.matching) :
    succeeds input rounds cap (streamDraws p rounds cap words) ↔
      (firstDecision p rounds cap rounds cap words).1 = some true ∧
      (readStream p rounds cap (secondWindow p rounds cap rounds cap words)).1 = some true := by
  rw [succeeds_iff_raw_decisions input rounds cap _ positive schoofCurve seaCurve matching]
  have left : (firstDecision p rounds cap rounds cap words).1 =
      (SEAEntryPrimalityWork.compute input.schoofCsharp p rounds cap
        (sourceTable (streamDraws p rounds cap words).1)).value := by
    have report := CurveFieldSharedStream.read_original input.schoofCsharp p rounds cap
      (streamDraws p rounds cap words).1 large positive
    simpa only [firstDecision, FinitePrefixPair.firstResult, firstWindow, streamDraws,
      Equiv.apply_symm_apply] using congrArg Prod.fst report
  have right : (readStream p rounds cap (secondWindow p rounds cap rounds cap words)).1 =
      (SEAEntryPrimalityWork.compute input.sea.csharp p rounds cap
        (sourceTable (streamDraws p rounds cap words).2)).value := by
    have report := CurveFieldSharedStream.read_original input.sea.csharp p rounds cap
      (streamDraws p rounds cap words).2 large positive
    simpa only [streamDraws, Equiv.apply_symm_apply] using congrArg Prod.fst report
  rw [left, right]

theorem prime_read_failure_bound (p rounds cap bits slack : Nat) (prime : Nat.Prime p)
    (large : 2 ^ 64 ≤ p) (positive : 0 < rounds)
    (roundBound : rounds ≤ 2 ^ slack) (sampleBudget : bits + slack ≤ cap) :
    Nat.card {words : RawStream (p - 3) rounds cap // (readStream p rounds cap words).1 ≠ some true} *
      2 ^ bits ≤ Nat.card (RawStream (p - 3) rounds cap) := by
  classical
  let transfer := rawRelayout (p - 3) rounds cap
  let correct := fun table : SEAEntryPrimalityWork.Tables =>
    (SEAEntryPrimalityWork.compute false p rounds cap table).value = some true
  have counted : ↥(failures p rounds cap correct) ≃
      {words : RawStream (p - 3) rounds cap // (readStream p rounds cap words).1 ≠ some true} :=
    transfer.subtypeEquiv fun bytes => by
      have value := congrArg Prod.fst (CurveFieldSharedStream.read_original false p rounds cap bytes large positive)
      simp only [failures, Finset.mem_filter, Finset.mem_univ, true_and, correct, transfer, value]
  rw [← Nat.card_congr counted, Nat.card_eq_fintype_card, Fintype.card_coe,
    Nat.card_eq_fintype_card, ← Fintype.card_congr transfer]
  exact CurveEntryRawOrderProbability.raw_failure_bound p rounds cap bits slack correct
    (fun table => SEAEntryPrimeCompleteness.prime_value_iff false p rounds cap table prime positive)
    roundBound sampleBudget

theorem shared_order_and_work_bound (input : Input p) (rounds cap bits slack : Nat)
    (large : 2 ^ 64 ≤ p) (positive : 0 < rounds)
    (roundBound : rounds ≤ 2 ^ slack) (sampleBudget : bits + 1 + slack ≤ cap)
    (schoofCurve : SchoofCurveGuardWork.accepts p input.sea.a input.sea.b = true)
    (seaCurve : (SEAObservationCurveEntry.compute input.sea.csharp p input.sea.a input.sea.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p input.matching) :
    Nat.card {words : SharedStream p rounds cap // ¬succeeds input rounds cap (streamDraws p rounds cap words)} *
      2 ^ bits ≤ Nat.card (SharedStream p rounds cap) := by
  have eq : {words : SharedStream p rounds cap // ¬succeeds input rounds cap (streamDraws p rounds cap words)} ≃
      {words : SharedStream p rounds cap // (firstDecision p rounds cap rounds cap words).1 ≠ some true ∨
        (readStream p rounds cap (secondWindow p rounds cap rounds cap words)).1 ≠ some true} :=
    Equiv.subtypeEquivRight fun words => by
      rw [succeeds_iff_stream_decisions input rounds cap words large positive schoofCurve seaCurve matching,
        not_and_or]
  rw [Nat.card_congr eq]
  have perDecision :=
    prime_read_failure_bound p rounds cap (bits + 1) slack Fact.out large positive roundBound sampleBudget
  exact FinitePrefixPair.union_bound_from_halves (readStream p rounds cap)
    (CurveFieldSharedStream.read_budget p rounds cap) (CurveFieldSharedStream.read_prefix_determines p rounds cap)
    (fun report => report.1 ≠ some true) (fun words => (readStream p rounds cap words).1 ≠ some true)
    bits perDecision perDecision

theorem shared_order_and_work_128 (input : Input p) (rounds cap : Nat)
    (large : 2 ^ 64 ≤ p) (positive : 0 < rounds) (roundBound : rounds ≤ 256) (sampleBudget : 137 ≤ cap)
    (schoofCurve : SchoofCurveGuardWork.accepts p input.sea.a input.sea.b = true)
    (seaCurve : (SEAObservationCurveEntry.compute input.sea.csharp p input.sea.a input.sea.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p input.matching) :
    Nat.card {words : SharedStream p rounds cap // ¬succeeds input rounds cap (streamDraws p rounds cap words)} *
      2 ^ 128 ≤ Nat.card (SharedStream p rounds cap) :=
  shared_order_and_work_bound input rounds cap 128 8 large positive roundBound sampleBudget
    schoofCurve seaCurve matching

end Cryptopals.CurveEntrySharedStreamContract
