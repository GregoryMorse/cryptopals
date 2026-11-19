import SEAEntryByteLaw
import SEAEntryAdmissionProbability
import SchoofOriginalGeneratedEntry

set_option autoImplicit false
set_option Elab.async false

/-! Exact finite failure bounds for the original point counters under
uniform raw byte tables. Both counters execute the same prime predicate,
with their own deterministic admission guards and selector domains. -/
namespace Cryptopals.CurveEntryRawOrderProbability

open SEAEntryByteLaw (RawTable sourceTable splitTable rawEvent)
open SEAEntrySamplerWork (range)
open SEAEntryPrimeCompleteness (HasDraw)

abbrev Draws (p rounds cap : Nat) := RawTable (p - 3) rounds cap

theorem all_draws_iff (p rounds cap : Nat) (bytes : Draws p rounds cap) :
    (∀ index < rounds, HasDraw p cap (sourceTable bytes index)) ↔
      ∀ row : Fin rounds, UniformBelowProduct.outputs (p - 3) (range (p - 3)) cap rounds
        (splitTable (p - 3) rounds cap bytes).2 row ≠ none := by
  have rowLaw (row : Fin rounds) := SEAEntryAdmissionProbability.draw_iff p rounds cap
    (splitTable (p - 3) rounds cap bytes).2 (sourceTable bytes) row
    (SEAEntryByteLaw.source_table_mask bytes row)
  constructor
  · intro all row
    exact (rowLaw row).mp (all row.val row.isLt)
  · intro all index within
    let row : Fin rounds := ⟨index, within⟩
    exact (rowLaw row).mpr (all row)

noncomputable def failures (p rounds cap : Nat) (correct : SEAEntryPrimalityWork.Tables → Prop) :
    Finset (Draws p rounds cap) := by
  classical
  exact Finset.univ.filter (fun bytes => ¬correct (sourceTable bytes))

theorem failure_event (p rounds cap : Nat) (correct : SEAEntryPrimalityWork.Tables → Prop)
    (characterize : ∀ table, correct table ↔ p < 2 ^ 64 ∨ ∀ i < rounds, HasDraw p cap (table i)) :
    failures p rounds cap correct =
      if p < 2 ^ 64 then ∅ else rawEvent (UniformBelowTransfer.anyFailure
        (p - 3) (range (p - 3)) cap rounds) := by
  classical
  ext bytes
  by_cases small : p < 2 ^ 64
  · simp only [small, ite_true, failures, Finset.mem_filter, Finset.mem_univ, true_and,
      characterize, true_or, not_true_eq_false, Finset.notMem_empty]
  · simp only [small, ite_false, failures, Finset.mem_filter, Finset.mem_univ, true_and,
      characterize, false_or, SEAEntryByteLaw.mem_raw_event,
      UniformBelowTransfer.any_failure_mem, all_draws_iff p rounds cap bytes]
    constructor
    · intro failed
      by_contra present
      exact failed (fun row rowFailed => present ⟨row, rowFailed⟩)
    · rintro ⟨row, absent⟩ succeeded
      exact succeeded row absent

theorem raw_failure_bound (p rounds cap bits slack : Nat) (correct : SEAEntryPrimalityWork.Tables → Prop)
    (characterize : ∀ table, correct table ↔ p < 2 ^ 64 ∨ ∀ i < rounds, HasDraw p cap (table i))
    (roundBound : rounds ≤ 2 ^ slack) (capBound : bits + slack ≤ cap) :
    (failures p rounds cap correct).card * 2 ^ bits ≤ Fintype.card (Draws p rounds cap) := by
  rw [failure_event p rounds cap correct characterize]
  by_cases small : p < 2 ^ 64
  · simp only [small, ite_true, Finset.card_empty, Nat.zero_mul, Nat.zero_le]
  · simp only [small, ite_false]
    have positive : 0 < p - 3 := by omega
    exact SEAEntryByteLaw.raw_mass_bound bits _
      (SEAEntryAdmissionProbability.mask_failure_budget (p - 3) rounds cap bits slack positive
        roundBound capBound)

open SEAEntryAdmissionProbability (ReturnsOrder)
open SchoofCompactPrimeBound (cutoff)

theorem sea_order_iff (p : Nat) [Fact (Nat.Prime p)] (input : SEAOriginalGeneratedEntry.Input)
    (raw : Option Int) (rounds cap : Nat) (table : SEAEntryPrimalityWork.Tables) (positive : 0 < rounds)
    (curve : (SEAObservationCurveEntry.compute input.csharp p input.a input.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p raw)
    (room : input.csharp = true → 4 * cutoff p ≤ 2147483647) :
    ReturnsOrder p input raw rounds cap table ↔ p < 2 ^ 64 ∨ ∀ i < rounds, HasDraw p cap (table i) :=
  (SEAEntryAdmissionProbability.returned_order_iff p input raw rounds cap table room).trans
    (SEAEntryPrimeCompleteness.admission_prime_iff input.csharp p input.a input.b raw rounds cap
      table Fact.out positive curve matching)

theorem sea_raw_order_bound (p : Nat) [Fact (Nat.Prime p)] (input : SEAOriginalGeneratedEntry.Input)
    (raw : Option Int) (rounds cap bits slack : Nat) (positive : 0 < rounds)
    (curve : (SEAObservationCurveEntry.compute input.csharp p input.a input.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p raw)
    (room : input.csharp = true → 4 * cutoff p ≤ 2147483647)
    (roundBound : rounds ≤ 2 ^ slack) (capBound : bits + slack ≤ cap) :
    (failures p rounds cap (ReturnsOrder p input raw rounds cap)).card * 2 ^ bits ≤
      Fintype.card (Draws p rounds cap) :=
  raw_failure_bound p rounds cap bits slack _ (fun table =>
    sea_order_iff p input raw rounds cap table positive curve matching room) roundBound capBound

def SchoofReturnsOrder {p height : Nat} [Fact (Nat.Prime p)] (input : SchoofCheckedCounterWork.Input p height)
    (supported : SchoofOriginalGeneratedEntry.Supported input) (rounds cap : Nat)
    (table : SEAEntryPrimalityWork.Tables) : Prop :=
  (SchoofOriginalGeneratedEntry.compute input supported rounds cap table).result = some
    (Nat.card (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int)

theorem schoof_order_iff {p height : Nat} [Fact (Nat.Prime p)] (input : SchoofCheckedCounterWork.Input p height)
    (supported : SchoofOriginalGeneratedEntry.Supported input) (rounds cap : Nat)
    (table : SEAEntryPrimalityWork.Tables) (positive : 0 < rounds)
    (curve : SchoofCurveGuardWork.accepts p input.a input.b = true) :
    SchoofReturnsOrder input supported rounds cap table ↔ p < 2 ^ 64 ∨ ∀ i < rounds, HasDraw p cap (table i) := by
  have admitted : (SchoofClassicalAdmissionWork.compute input.csharp p input.a input.b rounds cap table).accepted =
      true ↔ p < 2 ^ 64 ∨ ∀ i < rounds, HasDraw p cap (table i) := by
    simpa only [SchoofClassicalAdmissionWork.accepted_iff, curve, true_and] using
      SEAEntryPrimeCompleteness.prime_value_iff input.csharp p rounds cap table Fact.out positive
  refine Iff.trans ?_ admitted
  constructor
  · intro correct
    cases outcome : (SchoofClassicalAdmissionWork.compute input.csharp p input.a input.b rounds cap table).accepted
    · have absent := (SchoofOriginalGeneratedEntry.rejected_no_core input supported rounds cap table outcome).2.1
      unfold SchoofReturnsOrder at correct
      rw [absent] at correct
      cases correct
    · rfl
  · exact SchoofOriginalGeneratedEntry.accepted_order input supported rounds cap table

theorem schoof_raw_order_bound {p height : Nat} [Fact (Nat.Prime p)]
    (input : SchoofCheckedCounterWork.Input p height) (supported : SchoofOriginalGeneratedEntry.Supported input)
    (rounds cap bits slack : Nat) (positive : 0 < rounds)
    (curve : SchoofCurveGuardWork.accepts p input.a input.b = true)
    (roundBound : rounds ≤ 2 ^ slack) (capBound : bits + slack ≤ cap) :
    (failures p rounds cap (SchoofReturnsOrder input supported rounds cap)).card * 2 ^ bits ≤
      Fintype.card (Draws p rounds cap) :=
  raw_failure_bound p rounds cap bits slack _ (fun table =>
    schoof_order_iff input supported rounds cap table positive curve) roundBound capBound

theorem shared_raw_order_bound {p height : Nat} [Fact (Nat.Prime p)]
    (schoof : SchoofCheckedCounterWork.Input p height) (supported : SchoofOriginalGeneratedEntry.Supported schoof)
    (sea : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap bits slack : Nat) (positive : 0 < rounds)
    (schoofCurve : SchoofCurveGuardWork.accepts p schoof.a schoof.b = true)
    (seaCurve : (SEAObservationCurveEntry.compute sea.csharp p sea.a sea.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p raw)
    (room : sea.csharp = true → 4 * cutoff p ≤ 2147483647)
    (roundBound : rounds ≤ 2 ^ slack) (capBound : bits + slack ≤ cap) :
    (failures p rounds cap (fun table => SchoofReturnsOrder schoof supported rounds cap table ∧
      ReturnsOrder p sea raw rounds cap table)).card * 2 ^ bits ≤ Fintype.card (Draws p rounds cap) := by
  refine raw_failure_bound p rounds cap bits slack _ (fun table => ?_) roundBound capBound
  rw [schoof_order_iff schoof supported rounds cap table positive schoofCurve,
    sea_order_iff p sea raw rounds cap table positive seaCurve matching room, and_self]

end Cryptopals.CurveEntryRawOrderProbability
