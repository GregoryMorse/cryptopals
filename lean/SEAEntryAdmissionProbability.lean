import SEAEntryPrimeCompleteness
import UniformBelowTransfer
import SEACompactOriginalBudget

set_option autoImplicit false
set_option Elab.async false

/-! Finite probability of rejecting an admissible prime. Uniformity is
stated at the masked-word table, and the admitted byte tables must realize
those words under the original decoder and mask. -/
namespace Cryptopals.SEAEntryAdmissionProbability

open SEAEntryPrimeCompleteness (masked HasDraw)
open SEAEntrySamplerWork (range)

abbrev MaskTable (p rounds cap : Nat) := UniformBelowProduct.Tables (range (p - 3)) cap rounds

theorem half_range (bound : Nat) (positive : 0 < bound) :
    bound ≤ range bound ∧ range bound ≤ 2 * bound := by
  have upper := Nat.size_le.mp (le_rfl : bound.size ≤ bound.size)
  have sizePositive : 0 < bound.size := by
    by_contra! empty
    have impossible := Nat.size_le.mp empty
    simp only [pow_zero] at impossible
    omega
  let low := bound.size - 1
  have sizeEq : low + 1 = bound.size := by dsimp [low]; omega
  have lower : 2 ^ low ≤ bound := by
    by_contra! below
    have short := Nat.size_le.mpr below
    omega
  unfold range
  exact ⟨upper.le, by rw [← sizeEq, pow_succ, Nat.mul_comm]; omega⟩

theorem draw_iff (p rounds cap : Nat) (words : MaskTable p rounds cap)
    (bytes : SEAEntryPrimalityWork.Tables) (row : Fin rounds)
    (realizes : ∀ column : Fin cap,
      masked (p - 3) (bytes row.val column.val) = (words row column).val) :
    HasDraw p cap (bytes row.val) ↔
      UniformBelowProduct.outputs (p - 3) (range (p - 3)) cap rounds words row ≠ none := by
  unfold UniformBelowProduct.outputs
  rw [ne_eq, UniformBelowCounting.table_none_iff]
  constructor
  · rintro ⟨index, within, accepted⟩ rejected
    let column : Fin cap := ⟨index, within⟩
    have contrary := rejected column
    have equal := realizes column
    change masked (p - 3) (bytes row.val index) = _ at equal
    omega
  · intro found
    by_contra empty
    apply found
    intro column
    rw [← realizes column]
    exact Nat.le_of_not_gt (fun accepted => empty ⟨column.val, column.isLt, accepted⟩)

theorem rejection_iff (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (words : MaskTable p rounds cap) (bytes : SEAEntryPrimalityWork.Tables)
    (prime : p.Prime) (large : 2 ^ 64 ≤ p) (positive : 0 < rounds)
    (curve : (SEAObservationCurveEntry.compute csharp p a b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p raw)
    (realizes : ∀ (row : Fin rounds) (column : Fin cap),
      masked (p - 3) (bytes row.val column.val) = (words row column).val) :
    (SEAObservationEntryWork.compute csharp p a b raw rounds cap bytes).accepted ≠ true ↔
      words ∈ UniformBelowTransfer.anyFailure (p - 3) (range (p - 3)) cap rounds := by
  classical
  rw [ne_eq, SEAEntryPrimeCompleteness.admission_prime_iff csharp p a b raw rounds cap bytes
    prime positive curve matching, UniformBelowTransfer.any_failure_mem]
  simp only [Nat.not_lt.mpr large, false_or]
  constructor
  · intro rejected
    by_contra pass
    apply rejected
    intro i within
    let row : Fin rounds := ⟨i, within⟩
    exact (draw_iff p rounds cap words bytes row (realizes row)).mpr
      (fun absent => pass ⟨row, absent⟩)
  · rintro ⟨row, absent⟩ accepted
    exact (draw_iff p rounds cap words bytes row (realizes row)).mp
      (accepted row.val row.isLt) absent

theorem mask_failure_budget (bound rounds cap bits slack : Nat) (positive : 0 < bound)
    (roundBound : rounds ≤ 2 ^ slack) (capBound : bits + slack ≤ cap) :
    (UniformBelowTransfer.anyFailure bound (range bound) cap rounds).card * 2 ^ bits ≤
      Fintype.card (UniformBelowProduct.Tables (range bound) cap rounds) := by
  have span := half_range bound positive
  rw [UniformBelowTransfer.raw_source_card]
  apply UniformBelowTransfer.failure_budget bound (range bound) cap rounds bits span.1
  have rejected : 2 * (range bound - bound) ≤ range bound := by omega
  have raised := Nat.pow_le_pow_left rejected cap
  rw [mul_pow] at raised
  have allocated : rounds * 2 ^ bits ≤ 2 ^ cap := calc
    _ ≤ 2 ^ slack * 2 ^ bits := Nat.mul_le_mul_right _ roundBound
    _ = 2 ^ (bits + slack) := by rw [pow_add, Nat.mul_comm]
    _ ≤ _ := Nat.pow_le_pow_right (by decide) capBound
  calc
    _ = (rounds * 2 ^ bits) * (range bound - bound) ^ cap := by ac_rfl
    _ ≤ 2 ^ cap * (range bound - bound) ^ cap := Nat.mul_le_mul_right _ allocated
    _ ≤ _ := raised

noncomputable def rejectedTables (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap : Nat) (bytes : MaskTable p rounds cap → SEAEntryPrimalityWork.Tables) :
    Finset (MaskTable p rounds cap) := by
  classical
  exact Finset.univ.filter (fun words =>
    (SEAObservationEntryWork.compute csharp p a b raw rounds cap (bytes words)).accepted ≠ true)

theorem prime_admission_bound (csharp : Bool) (p : Nat) (a b : Int) (raw : Option Int)
    (rounds cap bits slack : Nat) (bytes : MaskTable p rounds cap → SEAEntryPrimalityWork.Tables)
    (prime : p.Prime) (large : 2 ^ 64 ≤ p) (positive : 0 < rounds)
    (curve : (SEAObservationCurveEntry.compute csharp p a b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p raw)
    (realizes : ∀ (words : MaskTable p rounds cap) (row : Fin rounds) (column : Fin cap),
      masked (p - 3) (bytes words row.val column.val) = (words row column).val)
    (roundBound : rounds ≤ 2 ^ slack) (capBound : bits + slack ≤ cap) :
    (rejectedTables csharp p a b raw rounds cap bytes).card * 2 ^ bits ≤
      Fintype.card (MaskTable p rounds cap) := by
  classical
  have same : rejectedTables csharp p a b raw rounds cap bytes =
      UniformBelowTransfer.anyFailure (p - 3) (range (p - 3)) cap rounds := by
    ext words
    simpa only [rejectedTables, Finset.mem_filter, Finset.mem_univ, true_and] using
      rejection_iff csharp p a b raw rounds cap words (bytes words) prime large positive curve
        matching (realizes words)
  rw [same]
  exact mask_failure_budget (p - 3) rounds cap bits slack (by omega) roundBound capBound

open SEAOriginalGeneratedEntry (Input)
open SchoofCompactPrimeBound (cutoff)

def ReturnsOrder (p : Nat) [Fact (Nat.Prime p)] (input : Input) (raw : Option Int)
    (rounds cap : Nat) (bytes : SEAEntryPrimalityWork.Tables) : Prop :=
  ∃ value, (SEAOriginalGeneratedEntry.compute (p := p) input raw rounds cap bytes).result = .ok value ∧
    value.1 = (Nat.card (QuadraticTwistCount.shortCurve (input.a : ZMod p) (input.b : ZMod p)).Point : Int)

theorem returned_order_iff (p : Nat) [Fact (Nat.Prime p)] (input : Input) (raw : Option Int)
    (rounds cap : Nat) (bytes : SEAEntryPrimalityWork.Tables)
    (room : input.csharp = true → 4 * cutoff p ≤ 2147483647) :
    ReturnsOrder p input raw rounds cap bytes ↔
      (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap bytes).accepted = true := by
  constructor
  · rintro ⟨value, result, _⟩
    cases admitted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap bytes).accepted
    · have empty := (SEAOriginalGeneratedEntry.rejected_no_selection (p := p) input raw rounds cap bytes admitted).2.2.1
      rw [empty] at result
      cases result
    · rfl
  · intro admitted
    exact SEACompactOriginalBudget.accepted_completes (p := p) input raw rounds cap bytes admitted room

noncomputable def orderFailures (p : Nat) [Fact (Nat.Prime p)] (input : Input) (raw : Option Int)
    (rounds cap : Nat) (bytes : MaskTable p rounds cap → SEAEntryPrimalityWork.Tables) :
    Finset (MaskTable p rounds cap) := by
  classical
  exact Finset.univ.filter (fun words => ¬ ReturnsOrder p input raw rounds cap (bytes words))

theorem prime_order_bound (p : Nat) [Fact (Nat.Prime p)] (input : Input) (raw : Option Int)
    (rounds cap bits slack : Nat) (bytes : MaskTable p rounds cap → SEAEntryPrimalityWork.Tables)
    (positive : 0 < rounds) (curve : (SEAObservationCurveEntry.compute input.csharp p input.a input.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p raw)
    (room : input.csharp = true → 4 * cutoff p ≤ 2147483647)
    (realizes : ∀ (words : MaskTable p rounds cap) (row : Fin rounds) (column : Fin cap),
      masked (p - 3) (bytes words row.val column.val) = (words row column).val)
    (roundBound : rounds ≤ 2 ^ slack) (capBound : bits + slack ≤ cap) :
    (orderFailures p input raw rounds cap bytes).card * 2 ^ bits ≤
      Fintype.card (MaskTable p rounds cap) := by
  classical
  by_cases small : p < 2 ^ 64
  · have empty : orderFailures p input raw rounds cap bytes = ∅ := by
      ext words
      have accepted := (SEAEntryPrimeCompleteness.admission_prime_iff input.csharp p input.a input.b raw
        rounds cap (bytes words) Fact.out positive curve matching).mpr (Or.inl small)
      have returned := (returned_order_iff p input raw rounds cap (bytes words) room).mpr accepted
      simp [orderFailures, returned]
    simp [empty]
  · have same : orderFailures p input raw rounds cap bytes =
        rejectedTables input.csharp p input.a input.b raw rounds cap bytes := by
      ext words
      simp only [orderFailures, rejectedTables, Finset.mem_filter, Finset.mem_univ, true_and,
        returned_order_iff p input raw rounds cap (bytes words) room, ne_eq]
    rw [same]
    exact prime_admission_bound input.csharp p input.a input.b raw rounds cap bits slack bytes Fact.out
      (Nat.le_of_not_gt small) positive curve matching realizes roundBound capBound

end Cryptopals.SEAEntryAdmissionProbability
