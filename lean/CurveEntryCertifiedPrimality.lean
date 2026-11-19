import FieldCertificateDecision
import CurveEntryCompositeSoundness

set_option autoImplicit false
set_option Elab.async false

/-! An exact small-field alternative to the original field predicate.
Original small-field rejections are reusable. A positive or missing
small-field result is settled by a bounded certificate or manual factors.
The large-field value uses the original sampled predicate. -/
namespace Cryptopals.CurveEntryCertifiedPrimality

open PrattTree (Certificate nodeBudget)
open CurveEntryRawOrderProbability (Draws)

open SEAEntryScreenWork in
theorem original_screened_composite (csharp : Bool) (n rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (positive : 0 < rounds) (composite : ¬ n.Prime)
    (caught : n < 2 ∨ ∃ d ∈ small, d ∣ n) :
    (SEAEntryPrimalityWork.compute csharp n rounds cap tables).value = some false := by
  have primes : small.all (fun d => decide d.Prime) = true := by decide
  have missing : (scan false n small).found = false := by
    rw [scan_erasure]
    apply Bool.eq_false_iff.mpr
    intro found
    obtain ⟨d, member, equal⟩ := List.any_eq_true.mp found
    have same : n = d := by simpa [test] using equal
    exact composite (same.symm ▸ of_decide_eq_true (List.all_eq_true.mp primes d member))
  have screen : (SEAEntryScreenWork.compute n).verdict = some false := by
    rcases caught with below | ⟨d, member, divides⟩
    · simp [SEAEntryScreenWork.compute, missing, below]
    · have found : (scan true n small).found = true := by
        rw [scan_erasure]
        exact List.any_eq_true.mpr ⟨d, member, by simp [test, Nat.mod_eq_zero_of_dvd divides]⟩
      simp [SEAEntryScreenWork.compute, missing, found]
      split <;> rfl
  simp [SEAEntryPrimalityWork.compute, Nat.ne_of_gt positive, screen]

theorem original_value_below_screen_limit (csharp : Bool) (n rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (small : n < 41 ^ 2) (positive : 0 < rounds) :
    (SEAEntryPrimalityWork.compute csharp n rounds cap tables).value = some (decide n.Prime) := by
  by_cases prime : n.Prime
  · have found := (SEAEntryPrimeCompleteness.prime_value_iff csharp n rounds cap tables prime positive).mpr
      (Or.inl (by omega))
    simpa [prime] using found
  · have caught : n < 2 ∨ ∃ d ∈ SEAEntryScreenWork.small, d ∣ n := by
      by_cases below : n < 2
      · exact Or.inl below
      · have factored := Nat.minFac_prime (show n ≠ 1 by omega)
        have square := Nat.minFac_sq_le_self (show 0 < n by omega) prime
        have width : n.minFac < 41 := by
          by_contra! outside
          have monotone := Nat.pow_le_pow_left outside 2
          omega
        have listed : ((List.range 41).filter (fun d => decide d.Prime)) = SEAEntryScreenWork.small := by decide
        refine Or.inr ⟨n.minFac, ?_, Nat.minFac_dvd n⟩
        rw [← listed]
        exact List.mem_filter.mpr ⟨List.mem_range.mpr width, by simp [factored]⟩
    simpa [prime] using original_screened_composite csharp n rounds cap tables positive prime caught

structure Report where
  value : Option Bool
  original : SEAEntryPrimalityWork.Report
  factorTests : Nat
  certificatePowerBudget : Nat

def compute (csharp : Bool) (n rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (certificate : Option Certificate) : Report :=
  let original := SEAEntryPrimalityWork.compute csharp n rounds cap tables
  if n < 2 ^ 64 ∧ 0 < rounds ∧ original.value ≠ some false then
    let checked := FieldCertificateDecision.compute n certificate
    ⟨some checked.verdict, original, checked.factorTests, checked.certificatePowerBudget⟩
  else ⟨original.value, original, 0, 0⟩

theorem small_value (csharp : Bool) (n rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (certificate : Option Certificate) (small : n < 2 ^ 64) (positive : 0 < rounds) :
    (compute csharp n rounds cap tables certificate).value = some (decide n.Prime) := by
  unfold compute
  dsimp only
  split
  · simp only [FieldCertificateDecision.exact_verdict]
  · rename_i bypass
    have rejected : (SEAEntryPrimalityWork.compute csharp n rounds cap tables).value = some false := by
      by_contra notRejected
      exact bypass ⟨small, positive, notRejected⟩
    have composite : ¬ n.Prime := by
      intro prime
      have accepted := (SEAEntryPrimeCompleteness.prime_value_iff csharp n rounds cap tables prime positive).mpr
        (Or.inl small)
      rw [rejected] at accepted
      cases accepted
    simp only [rejected, composite, decide_false]

theorem large_value (csharp : Bool) (n rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (certificate : Option Certificate) (large : 2 ^ 64 ≤ n) :
    (compute csharp n rounds cap tables certificate).value =
      (SEAEntryPrimalityWork.compute csharp n rounds cap tables).value := by
  have bypass : ¬ (n < 2 ^ 64 ∧ 0 < rounds ∧
      (SEAEntryPrimalityWork.compute csharp n rounds cap tables).value ≠ some false) :=
    fun guard => (Nat.not_lt.mpr large) guard.1
  simp only [compute, bypass, ite_false]

theorem certification_budget (csharp : Bool) (n rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (certificate : Option Certificate) :
    (compute csharp n rounds cap tables certificate).factorTests ≤ n ∧
    (compute csharp n rounds cap tables certificate).certificatePowerBudget ≤ 2 * nodeBudget n := by
  unfold compute
  dsimp only
  split
  · exact FieldCertificateDecision.complete_budget n certificate
  · exact ⟨Nat.zero_le _, Nat.zero_le _⟩

theorem small_prime_iff (csharp : Bool) (n rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (certificate : Option Certificate) (small : n < 2 ^ 64) (positive : 0 < rounds) :
    (compute csharp n rounds cap tables certificate).value = some true ↔ n.Prime := by
  rw [small_value csharp n rounds cap tables certificate small positive]
  simp only [Option.some.injEq, decide_eq_true_eq]

noncomputable def failures (csharp : Bool) (n rounds cap : Nat) (certificate : Option Certificate) :
    Finset (Draws n rounds cap) :=
  CurveEntryRawOrderProbability.failures n rounds cap
    (fun table => (compute csharp n rounds cap table certificate).value = some (decide n.Prime))

theorem full_decision_bound (csharp : Bool) (n rounds cap bits slack : Nat) (certificate : Option Certificate)
    (positive : 0 < rounds) (roundBound : rounds ≤ 2 ^ slack) (witnessBudget : bits + 1 ≤ 2 * rounds)
    (sampleBudget : bits + 1 + slack ≤ cap) :
    (failures csharp n rounds cap certificate).card * 2 ^ bits ≤ Fintype.card (Draws n rounds cap) := by
  classical
  by_cases small : n < 2 ^ 64
  · have noFailures : failures csharp n rounds cap certificate = ∅ := by
      ext bytes
      simp [failures, CurveEntryRawOrderProbability.failures,
        small_value csharp n rounds cap (SEAEntryByteLaw.sourceTable bytes) certificate small positive]
    simp [noFailures]
  · have large : 2 ^ 64 ≤ n := Nat.le_of_not_gt small
    have same : failures csharp n rounds cap certificate =
        CurveEntryCompositeSoundness.classificationFailures csharp n rounds cap := by
      ext bytes
      simp only [failures, CurveEntryCompositeSoundness.classificationFailures, CurveEntryRawOrderProbability.failures,
        Finset.mem_filter, Finset.mem_univ, true_and, large_value csharp n rounds cap _ certificate large]
    rw [same]
    exact CurveEntryCompositeSoundness.large_field_decision_bound csharp n rounds cap bits slack large
      positive roundBound witnessBudget sampleBudget

theorem full_decision_128 (csharp : Bool) (n rounds cap : Nat) (certificate : Option Certificate)
    (lowRounds : 65 ≤ rounds) (highRounds : rounds ≤ 256) (enoughDraws : 137 ≤ cap) :
    (failures csharp n rounds cap certificate).card * 2 ^ 128 ≤ Fintype.card (Draws n rounds cap) :=
  full_decision_bound csharp n rounds cap 128 8 certificate (by omega) highRounds (by omega) enoughDraws

theorem small_composite_rejected (csharp : Bool) (n rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables)
    (certificate : Option Certificate) (small : n < 2 ^ 64) (positive : 0 < rounds) (composite : ¬ n.Prime) :
    (compute csharp n rounds cap tables certificate).value = some false := by
  simp only [small_value csharp n rounds cap tables certificate small positive, composite, decide_false]

theorem small_sea_order (n : Nat) (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int)
    (rounds cap : Nat) (tables : SEAEntryPrimalityWork.Tables) (certificate : Option Certificate)
    (small : n < 2 ^ 64) (positive : 0 < rounds)
    (accepted : (compute input.csharp n rounds cap tables certificate).value = some true)
    (curve : (SEAObservationCurveEntry.compute input.csharp n input.a input.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue n raw)
    (room : input.csharp = true → 4 * SchoofCompactPrimeBound.cutoff n ≤ 2147483647) :
    ∃ prime : n.Prime,
      letI : Fact n.Prime := ⟨prime⟩
      SEAEntryAdmissionProbability.ReturnsOrder n input raw rounds cap tables := by
  have prime := (small_prime_iff input.csharp n rounds cap tables certificate small positive).mp accepted
  let : Fact n.Prime := ⟨prime⟩
  exact ⟨prime, (CurveEntryRawOrderProbability.sea_order_iff n input raw rounds cap tables
    positive curve matching room).mpr (Or.inl small)⟩

theorem small_schoof_order (n height : Nat) (input : SchoofCheckedCounterWork.Input n height)
    (supported : SchoofOriginalGeneratedEntry.Supported input) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (certificate : Option Certificate)
    (small : n < 2 ^ 64) (positive : 0 < rounds)
    (accepted : (compute input.csharp n rounds cap tables certificate).value = some true)
    (curve : SchoofCurveGuardWork.accepts n input.a input.b = true) :
    ∃ prime : n.Prime,
      letI : Fact n.Prime := ⟨prime⟩
      CurveEntryRawOrderProbability.SchoofReturnsOrder input supported rounds cap tables := by
  have prime := (small_prime_iff input.csharp n rounds cap tables certificate small positive).mp accepted
  let : Fact n.Prime := ⟨prime⟩
  exact ⟨prime, (CurveEntryRawOrderProbability.schoof_order_iff input supported rounds cap tables
    positive curve).mpr (Or.inl small)⟩

end Cryptopals.CurveEntryCertifiedPrimality
