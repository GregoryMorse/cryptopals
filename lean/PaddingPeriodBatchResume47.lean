import PaddingPeriodBatch47
import PaddingSourceController

set_option autoImplicit false

namespace Cryptopals.PaddingPeriodBatchResume47

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceController PaddingPeriodBatch47 PaddingPeriodicWalk47

/-- Candidate semantics after an optimized controller run followed, only when
    it has no answer, by one full-period accepted-query batch. -/
def hybridCandidate (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat) (candidate : Int) : Prop :=
  let result := run oracle modulus b state fuel
  match result.answer with
  | some value => candidate = value
  | none => ContainsAny
      (refineBatch result.state.intervals
        (budgetWalk oracle 1 modulus.toNat) modulus b) candidate

/-- Every canonical candidate surviving the actual optimized prefix and its
    deterministic batch fallback is the true message, and the true message
    survives. This theorem does not assume that the optimized prefix itself
    converges. -/
theorem run_then_batch_recovers (oracle : Int → Bool)
    (message inverse modulus b : Int) (state : State) (fuel : Nat)
    (candidate : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0) (wide : 6 * b ≤ modulus)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalCandidate : 0 ≤ candidate ∧ candidate < modulus)
    (inverseLaw : (message * inverse) % modulus = 1)
    (inside : ContainsAny state.intervals message)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b) :
    hybridCandidate oracle modulus b state fuel candidate ↔ candidate = message := by
  have oracleEq : oracle = (fun query =>
      decide (PrefixAccepted (message * query) modulus b)) := by
    funext query
    cases observed : oracle query with
    | false =>
        have rejected : ¬ PrefixAccepted (message * query) modulus b := by
          intro accepted
          have trueValue := (honest query).mpr accepted
          rw [observed] at trueValue
          cases trueValue
        simp [rejected]
    | true =>
        have accepted := (honest query).mp observed
        simp [accepted]
  have hitsEq : budgetWalk oracle 1 modulus.toNat =
      budgetWalk (fun query => decide
        (PrefixAccepted (message * query) modulus b)) 1 modulus.toNat := by
    rw [oracleEq]
  have source := (run_spec oracle modulus b state fuel).1
  have truthSource := source_execution_transport
    (fun query => oracle query = true)
    (fun query => PrefixAccepted (message * query) modulus b)
    modulus b (run oracle modulus b state fuel).state
    state (run oracle modulus b state fuel).steps honest source
  have finalInside : ContainsAny (run oracle modulus b state fuel).state.intervals message :=
    source_execution_preserves message modulus b _ state _
      canonicalMessage.1 (by omega) (by omega) (by omega) inside truthSource
  cases found : (run oracle modulus b state fuel).answer with
  | some value =>
      have sound := run_recovers oracle message value modulus b state fuel
        canonicalMessage.1 (by omega) (by omega) (by omega)
        inside honest found
      simp only [hybridCandidate, found]
      rw [sound]
  | none =>
      simp only [hybridCandidate, found]
      rw [hitsEq]
      exact full_period_batch_exact
        (run oracle modulus b state fuel).state.intervals
        message inverse modulus b 1 (by omega) largeB even wide
        canonicalMessage inverseLaw finalInside candidate
        canonicalCandidate.1 canonicalCandidate.2

/-- The optimized prefix plus a possible complete-period fallback needs at
    most its original query budget plus one modulus period. -/
theorem run_then_batch_work_le (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat) :
    (run oracle modulus b state fuel).calls +
      budgetWalkCalls oracle 1 modulus.toNat ≤ fuel + modulus.toNat := by
  rw [budget_walk_calls_eq_fuel]
  exact Nat.add_le_add_right (run_spec oracle modulus b state fuel).2.1 _

/-- Calls actually charged by the hybrid; the fallback costs nothing after
    a successful optimized run. -/
def hybridCalls (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat) : Nat :=
  let result := run oracle modulus b state fuel
  result.calls + match result.answer with
    | some _ => 0
    | none => budgetWalkCalls oracle 1 modulus.toNat

theorem hybrid_calls_le (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat) :
    hybridCalls oracle modulus b state fuel ≤ fuel + modulus.toNat := by
  cases found : (run oracle modulus b state fuel).answer with
  | some value =>
      simp only [hybridCalls, found, Nat.add_zero]
      exact Nat.le_trans (run_spec oracle modulus b state fuel).2.1
        (Nat.le_add_right fuel modulus.toNat)
  | none =>
      simp only [hybridCalls, found]
      exact run_then_batch_work_le oracle modulus b state fuel

end Cryptopals.PaddingPeriodBatchResume47
