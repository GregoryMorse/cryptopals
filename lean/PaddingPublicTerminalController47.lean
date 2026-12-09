import PaddingPublicIntervalReadout47

set_option autoImplicit false

namespace Cryptopals.PaddingPublicTerminalController47

open PaddingIntervals PaddingOracleHistory PaddingOracleSourceTrace
open PaddingSourceController PaddingPublicCandidateReadout47
open PaddingPublicIntervalReadout47 ModularArithmetic

/-- The source controller's trace keeps every final interval inside the
    original prefix band. This is independent of whether the run answered. -/
theorem source_execution_domain (accepts : Int → Prop) (modulus b : Int)
    (final state : State) (steps : List Step)
    (domain : StateDomain b state)
    (execution : SourceExecution accepts modulus b final state steps) :
    StateDomain b final := by
  induction steps generalizing state with
  | nil =>
      change state = final at execution
      subst final
      exact domain
  | cons step rest ih =>
      obtain ⟨_, positive, _, _, _, afterEqual, _, later⟩ := execution
      have nextDomain : StateDomain b (nextState state step) := by
        constructor
        · change IntervalDomain b step.after
          rw [afterEqual]
          exact refine_domain b modulus step.multiplier state.intervals domain.1
        · intro previous equal
          change some step.multiplier = some previous at equal
          have same := Option.some.inj equal
          omega
      exact ih (nextState state step) nextDomain later

/-- The controller's final state retains the original plaintext on an honest
    prefix source, including when its ordinary readout has no answer. -/
theorem run_final_domain_and_retained (oracle : Int → Bool)
    (message modulus b : Int) (state : State) (fuel : Nat)
    (messageNonnegative : 0 ≤ message) (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (inside : ContainsAny state.intervals message)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b) :
    StateDomain b (run oracle modulus b state fuel).state ∧
      ContainsAny (run oracle modulus b state fuel).state.intervals message := by
  have source := (run_spec oracle modulus b state fuel).1
  have finalDomain := source_execution_domain
    (fun multiplier => oracle multiplier = true) modulus b
    (run oracle modulus b state fuel).state state
    (run oracle modulus b state fuel).steps domain source
  have trueSource := source_execution_transport
    (fun multiplier => oracle multiplier = true)
    (fun multiplier => PrefixAccepted (message * multiplier) modulus b)
    modulus b (run oracle modulus b state fuel).state state
    (run oracle modulus b state fuel).steps honest source
  exact ⟨finalDomain, source_execution_preserves message modulus b
    (run oracle modulus b state fuel).state state
    (run oracle modulus b state fuel).steps messageNonnegative
    positiveModulus positiveB width inside trueSource⟩

/-- A zero-oracle-call terminal check. The endpoint sum is tested before
    expanding a candidate list; the second result records modular powers. -/
def publicTerminalReadout (report : Report) (modulus exponent ciphertext : Nat) :
    Option Int × Nat :=
  match report.answer with
  | some value => (some value, 0)
  | none =>
      if intervalTotal report.state.intervals ≤ 3 then
        let checked := checkedReadout modulus exponent ciphertext
          (intervalCandidateList modulus report.state.intervals)
        (checked.1.map (fun value => (value.val : Int)), checked.2)
      else (none, 0)

theorem public_terminal_cost (report : Report)
    (modulus exponent ciphertext : Nat) :
    (publicTerminalReadout report modulus exponent ciphertext).2 ≤ 3 := by
  cases answer : report.answer with
  | some value => simp [publicTerminalReadout, answer]
  | none =>
      by_cases small : intervalTotal report.state.intervals ≤ 3
      · have checked := checked_readout_cost modulus exponent ciphertext
          (intervalCandidateList modulus report.state.intervals)
        have shortened := canonical_values_length_le modulus
          (intervalValuesAll report.state.intervals)
        have length := interval_values_length report.state.intervals
        have atMostThree :
            (intervalCandidateList modulus report.state.intervals).length ≤ 3 := by
          change (canonicalValues modulus
            (intervalValuesAll report.state.intervals)).length ≤ 3
          omega
        simp only [publicTerminalReadout, answer, small, ↓reduceIte]
        exact le_trans checked atMostThree
      · simp [publicTerminalReadout, answer, small]

/-- On every two-prime RSA key, a final state with at most three represented
    values yields the exact plaintext, including the controller's no-answer
    branch. The controller's convergence to this state remains a separate
    premise, not a hidden probabilistic claim. -/
theorem run_terminal_of_small (p q exponent inverseExponent : Nat)
    (b : Int) (state : State) (fuel : Nat) (oracle : Int → Bool)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (positiveB : 0 < b) (width : 3 * b ≤ (p * q : Nat))
    (domain : StateDomain b state) (actual : Fin (p * q))
    (inside : ContainsAny state.intervals (actual.val : Int))
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted ((actual.val : Int) * multiplier) (p * q : Nat) b)
    (small : intervalTotal
      (run oracle (p * q : Nat) b state fuel).state.intervals ≤ 3) :
    (publicTerminalReadout (run oracle (p * q : Nat) b state fuel)
      (p * q) exponent (powMod actual.val exponent (p * q))).1 =
      some (actual.val : Int) := by
  have positiveModulus : 0 < (p * q : Int) := by
    have positive : 0 < p * q := Nat.mul_pos hp.pos hq.pos
    exact_mod_cast positive
  have finalFacts := run_final_domain_and_retained oracle
    (actual.val : Int) (p * q : Nat) b state fuel
    (by omega) positiveModulus positiveB width domain inside honest
  simp only [Nat.cast_mul] at small finalFacts
  cases answer : (run oracle (p * q : Nat) b state fuel).answer with
  | none =>
      simp only [Nat.cast_mul] at answer
      have checked := three_value_interval_readout p q exponent inverseExponent b
        (run oracle (p * q : Nat) b state fuel).state.intervals
        hp hq different exponentPositive inversePositive key positiveB
        finalFacts.1.1 small actual finalFacts.2
      simp only [Nat.cast_mul] at checked
      simp [publicTerminalReadout, answer, small, checked.1]
  | some value =>
      simp only [Nat.cast_mul] at answer
      have correct := run_recovers oracle (actual.val : Int) value
        (p * q : Nat) b state fuel (by omega) positiveModulus positiveB width
        inside honest answer
      simp [publicTerminalReadout, answer, correct]

/-- Under the same honest two-prime RSA assumptions, this terminal route
    fails precisely when the original controller has no answer and its final
    interval endpoint sum exceeds three. No source event is omitted. -/
theorem run_terminal_failure_iff (p q exponent inverseExponent : Nat)
    (b : Int) (state : State) (fuel : Nat) (oracle : Int → Bool)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (positiveB : 0 < b) (width : 3 * b ≤ (p * q : Nat))
    (domain : StateDomain b state) (actual : Fin (p * q))
    (inside : ContainsAny state.intervals (actual.val : Int))
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted ((actual.val : Int) * multiplier) (p * q : Nat) b) :
    (publicTerminalReadout (run oracle (p * q : Nat) b state fuel)
      (p * q) exponent (powMod actual.val exponent (p * q))).1 ≠
      some (actual.val : Int) ↔
    (run oracle (p * q : Nat) b state fuel).answer = none ∧
      ¬ intervalTotal
        (run oracle (p * q : Nat) b state fuel).state.intervals ≤ 3 := by
  by_cases small : intervalTotal
      (run oracle (p * q : Nat) b state fuel).state.intervals ≤ 3
  · have recovered := run_terminal_of_small p q exponent inverseExponent b
      state fuel oracle hp hq different exponentPositive inversePositive key
      positiveB width domain actual inside honest small
    simp only [Nat.cast_mul] at recovered small
    simp [recovered, small]
  · cases answer : (run oracle (p * q : Nat) b state fuel).answer with
    | none =>
        simp only [Nat.cast_mul] at answer small
        simp [publicTerminalReadout, answer, small]
    | some value =>
        have positiveModulus : 0 < (p * q : Int) := by
          have positive : 0 < p * q := Nat.mul_pos hp.pos hq.pos
          exact_mod_cast positive
        have correct := run_recovers oracle (actual.val : Int) value
          (p * q : Nat) b state fuel (by omega) positiveModulus positiveB
          width inside honest answer
        simp only [Nat.cast_mul] at answer small
        simp [publicTerminalReadout, answer, correct, small]

end Cryptopals.PaddingPublicTerminalController47
