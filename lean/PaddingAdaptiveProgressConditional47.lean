import PaddingAdaptiveResumeJoin47
import PaddingCandidateDescent47
import PaddingSampledIntervals47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingAdaptiveProgressConditional47

open PaddingIntervals PaddingSourceController PaddingOracleSourceTrace
open PaddingCandidateDescent47 PaddingAdaptiveResumeJoin47
open PaddingSampledIntervals47

/-- If the adaptive run makes enough genuinely separating transitions, its
final interval state represents exactly the retained true candidate. -/
theorem run_separating_reaches_singleton (oracle : Int → Bool)
    (message modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (retained : message ∈ candidates b state.intervals)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (separating : SeparatingTrace modulus b state
      (run oracle modulus b state fuel).steps)
    (enough : (candidates b state.intervals).card ≤
      (run oracle modulus b state fuel).steps.length + 1) :
    candidates b (run oracle modulus b state fuel).state.intervals =
      {message} := by
  classical
  have final := run_domain_and_retains oracle message modulus b state fuel
    positiveB threeB domain retained honest
  have descent := source_execution_strict_descent
    (fun multiplier => oracle multiplier = true) modulus b
    (run oracle modulus b state fuel).state state
    (run oracle modulus b state fuel).steps positiveB threeB domain.1
    (run_spec oracle modulus b state fuel).1 separating
  have positiveFinal : 0 <
      (candidates b (run oracle modulus b state fuel).state.intervals).card :=
    Finset.card_pos.mpr ⟨message, final.2⟩
  have singletonCard :
      (candidates b (run oracle modulus b state fuel).state.intervals).card = 1 := by
    omega
  obtain ⟨candidate, singleton⟩ := Finset.card_eq_one.mp singletonCard
  have same : message = candidate := by
    rw [singleton] at final
    simpa using final.2
  subst candidate
  exact singleton

/-- The existing constant-time head readout recognizes that singleton final
state, even when the bounded run returned no answer at its cutoff. -/
theorem run_separating_reaches_head (oracle : Int → Bool)
    (message modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (retained : message ∈ candidates b state.intervals)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (separating : SeparatingTrace modulus b state
      (run oracle modulus b state fuel).steps)
    (enough : (candidates b state.intervals).card ≤
      (run oracle modulus b state fuel).steps.length + 1) :
    (run oracle modulus b state fuel).state.intervals.head? =
      some (message, message) := by
  have final := run_domain_and_retains oracle message modulus b state fuel
    positiveB threeB domain retained honest
  have singleton := run_separating_reaches_singleton oracle message modulus b
    state fuel positiveB threeB domain retained honest separating enough
  exact head_of_singleton_candidates b message _ final.1.1 singleton

/-- With enough recorded steps, an unresolved final interval state implies a
plateau. Thus a selector-level no-plateau theorem is the missing premise for
standalone adaptive completion. -/
theorem unresolved_enough_has_plateau (oracle : Int → Bool)
    (message modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (retained : message ∈ candidates b state.intervals)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (enough : (candidates b state.intervals).card ≤
      (run oracle modulus b state fuel).steps.length + 1)
    (unresolved : (run oracle modulus b state fuel).state.intervals.head? ≠
      some (message, message)) :
    PlateauTrace modulus b state (run oracle modulus b state fuel).steps := by
  by_contra noPlateau
  have separating : SeparatingTrace modulus b state
      (run oracle modulus b state fuel).steps := by
    by_contra notSeparating
    exact noPlateau ((not_separating_iff_plateau modulus b state _).mp notSeparating)
  exact unresolved (run_separating_reaches_head oracle message modulus b
    state fuel positiveB threeB domain retained honest separating enough)

end Cryptopals.PaddingAdaptiveProgressConditional47
