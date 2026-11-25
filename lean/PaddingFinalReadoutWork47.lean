import PaddingCanonicalReadoutWork47
import PaddingAdaptiveFinalReadout47
import Lean.Elab.Tactic.Omega
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.PaddingFinalReadoutWork47

open PaddingIntervals PaddingOracleHistory PaddingSourceController
open PaddingOracleSourceTrace PaddingSignedMultiReadout47
open PaddingReadoutWork47 PaddingCanonicalReadoutWork47
open PaddingMergedComponentBound47 PaddingAdaptiveResumeJoin47
open PaddingAdaptiveFinalReadout47
open PaddingCandidateDescent47
open PaddingMergedSeparation47
open PaddingAdaptiveProgressConditional47

/-- A full-window mathematical readout of the current intervals. This does
not run another refinement and is distinct from the controller's direct
singleton-list check. -/
def finalReadoutWithEuclidCalls (intervals : List Interval)
    (modulus : Int) : Option Nat × Nat :=
  readoutManyWithEuclidCalls 1 modulus.toNat 0 (modulus.toNat - 1)
    (intervals.map signedToHalfOpen)

theorem final_readout_value (intervals : List Interval) (modulus : Int) :
    (finalReadoutWithEuclidCalls intervals modulus).1 =
      signedReadout intervals 1 modulus.toNat 0 (modulus.toNat - 1) := by
  simp only [finalReadoutWithEuclidCalls, signedReadout,
    readout_many_euclid_calls_value]

theorem final_readout_work_bound (intervals : List Interval)
    (modulus b : Int) (bits : Nat)
    (positiveB : 0 < b) (domain : IntervalDomain b intervals)
    (components : intervals.length ≤ b.toNat)
    (widthFits : b.toNat ≤ 2 ^ bits) :
    (finalReadoutWithEuclidCalls intervals modulus).2 ≤
      4 * (2 * Nat.log 2 modulus.toNat + 1) *
        (2 * b.toNat + bits + 1) := by
  have mappedWidth : ∀ component ∈ intervals.map signedToHalfOpen,
      component.2 - component.1 ≤ 2 ^ bits := by
    intro component member
    obtain ⟨interval, inList, rfl⟩ := List.mem_map.mp member
    exact (half_open_width_le b interval positiveB
      (domain interval inList)).trans widthFits
  have counted := readout_many_euclid_calls_bound
    1 modulus.toNat 0 (modulus.toNat - 1) bits
    (intervals.map signedToHalfOpen) mappedWidth
  have fewer : 2 * (intervals.map signedToHalfOpen).length + bits + 1 ≤
      2 * b.toNat + bits + 1 := by
    simp only [List.length_map]
    omega
  exact counted.trans (Nat.mul_le_mul_left _ fewer)

/-- Every domain-valid controller run inherits a bound for the alternative
full-window readout applied directly to its final interval state. -/
theorem run_final_readout_work_bound
    (oracle : Int → Bool) (modulus b : Int) (bits fuel : Nat)
    (state : State) (positiveB : 0 < b)
    (domain : StateDomain b state)
    (initialComponents : state.intervals.length ≤ b.toNat)
    (widthFits : b.toNat ≤ 2 ^ bits) :
    (finalReadoutWithEuclidCalls
      (run oracle modulus b state fuel).state.intervals modulus).2 ≤
        4 * (2 * Nat.log 2 modulus.toNat + 1) *
          (2 * b.toNat + bits + 1) := by
  have execution := (run_spec oracle modulus b state fuel).1
  have finalDomain :=
    (source_execution_domain (fun value => oracle value = true)
      modulus b (run oracle modulus b state fuel).state state
      (run oracle modulus b state fuel).steps domain execution).1
  have finalComponents := run_final_components_le_width oracle modulus b
    state fuel domain.1 initialComponents
  exact final_readout_work_bound _ modulus b bits positiveB finalDomain
    finalComponents widthFits

/-- A singleton signed interval produces a one-cell half-open interval. -/
theorem singleton_half_open_width (message : Int) (nonnegative : 0 ≤ message) :
    (signedToHalfOpen (message, message)).2 -
      (signedToHalfOpen (message, message)).1 ≤ 2 ^ (0 : Nat) := by
  have lowerCast := Int.toNat_of_nonneg nonnegative
  have stopCast := Int.toNat_of_nonneg (by omega : 0 ≤ message + 1)
  simp only [signedToHalfOpen, pow_zero]
  omega

/-- On a proven singleton candidate set, the alternative readout has a
constant component factor and at most three interval-count evaluations. -/
theorem singleton_final_readout_work_bound
    (b message modulus : Int) (intervals : List Interval)
    (positiveB : 0 < b) (domain : IntervalDomain b intervals)
    (separated : SignedSeparated intervals)
    (unique : candidates b intervals = {message}) :
    (finalReadoutWithEuclidCalls intervals modulus).2 ≤
      12 * (2 * Nat.log 2 modulus.toNat + 1) := by
  classical
  have exactList := singleton_list_of_candidates b message intervals
    domain separated unique
  have nonnegative : 0 ≤ message := by
    have bNonnegative : 0 ≤ b := le_of_lt positiveB
    have member : message ∈ candidates b intervals := by
      rw [unique]
      simp
    have range := Finset.mem_Ico.mp (Finset.mem_filter.mp member).1
    omega
  subst intervals
  have width : ∀ component ∈ ([(message, message)] : List Interval).map
      signedToHalfOpen, component.2 - component.1 ≤ 2 ^ (0 : Nat) := by
    intro component member
    simp only [List.map_cons, List.map_nil, List.mem_cons, List.not_mem_nil,
      or_false] at member
    subst component
    exact singleton_half_open_width message nonnegative
  have bound := readout_many_euclid_calls_bound
    1 modulus.toNat 0 (modulus.toNat - 1) 0
    (([(message, message)] : List Interval).map signedToHalfOpen) width
  have simplified :
      4 * (2 * Nat.log 2 modulus.toNat + 1) * (2 * (0 + 1) + 0 + 1) =
        12 * (2 * Nat.log 2 modulus.toNat + 1) := by ring
  simpa only [finalReadoutWithEuclidCalls, List.length_map, List.length_cons,
    List.length_nil, Nat.add_zero, simplified] using bound

/-- On a domain-valid singleton state, the full-window mathematical readout
returns that candidate and has the constant-component work bound. -/
theorem singleton_final_readout_exact_and_work
    (b message modulus : Int) (intervals : List Interval)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : IntervalDomain b intervals)
    (separated : SignedSeparated intervals)
    (unique : candidates b intervals = {message}) :
    (finalReadoutWithEuclidCalls intervals modulus).1 =
        some message.toNat ∧
      (finalReadoutWithEuclidCalls intervals modulus).2 ≤
        12 * (2 * Nat.log 2 modulus.toNat + 1) := by
  classical
  have work := singleton_final_readout_work_bound b message modulus
    intervals positiveB domain separated unique
  have exactList := singleton_list_of_candidates b message intervals
    domain separated unique
  have positiveModulus : 0 < modulus := by omega
  have positiveNat : 0 < modulus.toNat := by omega
  have upperBound : modulus.toNat - 1 < modulus.toNat := by omega
  have nonnegative : 0 ≤ message := by
    have member : message ∈ candidates b intervals := by
      rw [unique]
      simp
    have range := Finset.mem_Ico.mp (Finset.mem_filter.mp member).1
    omega
  have candidateEq (candidate : Nat) :
      ContainsAny ([(message, message)] : List Interval) (candidate : Int) ↔
        candidate = message.toNat := by
    simp only [ContainsAny, List.mem_cons, List.not_mem_nil, or_false,
      exists_eq_left, Contains]
    have cast := Int.toNat_of_nonneg nonnegative
    omega
  have hitSingleton :
      PaddingMultiWindowCount47.hitUnion 1 modulus.toNat 0
        (modulus.toNat - 1) (intervals.map signedToHalfOpen) =
          {message.toNat} := by
    apply Finset.ext
    intro candidate
    rw [Finset.mem_singleton]
    rw [(full_window_hits_iff b modulus intervals candidate
      positiveModulus threeB domain)]
    rw [exactList]
    exact candidateEq candidate
  have one :
      (PaddingMultiWindowCount47.hitUnion 1 modulus.toNat 0
        (modulus.toNat - 1) (intervals.map signedToHalfOpen)).card = 1 := by
    rw [hitSingleton]
    simp
  obtain ⟨candidate, returned, singleton, _⟩ := signed_readout_complete
    intervals 1 modulus.toNat 0 (modulus.toNat - 1)
    positiveNat (by omega) upperBound
    (interval_domain_signed b intervals domain) separated one
  have same : candidate = message.toNat := by
    rw [hitSingleton] at singleton
    have member : candidate ∈ ({message.toNat} : Finset Nat) := by
      rw [singleton]
      simp
    exact Finset.mem_singleton.mp member
  subst candidate
  exact ⟨by rw [final_readout_value]; exact returned, work⟩

/-- Under the existing explicit separating-progress premise, the alternative
full-window readout of the controller's final state returns the true value
within the constant-component Euclidean-call bound. -/
theorem run_separating_final_readout_exact_and_work
    (oracle : Int → Bool) (message modulus b : Int)
    (state : State) (fuel : Nat)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (initialSeparated : SignedSeparated state.intervals)
    (retained : message ∈ candidates b state.intervals)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (separating : SeparatingTrace modulus b state
      (run oracle modulus b state fuel).steps)
    (enough : (candidates b state.intervals).card ≤
      (run oracle modulus b state fuel).steps.length + 1) :
    (finalReadoutWithEuclidCalls
      (run oracle modulus b state fuel).state.intervals modulus).1 =
        some message.toNat ∧
      (finalReadoutWithEuclidCalls
        (run oracle modulus b state fuel).state.intervals modulus).2 ≤
          12 * (2 * Nat.log 2 modulus.toNat + 1) := by
  have final := run_domain_and_retains oracle message modulus b state fuel
    positiveB threeB domain retained honest
  have separated := source_execution_separated
    (fun multiplier => oracle multiplier = true) modulus b
    (run oracle modulus b state fuel).state state
    (run oracle modulus b state fuel).steps initialSeparated
    (run_spec oracle modulus b state fuel).1
  have unique := run_separating_reaches_singleton oracle message modulus b
    state fuel positiveB threeB domain retained honest separating enough
  exact singleton_final_readout_exact_and_work b message modulus
    (run oracle modulus b state fuel).state.intervals positiveB threeB
    final.1.1 separated unique

end Cryptopals.PaddingFinalReadoutWork47
