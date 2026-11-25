import PaddingPeriodicScan47
import PaddingOracleHostMerge
import Mathlib.Data.Nat.Init
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingPeriodicWalk47

open PaddingIntervals PaddingOracleHistory PaddingPeriodicSeparation47
  PaddingSourceScan PaddingPeriodicScan47

/-- A scan walk with the same remaining-query-budget update used by the
controller's linear branch. -/
def budgetWalk (oracle : Int → Bool) (first : Int) : Nat → List Int
  | 0 => []
  | budget + 1 =>
      let scanned := scan oracle first (first + (budget : Int)) (budget + 1)
      match scanned.answer with
      | none => []
      | some hit =>
          if _progress : 0 < scanned.calls then
            hit :: budgetWalk oracle (hit + 1) (budget + 1 - scanned.calls)
          else []
termination_by fuel => fuel
decreasing_by
  dsimp [scanned] at _progress
  have within := calls_le oracle first (first + (budget : Int)) (budget + 1)
  omega

theorem budget_walk_length_le (oracle : Int → Bool) (first : Int)
    (fuel : Nat) : (budgetWalk oracle first fuel).length ≤ fuel := by
  induction fuel using Nat.strong_induction_on generalizing first with
  | h fuel ih =>
      cases fuel with
      | zero => simp [budgetWalk]
      | succ budget =>
          cases found : (scan oracle first (first + (budget : Int))
              (budget + 1)).answer with
          | none => simp [budgetWalk, found]
          | some hit =>
              have progress := nonempty_consumes oracle first
                (first + (budget : Int)) (budget + 1) (by omega) (by omega)
              have within := calls_le oracle first (first + (budget : Int))
                (budget + 1)
              have shorter := ih (budget + 1 -
                (scan oracle first (first + (budget : Int))
                  (budget + 1)).calls) (by omega) (hit + 1)
              simp only [budgetWalk, found, dite_eq_left progress,
                List.length_cons]
              omega

/-- The query-budget-preserving walk reaches every accepted witness within
its initial budget. Each recursive call removes exactly the queries already
spent by the scan. -/
theorem budget_walk_reaches_witness (oracle : Int → Bool) (first witness : Int)
    (fuel : Nat) (within : first ≤ witness ∧ witness < first + (fuel : Int))
    (accepted : oracle witness = true) :
    witness ∈ budgetWalk oracle first fuel := by
  induction fuel using Nat.strong_induction_on generalizing first with
  | h fuel ih =>
      cases fuel with
      | zero => omega
      | succ budget =>
          have sameLast : first + (((budget + 1 : Nat) : Int)) - 1 =
              first + (budget : Int) := by omega
          obtain ⟨hit, found, lower, upper, _⟩ :=
            scan_finds_before_witness oracle first witness (budget + 1)
              within accepted
          rw [sameLast] at found
          have props := found_properties oracle first (first + (budget : Int))
            hit (budget + 1) found
          have callsInt : ((scan oracle first (first + (budget : Int))
              (budget + 1)).calls : Int) = hit - first + 1 := by
            rw [props.2.2.2.1]
            omega
          have progress : 0 < (scan oracle first (first + (budget : Int))
              (budget + 1)).calls := by omega
          simp only [budgetWalk, found, dite_eq_left progress, List.mem_cons]
          by_cases same : hit = witness
          · exact Or.inl same.symm
          · have remaining : budget + 1 -
                (scan oracle first (first + (budget : Int)) (budget + 1)).calls <
                budget + 1 := by omega
            have nextWithin : hit + 1 ≤ witness ∧
                witness < hit + 1 + ((budget + 1 -
                  (scan oracle first (first + (budget : Int))
                    (budget + 1)).calls : Nat) : Int) := by omega
            exact Or.inr (ih _ remaining (hit + 1) nextWithin)

/-- The budget-preserving linear walk reaches a separating accepted query for
every fixed different candidate within one full modulus-length budget. -/
theorem budget_walk_reaches_separating_query
    (message rival inverse modulus b start : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ modulus)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus)
    (different : message ≠ rival)
    (inverseLaw : (message * inverse) % modulus = 1) :
    ∃ witness,
      witness ∈ budgetWalk
        (fun query => decide (PrefixAccepted (message * query) modulus b))
        start modulus.toNat ∧
      PrefixAccepted (message * witness) modulus b ∧
      ¬ PrefixAccepted (rival * witness) modulus b := by
  obtain ⟨witness, lower, upper, accepted, rejected⟩ :=
    separating_query_exists_in_every_period message rival inverse modulus b start
      largeB even wide canonicalMessage canonicalRival different inverseLaw
  have castModulus : (modulus.toNat : Int) = modulus := by omega
  refine ⟨witness, ?_, accepted, rejected⟩
  exact budget_walk_reaches_witness _ start witness modulus.toNat
    (by rw [castModulus]; exact ⟨lower, upper⟩)
    (by simpa using accepted)

theorem rejecting_refinement_excludes_rival
    (intervals : List Interval) (rival query modulus b : Int)
    (positiveQuery : 0 < query) (positiveModulus : 0 < modulus)
    (nonnegativeRival : 0 ≤ rival) (positiveB : 0 < b)
    (width : 3 * b ≤ modulus)
    (rejected : ¬ PrefixAccepted (rival * query) modulus b) :
    ¬ ContainsAny (PaddingOracleHostMerge.refine intervals query modulus b) rival := by
  intro survives
  have after := (PaddingOracleHostMerge.refine_exact intervals query modulus b rival).mp
    survives
  have accepted := (candidate_after_iff intervals query modulus b rival positiveQuery
    positiveModulus nonnegativeRival positiveB width).mp after
  exact rejected accepted.2

/-- Within a full-period query budget, the linear walk visits a multiplier
whose exact interval refinement removes a fixed different candidate. -/
theorem budget_walk_reaches_eliminating_query
    (message rival inverse modulus b start : Int)
    (startPositive : 0 < start)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ modulus)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus)
    (different : message ≠ rival)
    (inverseLaw : (message * inverse) % modulus = 1) :
    ∃ witness,
      witness ∈ budgetWalk
        (fun query => decide (PrefixAccepted (message * query) modulus b))
        start modulus.toNat ∧
      ∀ intervals : List Interval,
        ¬ ContainsAny
          (PaddingOracleHostMerge.refine intervals witness modulus b) rival := by
  obtain ⟨witness, lower, upper, accepted, rejected⟩ :=
    separating_query_exists_in_every_period message rival inverse modulus b start
      largeB even wide canonicalMessage canonicalRival different inverseLaw
  have castModulus : (modulus.toNat : Int) = modulus := by omega
  refine ⟨witness, ?_, ?_⟩
  · exact budget_walk_reaches_witness _ start witness modulus.toNat
      (by rw [castModulus]; exact ⟨lower, upper⟩)
      (by simpa using accepted)
  · intro intervals
    exact rejecting_refinement_excludes_rival intervals rival witness modulus b
      (by omega) (by omega) canonicalRival.1 (by omega) (by omega) rejected

end Cryptopals.PaddingPeriodicWalk47
