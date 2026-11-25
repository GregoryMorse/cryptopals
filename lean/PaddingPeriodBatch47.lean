import PaddingPeriodicWalk47

set_option autoImplicit false

namespace Cryptopals.PaddingPeriodBatch47

open PaddingIntervals PaddingOracleHistory PaddingSourceScan
  PaddingPeriodicWalk47

/-- Apply every accepted query in a fixed scan window to the exact interval
    representation. This is a mathematical fallback for plateau progress. -/
def refineBatch (intervals : List Interval) (queries : List Int)
    (modulus b : Int) : List Interval :=
  queries.foldl (fun current query =>
    PaddingOracleHostMerge.refine current query modulus b) intervals

theorem refine_batch_iff (intervals : List Interval) (queries : List Int)
    (candidate modulus b : Int)
    (positiveQueries : ∀ query ∈ queries, 0 < query)
    (positiveModulus : 0 < modulus) (nonnegativeCandidate : 0 ≤ candidate)
    (positiveB : 0 < b) (width : 3 * b ≤ modulus) :
    ContainsAny (refineBatch intervals queries modulus b) candidate ↔
      ContainsAny intervals candidate ∧
      ∀ query ∈ queries, PrefixAccepted (candidate * query) modulus b := by
  induction queries generalizing intervals with
  | nil => simp [refineBatch]
  | cons query tail ih =>
      have positive : 0 < query := positiveQueries query (List.mem_cons_self ..)
      have positiveTail : ∀ q ∈ tail, 0 < q := by
        intro q member
        exact positiveQueries q (List.mem_cons_of_mem query member)
      change ContainsAny
        (refineBatch (PaddingOracleHostMerge.refine intervals query modulus b)
          tail modulus b) candidate ↔ _
      rw [ih (PaddingOracleHostMerge.refine intervals query modulus b) positiveTail]
      rw [PaddingOracleHostMerge.refine_exact,
        candidate_after_iff intervals query modulus b candidate positive
          positiveModulus nonnegativeCandidate positiveB width]
      simp only [List.mem_cons, forall_eq_or_imp]
      simp only [and_assoc]

/-- Every recorded query in the budget-preserving walk was actually accepted
    and lies at or after the initial multiplier. -/
theorem budget_walk_member (oracle : Int → Bool) (first : Int) (fuel : Nat)
    (query : Int) (member : query ∈ budgetWalk oracle first fuel) :
    first ≤ query ∧ oracle query = true := by
  induction fuel using Nat.strong_induction_on generalizing first with
  | h fuel ih =>
      cases fuel with
      | zero => simp [budgetWalk] at member
      | succ budget =>
          cases found : (scan oracle first (first + (budget : Int))
              (budget + 1)).answer with
          | none => simp [budgetWalk, found] at member
          | some hit =>
              have props := found_properties oracle first (first + (budget : Int))
                hit (budget + 1) found
              have progress : 0 < (scan oracle first (first + (budget : Int))
                  (budget + 1)).calls := by
                rw [props.2.2.2.1]
                omega
              have shorter : budget + 1 -
                  (scan oracle first (first + (budget : Int))
                    (budget + 1)).calls < budget + 1 := by omega
              simp only [budgetWalk, found, dite_eq_left progress,
                List.mem_cons] at member
              rcases member with equal | later
              · subst query
                exact ⟨props.1, props.2.2.1⟩
              · have tail := ih _ shorter (hit + 1) later
                exact ⟨by omega, tail.2⟩

/-- Count the oracle calls made by the same finite scan recursion that
    produces `budgetWalk`. -/
def budgetWalkCalls (oracle : Int → Bool) (first : Int) : Nat → Nat
  | 0 => 0
  | budget + 1 =>
      let scanned := scan oracle first (first + (budget : Int)) (budget + 1)
      match scanned.answer with
      | none => scanned.calls
      | some hit =>
          if _progress : 0 < scanned.calls then
            scanned.calls + budgetWalkCalls oracle (hit + 1)
              (budget + 1 - scanned.calls)
          else scanned.calls
termination_by fuel => fuel
decreasing_by
  dsimp [scanned] at _progress
  have within := calls_le oracle first (first + (budget : Int)) (budget + 1)
  omega

/-- The fallback uses exactly the prescribed query budget, including when
    its last scan has no accepted answer. -/
theorem budget_walk_calls_eq_fuel (oracle : Int → Bool) (first : Int)
    (fuel : Nat) : budgetWalkCalls oracle first fuel = fuel := by
  induction fuel using Nat.strong_induction_on generalizing first with
  | h fuel ih =>
      cases fuel with
      | zero => simp [budgetWalkCalls]
      | succ budget =>
          cases found : (scan oracle first (first + (budget : Int))
              (budget + 1)).answer with
          | none =>
              have consumed := (absent_properties oracle first
                (first + (budget : Int)) (budget + 1) found).1
              have span : (first + (budget : Int) - first + 1).toNat =
                  budget + 1 := by omega
              rw [span, Nat.min_self] at consumed
              simpa only [budgetWalkCalls, found] using consumed
          | some hit =>
              have progress := nonempty_consumes oracle first
                (first + (budget : Int)) (budget + 1) (by omega) (by omega)
              have within := calls_le oracle first (first + (budget : Int))
                (budget + 1)
              have shorter : budget + 1 -
                  (scan oracle first (first + (budget : Int))
                    (budget + 1)).calls < budget + 1 := by omega
              have tail := ih _ shorter (hit + 1)
              simp only [budgetWalkCalls, found, dite_eq_left progress, tail]
              omega

/-- One full modulus period of accepted-query refinements leaves precisely
    the true canonical residue among candidates. The query work is bounded by
    the period itself; no stochastic premise is used. -/
theorem full_period_batch_exact
    (intervals : List Interval) (message inverse modulus b start : Int)
    (startPositive : 0 < start) (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ modulus)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (inverseLaw : (message * inverse) % modulus = 1)
    (inside : ContainsAny intervals message) :
    ∀ candidate, 0 ≤ candidate → candidate < modulus →
      (ContainsAny (refineBatch intervals
        (budgetWalk (fun query => decide
          (PrefixAccepted (message * query) modulus b)) start modulus.toNat)
        modulus b) candidate ↔ candidate = message) := by
  let oracle : Int → Bool := fun query =>
    decide (PrefixAccepted (message * query) modulus b)
  let hits := budgetWalk oracle start modulus.toNat
  have positiveHits : ∀ query ∈ hits, 0 < query := by
    intro query member
    have bounds := budget_walk_member oracle start modulus.toNat query member
    omega
  intro candidate candidateNonnegative candidateBelow
  rw [refine_batch_iff intervals hits candidate modulus b positiveHits
    (by omega) candidateNonnegative (by omega) (by omega)]
  constructor
  · intro survives
    by_cases equal : candidate = message
    · exact equal
    · obtain ⟨witness, witnessMember, _, rejected⟩ :=
        budget_walk_reaches_separating_query message candidate inverse modulus b start
          largeB even wide canonicalMessage
          ⟨candidateNonnegative, candidateBelow⟩ (by
            intro same
            exact equal same.symm) inverseLaw
      exact False.elim (rejected (survives.2 witness witnessMember))
  · intro equal
    subst candidate
    refine ⟨inside, ?_⟩
    intro query member
    exact of_decide_eq_true (budget_walk_member oracle start modulus.toNat query member).2

end Cryptopals.PaddingPeriodBatch47
