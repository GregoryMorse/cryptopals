import CheckHostCounters
import CheckLiveTrace

/-! Running counts on the actual finite sequence of committed steps.
    Uncommitted work is charged to the enclosing call total. -/

set_option autoImplicit false

namespace Cryptopals.HostPositions

open LiveTrace HostCounters HostAdmission IntervalStorage
open PaddingSourceController PaddingPublicEarlyController47
open PaddingOracleSourceTrace PaddingPublicIntervalReadout47 PaddingOracleHistory

variable {n b d v fuel i j m A J M initial quota budget : ℕ} {f : ℤ → Bool}
variable {st now : State} {steps tail : List Step}

theorem visited_iff : At st steps now tail ↔
    ∃ pre, steps = pre ++ tail ∧ pre.foldl nextState st = now := by
  constructor
  · intro h
    induction h with
    | here => exact ⟨[],rfl,rfl⟩
    | @later old now step seq tail _ ih =>
      obtain ⟨pre,rfl,rfl⟩ := ih
      exact ⟨step::pre,rfl,rfl⟩
  · rintro ⟨pre,rfl,rfl⟩
    induction pre generalizing st with
    | nil => exact .here _ _
    | cons a rest ih => exact .later ih

theorem unique_cut {pre other : List Step} (p : steps = pre ++ tail)
    (q : steps = other ++ tail) : pre = other :=
  List.append_cancel_right (p.symm.trans q)

/-- Re-evaluation from the current state has the same answer and final
    state. Its call count includes any uncommitted final segment. -/
theorem continuation (e x : ℕ)
    (path : Timeline f n b d v st fuel steps i j m A J M)
    (here : At st steps now tail) :
    let full := runPublic f n e x b st fuel
    ∃ k i' j' m', st.queries ≤ now.queries ∧ now.queries+k = st.queries+fuel ∧
      Timeline f n b d v now k tail i' j' m' A J M ∧
      let rest := runPublic f n e x b now k
      rest.answer = full.answer ∧ rest.state = full.state ∧
        now.queries+rest.calls = st.queries+full.calls := by
  induction here generalizing fuel i j m with
  | here => exact ⟨_,_,_,_,le_rfl,rfl,path,rfl,rfl,rfl⟩
  | @later old now step seq tail here ih =>
    cases path with
    | @next _ _ k w z _ _ _ _ _ _ t read large proof hit pos later =>
      let r := choose f n b old (k+1)
      let next := nextState old (selectedStep n b old r t)
      have spec := choose_spec f n b old (k+1)
      have paid := (spec.2.2.2 t hit).2.2
      have count : r.calls ≤ k+1 := spec.1
      have eq : next.queries = old.queries+r.calls := rfl
      obtain ⟨u,i',j',m',le,balance,suffix,ans,state,calls⟩ := ih later
      change next.queries ≤ now.queries at le
      change now.queries+u = next.queries+(k+1-r.calls) at balance
      refine ⟨u,i',j',m',by omega,by omega,suffix,?_⟩
      dsimp only
      rw [runPublic.eq_def f n e x b old]
      simp only [read,not_le.mpr large,↓reduceIte,hit,dite_eq_left pos,dite_eq_left paid]
      refine ⟨ans,state,?_⟩
      change now.queries + _ = old.queries + (r.calls +
        (runPublic f n e x b next (k+1-r.calls)).calls)
      rw [← Nat.add_assoc,← eq]
      exact calls

/-- A nonzero remainder after the last commit belongs solely to a
    selection without a step. It never occurs on a successful return. -/
theorem terminal (e x : ℕ)
    (path : Timeline f n b d v st fuel [] i j m A J M) :
    let r := runPublic f n e x b st fuel
    r.state = st ∧ r.calls ≤ fuel ∧
      (r.calls = 0 ∨ (r.answer = none ∧ r.calls = (choose f n b st fuel).calls)) := by
  have bound := run_public_calls_le f n e x b st fuel
  refine ⟨?_,bound,?_⟩
  all_goals
    cases path with
    | done stop =>
      rw [runPublic.eq_def]
      cases read : readout st.intervals with
      | some z => simp
      | none =>
        by_cases small : intervalTotal st.intervals ≤ 3
        · simp [small]
        have zero := (stop.resolve_left (by simp [read])).resolve_left small
        subst fuel
        simp [small]
    | @last _ k w z _ _ _ read large proof stops =>
      rw [runPublic.eq_def]
      simp only [read,not_le.mpr large,↓reduceIte]
      cases hit : (choose f n b st (k+1)).answer with
      | none => simp
      | some t => simp [not_lt.mpr (stops t hit)]

def Prefix (st : State) (steps : List Step) (limit : ℕ) : Prop :=
  ∀ now tail, At st steps now tail →
    ∃ pre, steps = pre ++ tail ∧ pre.foldl nextState st = now ∧
      pre.foldl update ⟨0,st.maximum⟩ = ⟨pre.length,now.maximum⟩ ∧
      pre.length ≤ limit ∧ now.queries ≤ limit ∧ now.maximum ≤ 185 ∧
      now.intervals.length ≤ 185 ∧
      ∀ p ∈ [pre.length,now.queries,now.maximum,now.intervals.length],
        signed p = (p : ℤ)

theorem running_stats {e x : ℕ}
    (route : Route f n e x b initial budget d v steps)
    (bound : initial+budget ≤ quota) (cap : quota ≤ 2000000) :
    Prefix (initialState b initial) steps quota := by
  intro now tail here
  obtain ⟨pre,split,fold⟩ := visited_iff.mp here
  obtain ⟨_,_,_,_,_,path,_⟩ := route.2.2.2.2.2.1
  obtain ⟨k,_,_,_,_,balance,_⟩ := continuation e x path here
  have length := route.2.1.trans route.2.2.1
  rw [split,List.length_append] at length
  have ok := (route.2.2.2.2.2.2 now tail here).1
  have fits : Fits d now := by
    cases tail <;> exact ok.old
  have peak := fits.peak
  have size := fits.size
  change now.queries+k = initial+budget at balance
  refine ⟨pre,split,fold,?_,by omega,by omega,peak,size,?_⟩
  · rw [stats_state,fold,Nat.zero_add]
  · intro p hp
    simp only [List.mem_cons,List.not_mem_nil,or_false] at hp
    exact cast_exact (by omega)

theorem final_stats {e x : ℕ}
    (route : Route f n e x b initial budget d v steps) :
    let r := runPublic f n e x b (initialState b initial) budget
    steps.foldl update ⟨0,1⟩ = ⟨steps.length,r.state.maximum⟩ ∧
      ∀ z, r.state.maximum ≤ z ↔ 1 ≤ z ∧ ∀ a ∈ steps, a.after.length ≤ z := by
  let r := runPublic f n e x b (initialState b initial) budget
  obtain ⟨pre,split,fold⟩ := visited_iff.mp route.2.2.2.1
  rw [List.append_nil] at split
  subst pre
  have stats := stats_seed b initial steps
  rw [fold] at stats
  refine ⟨stats,fun z => ?_⟩
  have peak := peak_iff ⟨0,1⟩ steps z
  rw [stats] at peak
  exact peak

/-- The state stores the count at its last successful update. The two
    outer counters instead contain initial + calls, even without a result. -/
theorem final_accounting {e x : ℕ}
    (route : Route f n e x b initial budget d v steps) :
    let r := runPublic f n e x b (initialState b initial) budget
    ∃ paid extra, r.state.queries = initial+paid ∧ paid+extra = r.calls ∧
      paid+extra ≤ budget ∧ (r.answer ≠ none → extra = 0) ∧
      (0 < extra → r.answer = none ∧
        extra = (choose f n b r.state (budget-paid)).calls) := by
  let r := runPublic f n e x b (initialState b initial) budget
  obtain ⟨_,_,_,_,_,path,_⟩ := route.2.2.2.2.2.1
  obtain ⟨k,i',j',m',le,balance,suffix,ans,_,calls⟩ :=
    continuation e x path route.2.2.2.1
  let tail := runPublic f n e x b r.state k
  change initial ≤ r.state.queries at le
  change r.state.queries+k = initial+budget at balance
  change r.state.queries+tail.calls = initial+r.calls at calls
  change tail.answer = r.answer at ans
  have term := (terminal e x suffix).2.2
  change tail.calls = 0 ∨
    (tail.answer = none ∧ tail.calls = (choose f n b r.state k).calls) at term
  change ∃ paid extra, r.state.queries = initial+paid ∧ paid+extra = r.calls ∧ _
  have bound : r.calls ≤ budget := route.2.2.1
  refine ⟨r.state.queries-initial,tail.calls,by omega,by omega,by omega,?_,?_⟩
  · intro success
    exact term.resolve_right fun fail => success (ans.symm.trans fail.1)
  · intro pos
    obtain ⟨fail,eq⟩ := term.resolve_left (by omega)
    rw [show budget-(r.state.queries-initial) = k by omega]
    exact ⟨ans.symm.trans fail,eq⟩

#print axioms visited_iff
#print axioms unique_cut
#print axioms continuation
#print axioms terminal
#print axioms running_stats
#print axioms final_stats
#print axioms final_accounting

end Cryptopals.HostPositions
