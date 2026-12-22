import CheckHostLists

/-! The two insertion directions have different costs on general
    lists. The reachable raw lists have a stronger order property. -/

set_option autoImplicit false

namespace Cryptopals.HostComparisons

open PaddingIntervals PaddingOracleHostMerge PaddingOracleHostRefine
open PaddingSourceController PaddingOracleSourceTrace PaddingRefinementWork47
open PaddingSignedMultiReadout47 PaddingMergedSeparation47
open IntervalGrowth IntervalStorage LiveTrace LiveBank HostOrdering HostLists

variable {xs prev : List Interval} {a : Interval}
variable {n b d v bits len initial budget quota e x : ℕ} {f : ℤ → Bool}
variable {st now final : State} {steps tail : List Step}

/-- Count endpoint-pair comparisons. Testing a zero cursor costs
    no comparison of endpoint pairs. -/
def probes (a : Interval) : List Interval → ℕ
  | [] => 0
  | x::rest => if lexBefore a x then probes a rest + 1 else 1

def cost (prev : List Interval) : List Interval → ℕ
  | [] => 0
  | a::xs => probes a prev.reverse + cost (place prev a) xs

theorem append_case (earlier : ∀ p ∈ prev, lexBefore p a) :
    cursor a prev.reverse = prev.length ∧ place prev a = prev ++ [a] ∧
    probes a prev.reverse = (if prev = [] then 0 else 1) := by
  have count : cursor a prev.reverse = prev.length ∧
      probes a prev.reverse = (if prev = [] then 0 else 1) := by
    cases eq : prev.reverse with
    | nil =>
      have empty := List.reverse_eq_nil_iff.mp eq
      simp [cursor,probes,empty]
    | cons y ys =>
      have first := earlier y (List.mem_reverse.mp (by rw [eq]; simp))
      have no : ¬ lexBefore a y := by unfold lexBefore at *; omega
      have length := congrArg List.length eq
      rw [List.length_reverse,List.length_cons] at length
      have ne : prev ≠ [] := by intro nil; simp [nil] at eq
      simp [cursor,probes,no,length,ne]
  exact ⟨count.1,by simp [place,count.1,insertion],count.2⟩

theorem forward_cost (order : xs.Pairwise lexBefore)
    (earlier : ∀ p ∈ prev, ∀ a ∈ xs, lexBefore p a) :
    cost prev xs = if prev = [] then xs.length-1 else xs.length := by
  induction xs generalizing prev with
  | nil => simp [cost]
  | cons a xs ih =>
    obtain ⟨head,tail⟩ := List.pairwise_cons.mp order
    obtain ⟨_,append,count⟩ := append_case (prev := prev) (a := a)
      (fun p hp => earlier p hp a List.mem_cons_self)
    have next : ∀ p ∈ prev ++ [a], ∀ x ∈ xs, lexBefore p x := by
      intro p hp x hx
      rcases List.mem_append.mp hp with yes|last
      · exact earlier p yes x (List.mem_cons_of_mem _ hx)
      · rw [List.mem_singleton.mp last]
        exact head x hx
    rw [cost,count,append,ih tail next]
    simp only [List.append_eq_nil_iff,List.cons_ne_nil,and_false,ite_false,List.length_cons]
    split <;> omega

theorem model_cost (order : xs.Pairwise lexBefore) :
    sortMeasured xs = (xs,xs.length-1) := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
    obtain ⟨head,tail⟩ := List.pairwise_cons.mp order
    have later := ih tail
    cases xs with
    | nil => rfl
    | cons x rest =>
      rw [sortMeasured,later]
      simp [insertMeasured,head x List.mem_cons_self]

theorem same_cost (order : xs.Pairwise lexBefore) :
    cost [] xs = (sortMeasured xs).2 ∧ cost [] xs = xs.length-1 := by
  rw [model_cost order,forward_cost order (by simp)]
  simp

theorem separated {ok : ℤ → Prop} (exec : SourceExecution ok n b final st steps)
    (start : SignedSeparated st.intervals) (here : At st steps now tail) :
    SignedSeparated now.intervals := by
  induction here with
  | here => exact start
  | @later old now a seq tail atStep ih =>
    rw [SourceExecution] at exec
    obtain ⟨_,_,_,_,_,answer,_,later⟩ := exec
    apply ih later
    change SignedSeparated a.after
    rw [answer]
    exact refine_separated _ _ _ _

theorem strict (digits : Digits d xs) (disjoint : SignedSeparated xs) :
    xs.Pairwise lexBefore := by
  induction xs with
  | nil => simp
  | cons a rest ih =>
    obtain ⟨first,tail⟩ := List.pairwise_cons.mp disjoint
    refine List.pairwise_cons.mpr ⟨?_,ih (fun z hz => digits z (List.mem_cons_of_mem _ hz)) tail⟩
    exact fun z hz => .inl (lt_of_le_of_lt (digits _ List.mem_cons_self).2.1 (first z hz))

theorem reached_cost {step : Step} (h : Size n b d v bits len)
    (route : Route f n e x b initial budget d v steps)
    (here : At (initialState b initial) steps now (step::tail)) :
    let raw := rawRefine now.intervals step.multiplier n b
    cost [] raw = (sortMeasured raw).2 ∧ cost [] raw = raw.length-1 ∧ cost [] raw ≤ 184 := by
  have sep := separated route.1 (by simp [SignedSeparated,initialState]) here
  have suffix := suffix_execution route.1 here
  rw [SourceExecution] at suffix
  have order := raw_ordered h.shape.parameters now.intervals step.multiplier suffix.2.1 sep
  have buf := (lists route here).1
  obtain ⟨eq,count⟩ := same_cost (strict buf.1 order)
  have size := buf.2.1
  exact ⟨eq,count,by rw [count]; omega⟩

#print axioms append_case
#print axioms forward_cost
#print axioms model_cost
#print axioms same_cost
#print axioms separated
#print axioms strict
#print axioms reached_cost

end Cryptopals.HostComparisons
