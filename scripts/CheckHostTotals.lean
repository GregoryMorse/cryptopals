import CheckHostPopulation
import CheckPublicWidths

/-! Numerical correspondence on the two admitted profiles. The labels
    below record arbitrary completed calls. The response law and the
    production of the labels are separate obligations. -/

set_option autoImplicit false

namespace Cryptopals.HostTotals

open HostAdmission HostCounters HostPositions HostPopulation
open LiveBank LiveTrace PaddingOracleSourceTrace PaddingSourceController
open PaddingPublicEarlyController47

variable {n b d v bits len e x y initial budget quota price space p q : ℕ}
variable {f : ℤ → Bool} {steps : List Step}

def Counted (quota initial budget : ℕ) (r : EarlyReport) :=
  ∃ paid extra, r.state.queries = initial+paid ∧ paid+extra = r.calls ∧
    paid+extra ≤ budget ∧ (r.answer ≠ none → extra = 0) ∧
    ∀ pre middle post : List Bool,
      pre.length = initial → middle.length = paid → post.length = extra →
      Block quota (same 0) pre (same initial) ∧
      Block quota (same initial) middle (same r.state.queries) ∧
      Block quota (same r.state.queries) post (same (initial+r.calls)) ∧
      Block quota (same 0) (pre++middle++post) (same (initial+r.calls)) ∧
      signed (initial+r.calls) = ((initial+r.calls : ℕ) : ℤ) ∧
      (tick quota (same (initial+r.calls)) = none ↔ initial+r.calls = quota)

theorem counted (route : Route f n e y b initial budget d v steps)
    (bound : initial+budget ≤ quota) (cap : quota ≤ 2000000) :
    Counted quota initial budget (runPublic f n e y b (initialState b initial) budget) := by
  obtain ⟨paid,extra,cur,total,le,ok,_⟩ := final_accounting route
  refine ⟨paid,extra,cur,total,le,ok,?_⟩
  intro pre middle post hp hm ht
  have room : initial+paid+extra ≤ quota := by omega
  obtain ⟨a,c,_,cast,stop⟩ := committed_tail cap room hm ht
  rw [cur,← total,← Nat.add_assoc]
  refine ⟨?_,a,c,?_,cast,stop⟩
  · rw [exact_block (Nat.zero_le _),hp,Nat.zero_add]
    exact ⟨by omega,rfl⟩
  · rw [exact_block (Nat.zero_le _),List.length_append,List.length_append,
      hp,hm,ht,Nat.zero_add]
    exact ⟨room,rfl⟩

/-- In particular, if the whole allowance has been charged, another
    call would be refused. A return on the last allowed call is legal. -/
theorem exhausted {r : EarlyReport} (bill : Counted quota initial budget r)
    (whole : initial+budget = quota) (spent : r.calls = budget) :
    tick quota (same (initial+r.calls)) = none ∧
    ∃ paid extra, r.state.queries+extra = quota ∧ paid+extra = budget ∧
      (r.answer ≠ none → r.state.queries = quota) := by
  obtain ⟨paid,extra,cur,total,_,ok,_⟩ := bill
  exact ⟨(refusal (by omega)).mpr (by omega),paid,extra,by omega,by omega,
    fun yes => by have := ok yes; omega⟩

def Accounting (f : ℤ → Bool) (n e y b initial budget d quota : ℕ)
    (steps : List Step) : Prop :=
  let r := runPublic f n e y b (initialState b initial) budget
  Prefix (initialState b initial) steps quota ∧
  steps.foldl update ⟨0,1⟩ = ⟨steps.length,r.state.maximum⟩ ∧
  (∀ z, r.state.maximum ≤ z ↔ 1 ≤ z ∧ ∀ a ∈ steps, a.after.length ≤ z) ∧
  Counted quota initial budget r ∧
  (∀ now tail, At (initialState b initial) steps now tail → Agreement n now.intervals) ∧
  ∀ now tail, At (initialState b initial) steps now tail →
    IntervalStorage.Valid d (picture n b now tail)

theorem accounting (h : Size n b d v bits len)
    (route : Route f n e y b initial budget d v steps)
    (bound : initial+budget ≤ quota) (cap : quota ≤ 2000000) :
    Accounting f n e y b initial budget d quota steps :=
  ⟨running_stats route bound cap,(final_stats route).1,(final_stats route).2,
    counted route bound cap,each_list h route,fun now tail atNow =>
      (route.2.2.2.2.2.2 now tail atNow).1⟩

def Numeric (n e x b d v bits len quota price space : ℕ) : Prop :=
  (∀ manual checked, Entry manual checked n x quota len b) ∧
  signed quota = (quota : ℤ) ∧
  (signed (n.size+7)).tdiv 8 = (len : ℤ) ∧
  signed (8*(len-2)) = 8*((len : ℤ)-2) ∧
  (∀ i u, Visit n i u → signed i = (i : ℤ) ∧ (0 < u → signed (i+1) = (i : ℤ)+1)) ∧
  ReturnBridge.Result n e x b d v bits len quota price space ∧
  ∀ (f : ℤ → Bool) (y : Fin n) initial budget, initial+budget ≤ quota →
    ∀ steps, Route f n e y b initial budget d v steps →
      Accounting f n e y b initial budget d quota steps

theorem numeric (h : Size n b d v bits len)
    (exactSize : n.size = bits) (large : 11 ≤ len) (room : bits + 7 < 2^31)
    (scaleEq : b = 2^(8*(len-2))) (pos : 0 < x) (lt : x < n) (q : 0 < quota)
    (cap : quota ≤ 2000000) (proof : ReturnBridge.Result n e x b d v bits len quota price space) :
    Numeric n e x b d v bits len quota price space := by
  have host := fun manual checked =>
    profile manual checked exactSize h.bytes large room pos lt q cap
  obtain ⟨_,cost,cast,shift,all⟩ := host true true
  refine ⟨fun m c => ?_,cost,cast,shift,all,proof,?_⟩
  · rw [scaleEq]
    exact (host m c).1
  · intro f y start remaining bound _ route
    exact accounting h route bound cap

theorem width256 (hp : p.Prime) (hq : q.Prime)
    (size : 2^255 ≤ p*q ∧ p*q < 2^256) (exp : e < 2^256)
    (canonical : 0 < x ∧ x < p*q) (limit : 0 < quota ∧ quota ≤ 2000000) :
    Numeric (p*q) e x (2^240) 242 263 256 32 quota 11154529134748856707 1194310 :=
  numeric (size256 size) (PublicWidths.width256 size).1 (by decide) (by decide)
    rfl canonical.1 canonical.2 limit.1 limit.2
    (ReturnBridge.width256 hp hq size exp canonical.2 limit.2)

set_option exponentiation.threshold 800 in
theorem width768 (hp : p.Prime) (hq : q.Prime)
    (size : 2^767 ≤ p*q ∧ p*q < 2^768) (exp : e < 2^768)
    (canonical : 0 < x ∧ x < p*q) (limit : 0 < quota ∧ quota ≤ 2000000) :
    Numeric (p*q) e x (2^752) 754 775 768 96 quota 936200794564379502723 6752070 :=
  numeric (size768 size) (PublicWidths.width768 size).1 (by decide) (by decide)
    rfl canonical.1 canonical.2 limit.1 limit.2
    (ReturnBridge.width768 hp hq size exp canonical.2 limit.2)

#print axioms counted
#print axioms exhausted
#print axioms accounting
#print axioms numeric
#print axioms width256
#print axioms width768

end Cryptopals.HostTotals
