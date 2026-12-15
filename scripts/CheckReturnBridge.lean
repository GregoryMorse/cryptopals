import CheckReturnSites

/-! Join the live register theorem to both width profiles. The quota
    left at a call is recovered from the current state and the original
    budget. A complete copy of the preceding steps is unnecessary. -/

set_option autoImplicit false

namespace Cryptopals.ReturnBridge

open ReturnCaller ReturnSites ReturnBuffers ReturnFrame
open PaddingIntervals PaddingSourceController PaddingPublicEarlyController47
open PaddingPublicIntervalReadout47 PaddingOracleSourceTrace PaddingOracleHistory
open LiveWhole LiveTrace LiveBoundary LiveBank LiveRefinement

variable {n b d v bits len e x initial budget quota fuel cost spaceBits : ℕ}
variable {st : State} {seq : List Step} {f : ℤ → Bool}

theorem position {a j m A J M : ℕ} {now : State} {tail : List Step}
    (path : Timeline f n b d v st fuel seq a j m A J M)
    (atNow : At st seq now tail) :
    ∃ k i s t, now.queries+k = st.queries+fuel ∧ k ≤ fuel ∧
      Timeline f n b d v now k tail i s t A J M := by
  induction atNow generalizing fuel a j m with
  | here => exact ⟨_,_,_,_,rfl,le_rfl,path⟩
  | @later old now step seq tail here ih =>
    cases path with
    | @next _ _ k w z _ _ _ _ _ _ t _ _ _ _ _ rest =>
      obtain ⟨u,i,s,r,eq,le,run⟩ := ih rest
      have count := (choose_spec f n b old (k+1)).1
      let used := (choose f n b old (k+1)).calls
      change now.queries+u = old.queries+used+(k+1-used) at eq
      change used ≤ k+1 at count
      exact ⟨u,i,s,r,by omega,le.trans (Nat.sub_le _ _),run⟩

def controls (n b d bits len e x a y quota initial budget : ℕ) (now : State)
    (k i s t : ℕ) : Slot → List ℤ :=
  let env := environment n b d bits len e x a y quota now.queries k
  let counters := stateRow now initial budget i s t now.intervals.length
    (intervalTotal now.intervals)
  write (write (fun _ => []) .context env) .control counters

/-- At every prefix retain both the environment and the live counts.
    All semantic writes and interruptions are also covered by AtSite. -/
def Run (f : ℤ → Bool) (n b d v bits len e x a y quota initial budget : ℕ) :=
  ∃ steps, Route f n e y b initial budget d v steps ∧
  ∃ A J M, Timeline f n b d v (initialState b initial) budget steps 0 0 0 A J M ∧
    ∀ now tail, At (initialState b initial) steps now tail →
      AtSite f n b d v bits len now tail ∧
      ∃ k i s t, now.queries+k = initial+budget ∧
        Timeline f n b d v now k tail i s t A J M ∧
        let rows := controls n b d bits len e x a y quota initial budget now k i s t
        Held f n b d bits len now tail rows ∧
        ∀ snap, Partial (picture n b now tail) snap → ∀ pc : Fin 128,
          (∀ value, Fits d v bits len (quiet len snap pc rows value)) ∧
          ∀ j, Site f n b bits now j → DuringCall f n b d v bits len now tail pc rows snap j

theorem run (h : Size n b d v bits len) (exp : e < 2^bits) (input : x < n)
    (limit : quota ≤ 2000000) (f : ℤ → Bool) (a y : Fin n)
    (remaining : initial+budget ≤ quota) :
    Run f n b d v bits len e x a y quota initial budget := by
  obtain ⟨steps,route,every⟩ := along h f e y initial budget (remaining.trans limit)
  obtain ⟨A,J,M,_,_,timeline,counts⟩ := route.2.2.2.2.2.1
  refine ⟨steps,route,A,J,M,timeline,?_⟩
  intro now tail atNow
  have site := every now tail atNow
  obtain ⟨k,i,s,t,eq,_,rest⟩ := position timeline atNow
  change now.queries+k = initial+budget at eq
  obtain ⟨hi,hs,ht⟩ := LiveTrace.monotone rest
  have control := counts now tail atNow i hi s hs t ht
  have env : Outer n b d bits len
      (environment n b d bits len e x a y quota now.queries k) :=
    .context exp input a.isLt y.isLt limit (eq.trans_le remaining)
  have held : Held f n b d bits len now tail
      (controls n b d bits len e x a y quota initial budget now k i s t) :=
    .localStep (.caller .start .context env) .control control
  refine ⟨site,k,i,s,t,eq,rest,held,?_⟩
  intro snap part pc
  exact ⟨(site.2.1 _ held _ part pc).1,
    fun j event => (site.2.2 j event).2 _ held _ part pc⟩

/-- Both admission paths, either Euclidean convention, a missing answer
    and a successful return share the same arithmetic and space bounds. -/
def Result (n e x b d v bits len quota cost spaceBits : ℕ) : Prop :=
  Guaranteed n e x b d v bits len quota cost spaceBits ∧
  (∀ f initial, initial ≤ quota → AtSite f n b d v bits len (initialState b initial) []) ∧
  ∀ f (a y : Fin n) initial budget, initial+budget ≤ quota →
    Run f n b d v bits len e x a y quota initial budget

theorem result (h : Size n b d v bits len) (exp : e < 2^bits) (input : x < n)
    (limit : quota ≤ 2000000)
    (core : Guaranteed n e x b d v bits len quota cost spaceBits) :
    Result n e x b d v bits len quota cost spaceBits :=
  ⟨core,fun f _ le => early h f (le.trans limit),
    fun f a y _ _ remaining => run h exp input limit f a y remaining⟩

variable {p q : ℕ}

theorem width256 (hp : p.Prime) (hq : q.Prime)
    (size : 2^255 ≤ p*q ∧ p*q < 2^256) (exp : e < 2^256) (canonical : x < p*q)
    (limit : quota ≤ 2000000) :
    Result (p*q) e x (2^240) 242 263 256 32 quota 11154529134748856707 1194310 :=
  result (size256 size) exp canonical limit (whole256 hp hq size exp canonical limit)

set_option exponentiation.threshold 800 in
theorem width768 (hp : p.Prime) (hq : q.Prime)
    (size : 2^767 ≤ p*q ∧ p*q < 2^768) (exp : e < 2^768) (canonical : x < p*q)
    (limit : quota ≤ 2000000) :
    Result (p*q) e x (2^752) 754 775 768 96 quota 936200794564379502723 6752070 :=
  result (size768 size) exp canonical limit (whole768 hp hq size exp canonical limit)

#print axioms position
#print axioms run
#print axioms result
#print axioms width256
#print axioms width768

end Cryptopals.ReturnBridge
