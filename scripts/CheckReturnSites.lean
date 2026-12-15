import CheckReturnCaller

/-! Derive the arguments of the simultaneous arithmetic evaluation from
    the current mathematical operation. The callers do not have to supply
    bounds on an intermediate register or a representation witness. -/

set_option autoImplicit false

namespace Cryptopals.ReturnSites

open LiveBank LiveBoundary LiveTrace LiveSearch LiveWhole ReturnFrame ReturnCaller
open PaddingSourceController PaddingOracleSourceTrace PaddingPublicEarlyController47
open PaddingFactorRecovery48 PaddingIntervals IntervalGrowth IntervalArithmetic
open IntervalStorage PaddingFastQuotientWindow47

variable {n b d v bits len e x budget initial : ℕ} {f : ℤ → Bool}
variable {st : State} {seq : List Step} {j : Job n}

structure Sum where
  count : ℕ
  divisor : ℕ
  slope : ℕ
  offset : ℕ

inductive SumAt (f : ℤ → Bool) (n b : ℕ) (st : State) : Sum → Prop
  | none : SumAt f n b st ⟨0,1,0,0⟩
  | lower {l u i k : ℕ} (visit : Visited f n b st l u i) (index : k ≤ i+3*b) :
      SumAt f n b st ⟨k,l,n,3*b-1⟩
  | upper {l u i k : ℕ} (visit : Visited f n b st l u i) (index : k ≤ i+3*b) :
      SumAt f n b st ⟨k,u,n,2*b+u-1⟩

theorem sum_arguments (h : Size n b d v bits len)
    (fits : IntervalStorage.Fits d st) (dom : IntervalDomain b st.intervals)
    {s : Sum} (site : SumAt f n b st s) :
    Box (2^v) s.count s.divisor s.slope s.offset ∧ s.divisor < 2^d := by
  cases site with
  | none =>
    have scale := h.shape.room
    have large := h.shape.large
    have width := h.width
    dsimp only
    constructor
    · constructor <;> omega
    · omega
  | lower visit index =>
    obtain ⟨domain,endBound,_⟩ := visited_room h fits dom visit
    obtain ⟨box,le,_⟩ := floor_inputs h domain (index.trans endBound)
    exact ⟨box,le⟩
  | upper visit index =>
    obtain ⟨domain,endBound,_⟩ := visited_room h fits dom visit
    exact (floor_inputs h domain (index.trans endBound)).2.2

/-- All four calls from a split come from the same visited interval. -/
theorem split_arguments {l u i k t : ℕ} (visit : Visited f n b st l u i)
    (le : k ≤ t) (index : t ≤ i+3*b) :
    SumAt f n b st ⟨k,l,n,3*b-1⟩ ∧ SumAt f n b st ⟨k,u,n,2*b+u-1⟩ ∧
    SumAt f n b st ⟨midpoint k t,l,n,3*b-1⟩ ∧
    SumAt f n b st ⟨midpoint k t,u,n,2*b+u-1⟩ := by
  have mid : midpoint k t ≤ i+3*b := by unfold midpoint; omega
  exact ⟨.lower visit (le.trans index),.upper visit (le.trans index),
    .lower visit mid,.upper visit mid⟩

/-- An operation may need just one of these computations. Giving them
    simultaneous independent operands also handles overlap on return. -/
def job (s : Sum) (base : Fin n) (exp x a m y r word : ℕ) : Job n :=
  ⟨s.count,s.divisor,s.slope,s.offset,exp,base,x,a,m,y,r,word⟩

inductive Site (f : ℤ → Bool) (n b bits : ℕ) (st : State) : Job n → Prop
  | standard {s : Sum} {e : ℕ} (sum : SumAt f n b st s)
      (base x a y word : Fin n) (exp : e < 2^bits) :
      Site f n b bits st (job s base e x a n y n word)
  | alternate {s : Sum} {e : ℕ} (sum : SumAt f n b st s) (x : Fin n)
      (exp : e < 2^bits) (positive : 0 < x.val) (proper : 1 < factorFromResidue x n) :
      Site f n b bits st (let m := periodFromFactor n (factorFromResidue x n)
        job s x (RSA.inverse e m).toNat x e m e m (recoverFromFactor x e n))

theorem byte_capacity (h : Size n b d v bits len) : n < 256^len := by
  rw [IntegerBoundary.radix,← h.bytes]
  exact h.high

theorem admitted (h : Size n b d v bits len)
    (fits : IntervalStorage.Fits d st) (dom : IntervalDomain b st.intervals)
    (site : Site f n b bits st j) : Admitted d v bits len j := by
  cases site with
  | standard sum base x a y word exp =>
    obtain ⟨box,narrow⟩ := sum_arguments h fits dom sum
    exact ⟨box,narrow,exp,x.isLt,a.isLt.trans h.high,h.high,y.isLt.trans h.high,
      h.head.1,h.high,word.isLt.trans (byte_capacity h)⟩
  | @alternate s e sum x exp positive proper =>
    obtain ⟨box,narrow⟩ := sum_arguments h fits dom sum
    obtain ⟨pos,ml,_⟩ := alternate_row h x.isLt positive proper e
    have inv := RSA.inverse_bounds e _ pos
    have value : recoverFromFactor x e n < n := ModularArithmetic.powMod_bound _ _ _ h.head.1
    refine ⟨box,narrow,?_,x.isLt,exp,ml,exp,pos,ml,value.trans (byte_capacity h)⟩
    dsimp only [job]
    omega

/-- Every signed input to a power is reduced before that call. -/
def reduced (h : 0 < n) (z : ℤ) : Fin n :=
  ⟨(z%(n:ℤ)).toNat,by
    have pos : 0 < (n:ℤ) := by omega
    have low := Int.emod_nonneg z pos.ne'
    have high := Int.emod_lt_of_pos z pos
    omega⟩

theorem signed_site (h : Size n b d v bits len) (exp : e < 2^bits)
    (x a y word : Fin n) (z : ℤ) :
    Site f n b bits st (job ⟨0,1,0,0⟩ (reduced h.head.1 z) e x a n y n word) :=
  .standard .none _ _ _ _ _ exp

theorem output_site (h : Size n b d v bits len) (exp : e < 2^bits)
    (x a y : Fin n) :
    let out : Fin n := ⟨(y.val*(RSA.inverse a n).toNat)%n,Nat.mod_lt _ h.head.1⟩
    Site f n b bits st (job ⟨0,1,0,0⟩ out e x a n a n out) :=
  .standard .none _ _ _ _ _ exp

def AtSite (f : ℤ → Bool) (n b d v bits len : ℕ) (st : State) (seq : List Step) :=
  CoveredAt f n b d v bits len st seq ∧ BoundAt f n b d v bits len st seq ∧
  ∀ j, Site f n b bits st j → Admitted d v bits len j ∧
    ∀ rows, Held f n b d bits len st seq rows →
    ∀ snap, ReturnBuffers.Partial (picture n b st seq) snap → ∀ pc : Fin 128,
      DuringCall f n b d v bits len st seq pc rows snap j

theorem at_site (h : Size n b d v bits len)
    (fits : IntervalStorage.Fits d st) (dom : IntervalDomain b st.intervals)
    (cover : CoveredAt f n b d v bits len st seq) : AtSite f n b d v bits len st seq := by
  refine ⟨cover,bound_at h cover,?_⟩
  intro j site
  have ad := admitted h fits dom site
  exact ⟨ad,fun _ held _ part pc => call_at h ad cover held part pc⟩

/-- Supply domain and arithmetic evidence for the same selected steps
    that carry the running counters, even at a terminal failed selection. -/
theorem along (h : Size n b d v bits len) (f : ℤ → Bool) (e x initial budget : ℕ)
    (limit : initial+budget ≤ 2000000) :
    ∃ seq, Route f n e x b initial budget d v seq ∧
      ∀ now tail, At (initialState b initial) seq now tail →
        AtSite f n b d v bits len now tail := by
  obtain ⟨seq,route,cover,_⟩ := during h f e x initial budget limit
  have large := h.shape.large
  have enough : budget ≤ 2000000 := by omega
  have full := h.full
  have cap := default_capacity h.shape.parameters (by exact_mod_cast full) enough
  obtain ⟨_,_,charge,_⟩ := full_width_cost f n e x h.shape.parameters
    (by exact_mod_cast full) initial budget enough
  have depth := route.2.1.trans route.2.2.1
  obtain ⟨_,_,each,_⟩ := prefix_cost h.shape.parameters initial budget (by omega)
    _ seq route.1 depth charge
  obtain ⟨_,chain⟩ := trace_fits (by omega) h.width.symm.le cap _ _ seq route.1
    (charge.trans limit) each (by simp [initialState]) (by simp [initialState])
    (by simp [PriorFits,initialState])
  refine ⟨seq,route,?_⟩
  intro now tail atNow
  obtain ⟨valid,rest⟩ := suffix chain each atNow
  exact at_site h (trace_head valid) (domains rest) (cover now tail atNow)

theorem early (h : Size n b d v bits len) (f : ℤ → Bool)
    (limit : initial ≤ 2000000) :
    AtSite f n b d v bits len (initialState b initial) [] := by
  obtain ⟨steps,route,atStep⟩ := along h f 0 0 initial 0 limit
  have zero := route.2.1.trans route.2.2.1
  have nil : steps = [] := List.eq_nil_of_length_eq_zero (Nat.eq_zero_of_le_zero zero)
  subst steps
  exact atStep _ _ (.here _ _)

#print axioms sum_arguments
#print axioms split_arguments
#print axioms byte_capacity
#print axioms admitted
#print axioms signed_site
#print axioms output_site
#print axioms at_site
#print axioms along
#print axioms early

end Cryptopals.ReturnSites
