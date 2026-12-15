import CheckReturnBridge

/-! Exercise the result theorem at the actual entry, selection and
    terminal sites. These lemmas use only branch data and the checked
    width profile. They require no storage premises. -/

set_option autoImplicit false

namespace Cryptopals.ReturnCoverage

open ReturnBridge ReturnCaller ReturnSites ReturnExecution ReturnFrame ReturnBuffers
open PaddingIntervals PaddingSourceController PaddingPublicEarlyController47
open PaddingPublicIntervalReadout47 PaddingOracleSourceTrace PaddingOracleHistory
open LiveWhole LiveTrace LiveBoundary LiveBank LiveRefinement PaddingFactorRecovery48
open PaddingFastQuotientWindow47 IntervalArithmetic

variable {n b d v bits len e x initial budget quota fuel cost spaceBits : ℕ}
variable {st : State} {seq : List Step} {f : ℤ → Bool}

theorem filtered {p q k t : ℕ} (h : Size (p*q) b d v bits len)
    (proof : Result (p*q) e x b d v bits len quota cost spaceBits)
    (hp : p.Prime) (hq : q.Prime) (exp : e < 2^bits) (input : x < p*q)
    (cap : quota ≤ 2000000) {accept : ℕ → Bool}
    (first : CoprimePrefix.First (p*q) quota accept k) (time : t ≤ k) :
    let here := initialState b (CoprimePrefix.used (p*q) t)
    let rows := write (fun _ => []) .entry (entry (p*q) quota t)
    ∃ a : Fin (p*q), a.val = t+2 ∧
      DuringCall f (p*q) b d v bits len here [] 0 rows (picture (p*q) b here [])
        (job ⟨0,1,0,0⟩ a e x a (p*q) a (p*q) 0) := by
  have inside : CoprimePrefix.used (p*q) t ≤ quota ∧ t+2 < p*q := by
    rcases le_total p q with order|order
    · obtain ⟨le,lt,_⟩ := entry_row h hp hq order cap first time
      exact ⟨le,lt⟩
    · rw [Nat.mul_comm p q] at h first ⊢
      obtain ⟨le,lt,_⟩ := entry_row h hq hp order cap first time
      exact ⟨le,lt⟩
  let a : Fin (p*q) := ⟨_,inside.2⟩
  have site := proof.2.1 f _ inside.1
  refine ⟨a,rfl,?_⟩
  have op := Site.standard (st := initialState b (CoprimePrefix.used (p*q) t))
    (f := f) (b := b) .none a ⟨x,input⟩ a a ⟨0,h.head.1⟩ exp
  exact (site.2.2 _ op).2 _ (.caller .start .entry (.prefixAt rfl hp hq cap first time))
    _ .commit 0

theorem alternate (proof : Result n e x b d v bits len quota cost spaceBits)
    (input : x < n) (exp : e < 2^bits) (positive : 0 < x)
    (proper : 1 < factorFromResidue x n) :
    let here := initialState b 0
    let m := periodFromFactor n (factorFromResidue x n)
    let rows := write (write (fun _ => []) .entry (guardRow n x)) .result (alternateRow n e x)
    DuringCall f n b d v bits len here [] 0 rows (picture n b here [])
      (job ⟨0,1,0,0⟩ ⟨x,input⟩ (RSA.inverse e m).toNat x e m e m (recoverFromFactor x e n)) := by
  have site := proof.2.1 f 0 (Nat.zero_le _)
  exact (site.2.2 _ (.alternate .none ⟨x,input⟩ exp positive proper)).2 _
    (.caller (.caller .start .entry (.guard input)) .result (.alternate e input positive proper))
    _ .commit 0

/-- All four partial sums run with the actual seed, interval bounds
    and split operands retained, even if the arithmetic is interrupted. -/
theorem split (site : AtSite f n b d v bits len st seq)
    {l u i k t dep : ℕ} (visit : Visited f n b st l u i)
    (order : k ≤ t) (index : t ≤ i+3*b) (depth : dep ≤ d+1)
    (base x a y word : Fin n) (exp : e < 2^bits)
    {rows : Slot → List ℤ} (held : Held f n b d bits len st seq rows) :
    let active := write rows .split (LiveSearch.splitRow l u n b k t dep)
    let mid := midpoint k t
    let covered := fun s => DuringCall f n b d v bits len st seq 0 active
      (picture n b st seq) (job s base e x a n y n word)
    covered ⟨k,l,n,3*b-1⟩ ∧ covered ⟨k,u,n,2*b+u-1⟩ ∧
    covered ⟨mid,l,n,3*b-1⟩ ∧ covered ⟨mid,u,n,2*b+u-1⟩ := by
  obtain ⟨a1,a2,a3,a4⟩ := split_arguments visit order index
  have saved := Held.localStep held .split (.split visit order index depth)
  have each := fun {s} (arg : SumAt f n b st s) =>
    (site.2.2 _ (.standard arg base x a y word exp)).2 _ saved _ .commit 0
  exact ⟨each a1,each a2,each a3,each a4⟩

/-- A terminal result is either missing and needs no correction, or
    the exact value in the report is available to the final operation. -/
theorem finish (h : Size n b d v bits len) (exp : e < 2^bits) (input : x < n)
    (a y : Fin n) (route : Run f n b d v bits len e x a y quota initial budget) :
    let st := initialState b initial
    let r := runPublic f n e y b st budget
    let snap := picture n b r.state []
    ∃ rows, Held f n b d bits len r.state [] rows ∧
      Fits d v bits len (quiet len snap 0 rows 0) ∧
      ∀ z, r.answer = some z →
        ∃ value : Fin n, (value.val : ℤ) = z ∧
          let out : Fin n := ⟨(value.val*(RSA.inverse a n).toNat)%n,Nat.mod_lt _ h.head.1⟩
          let after := write rows .result (output n e a value)
          DuringCall f n b d v bits len r.state [] 0 rows snap
            (job ⟨0,1,0,0⟩ out e x a n a n out) ∧
          Fits d v bits len (quiet len snap 0 after out) := by
  obtain ⟨steps,trace,_,_,_,_,positions⟩ := route
  obtain ⟨site,_,_,_,_,_,_,held,every⟩ := positions _ _ trace.2.2.2.1
  refine ⟨_,held,(every _ .commit 0).1 0,?_⟩
  intro z eq
  obtain ⟨lo,hi⟩ := trace.2.2.2.2.1 z eq
  let value : Fin n := ⟨z.toNat,by omega⟩
  have same : (value.val : ℤ) = z := Int.toNat_of_nonneg lo
  have op := output_site (f := f) (st := (runPublic f n e y b (initialState b initial) budget).state)
    h exp ⟨x,input⟩ a value
  have final := commit_result h (site.2.2 _ op).1 site.1 held .commit 0 .result
    (.inl (.result e a.isLt value.isLt))
  exact ⟨value,same,final.1,final.2.2.1⟩

#print axioms filtered
#print axioms alternate
#print axioms split
#print axioms finish

end Cryptopals.ReturnCoverage
