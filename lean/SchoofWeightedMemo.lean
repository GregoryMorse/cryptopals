import SchoofMemoCacheQuery

set_option autoImplicit false

/-! A value-computing memo evaluator with separate arithmetic and actual
manual cache-scan reports. Failure preserves all reached prefix work.
The arithmetic callback sees the generated child values, not an oracle. -/
namespace Cryptopals.SchoofWeightedMemo

open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning

structure Report (V R : Type) where
  result : Option R
  cache : Cache V
  arithmetic : Nat
  cacheWork : Nat

def accessFactor (doubleHit : Bool) : Nat := if doubleHit then 2 else 1

def erase {V R : Type} (report : Report V R) : Option (R×Cache V) :=
  report.result.map (fun value => (value,report.cache))

def children {V : Type} (step : Nat → Cache V → Report V V) :
    List Nat → Cache V → Report V (List V)
  | [], cache => ⟨some [],cache,0,0⟩
  | n::rest, cache =>
      let first := step n cache
      match first.result with
      | none => ⟨none,first.cache,first.arithmetic,first.cacheWork⟩
      | some value =>
          let later := children step rest first.cache
          ⟨later.result.map (fun values => value::values),later.cache,
            first.arithmetic+later.arithmetic,first.cacheWork+later.cacheWork⟩

def evaluate {V : Type} (doubleHit : Bool) (dependencies : Nat → List Nat)
    (assemble : Nat → List V → Option V) (assemblyWork : Nat → List V → Nat) :
    Nat → Nat → Cache V → Report V V
  | 0, _, cache => ⟨none,cache,0,0⟩
  | fuel+1, n, cache =>
      let queried := SchoofMemoCacheQuery.lookup n cache
      match queried.found with
      | some value => ⟨some value,cache,0,queried.cost*accessFactor doubleHit⟩
      | none =>
          let after := children (fun child => evaluate doubleHit dependencies assemble assemblyWork fuel child)
            (dependencies n) cache
          match after.result with
          | none => ⟨none,after.cache,after.arithmetic,queried.cost+after.cacheWork⟩
          | some values =>
              match assemble n values with
              | none => ⟨none,after.cache,after.arithmetic+assemblyWork n values,
                  queried.cost+after.cacheWork⟩
              | some value => ⟨some value,(n,value)::after.cache,
                  after.arithmetic+assemblyWork n values,
                  queried.cost+after.cacheWork+(n.size+2)⟩

theorem factor_positive (doubleHit : Bool) : 1 ≤ accessFactor doubleHit := by
  cases doubleHit <;> decide

theorem children_erasure {V : Type} (step : Nat → Cache V → Report V V)
    (indices : List Nat) (cache : Cache V) :
    erase (children step indices cache)=
      SchoofMemoizedRecurrence.children (fun n state => erase (step n state)) indices cache := by
  induction indices generalizing cache with
  | nil => rfl
  | cons first rest ih =>
      cases head : step first cache with
      | mk result after arithmetic cacheWork =>
          cases result with
          | none => simp [children,head,erase,SchoofMemoizedRecurrence.children]
          | some value =>
              have tail := ih after
              cases later : children step rest after with
              | mk result final tailArithmetic tailCacheWork =>
                  cases result with
                  | none =>
                      simp only [later,erase,Option.map_none] at tail
                      simp [children,head,later,erase,SchoofMemoizedRecurrence.children,← tail]
                  | some values =>
                      simp only [later,erase,Option.map_some] at tail
                      simp [children,head,later,erase,SchoofMemoizedRecurrence.children,← tail]

theorem evaluate_erasure {V : Type} (doubleHit : Bool) (dependencies : Nat → List Nat)
    (assemble : Nat → List V → Option V) (assemblyWork : Nat → List V → Nat)
    (fuel n : Nat) (cache : Cache V) :
    erase (evaluate doubleHit dependencies assemble assemblyWork fuel n cache)=
      SchoofMemoizedRecurrence.evaluate dependencies assemble fuel n cache := by
  induction fuel generalizing n cache with
  | zero => rfl
  | succ fuel ih =>
      have childlaw := children_erasure
        (fun child state => evaluate doubleHit dependencies assemble assemblyWork fuel child state)
        (dependencies n) cache
      have pointwise :
          (fun child state => erase (evaluate doubleHit dependencies assemble assemblyWork fuel child state))=
          (fun child state => SchoofMemoizedRecurrence.evaluate dependencies assemble fuel child state) := by
        funext child state
        exact ih child state
      rw [pointwise] at childlaw
      cases query : (SchoofMemoCacheQuery.lookup n cache).found with
      | some value =>
          have lookup := (SchoofMemoCacheQuery.lookup_value n cache).symm.trans query
          simp [evaluate,query,erase,SchoofMemoizedRecurrence.evaluate,lookup]
      | none =>
          have lookup := (SchoofMemoCacheQuery.lookup_value n cache).symm.trans query
          cases after : children
              (fun child state => evaluate doubleHit dependencies assemble assemblyWork fuel child state)
              (dependencies n) cache with
          | mk result final arithmetic cacheWork =>
              cases result with
              | none =>
                  simp only [after,erase,Option.map_none] at childlaw
                  simp [evaluate,query,after,erase,SchoofMemoizedRecurrence.evaluate,lookup,← childlaw]
              | some values =>
                  simp only [after,erase,Option.map_some] at childlaw
                  cases assembled : assemble n values with
                  | none =>
                      simp [evaluate,query,after,assembled,erase,SchoofMemoizedRecurrence.evaluate,lookup,← childlaw]
                  | some value =>
                      simp [evaluate,query,after,assembled,erase,SchoofMemoizedRecurrence.evaluate,lookup,← childlaw]

theorem children_none_prefix {V : Type} (step : Nat → Cache V → Report V V)
    (n : Nat) (rest : List Nat) (cache : Cache V) (failed : (step n cache).result=none) :
    children step (n::rest) cache =
      ⟨none,(step n cache).cache,(step n cache).arithmetic,(step n cache).cacheWork⟩ := by
  simp only [children,failed]

theorem cache_hit_exact {V : Type} (doubleHit : Bool) (dependencies : Nat → List Nat)
    (assemble : Nat → List V → Option V) (assemblyWork : Nat → List V → Nat)
    (fuel n : Nat) (cache : Cache V) (value : V) (hit : cache.lookup n=some value) :
    evaluate doubleHit dependencies assemble assemblyWork (fuel+1) n cache =
      ⟨some value,cache,0,(SchoofMemoCacheQuery.lookup n cache).cost*accessFactor doubleHit⟩ := by
  have found := (SchoofMemoCacheQuery.lookup_value n cache).trans hit
  simp only [evaluate,found]

end Cryptopals.SchoofWeightedMemo
