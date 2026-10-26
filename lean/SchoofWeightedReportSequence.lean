import SchoofWeightedMemoBounds

set_option autoImplicit false

/-! Sequential public calls, allowing a different public result type from
the cached value type. Decoration is proved over the reached valid states. -/
namespace Cryptopals.SchoofWeightedReportSequence

open SchoofMemoizedRecurrence
open SchoofWeightedMemo (Report)

def collect {V R : Type} (step : Nat → Cache V → Report V R) :
    List Nat → Cache V → Report V (List R)
  | [], cache => ⟨some [],cache,0,0⟩
  | n::rest, cache =>
      let first := step n cache
      match first.result with
      | none => ⟨none,first.cache,first.arithmetic,first.cacheWork⟩
      | some value =>
          let later := collect step rest first.cache
          ⟨later.result.map (fun values => value::values),later.cache,
            first.arithmetic+later.arithmetic,first.cacheWork+later.cacheWork⟩

def decorate {V R : Type} (report : Report V V) (output : V → R) (fee : Nat) : Report V R :=
  ⟨report.result.map output,report.cache,report.arithmetic+fee,report.cacheWork⟩

theorem decorated_sequence {V R : Type} (privateStep : Nat → Cache V → Report V V)
    (publicStep : Nat → Cache V → Report V R) (output : V → R) (fee : Nat → Nat)
    (spec : Nat → V) (invariant : Cache V → Prop)
    (indices : List Nat)
    (success : ∀ n ∈ indices, ∀ state, invariant state →
      (privateStep n state).result=some (spec n) ∧ invariant (privateStep n state).cache)
    (law : ∀ n ∈ indices, ∀ state, invariant state →
      publicStep n state=decorate (privateStep n state) output (fee n))
    (cache : Cache V) (valid : invariant cache) :
    (SchoofWeightedMemo.children privateStep indices cache).result=some (indices.map spec) ∧
    collect publicStep indices cache=
      ⟨some (indices.map (fun n => output (spec n))),
       (SchoofWeightedMemo.children privateStep indices cache).cache,
       (SchoofWeightedMemo.children privateStep indices cache).arithmetic+(indices.map fee).sum,
       (SchoofWeightedMemo.children privateStep indices cache).cacheWork⟩ := by
  induction indices generalizing cache with
  | nil => exact ⟨rfl,rfl⟩
  | cons first rest ih =>
      have head := success first (by simp) cache valid
      have tail := ih
        (fun n member => success n (by simp only [List.mem_cons]; exact Or.inr member))
        (fun n member => law n (by simp only [List.mem_cons]; exact Or.inr member))
        (privateStep first cache).cache head.2
      have publicHead := law first (by simp) cache valid
      refine ⟨?_,?_⟩
      · simp only [SchoofWeightedMemo.children,head.1,tail.1,Option.map_some,List.map_cons]
      · simp only [collect,publicHead,decorate,head.1,Option.map_some,tail.2,
          SchoofWeightedMemo.children,tail.1,List.map_cons,List.sum_cons]
        congr 1; omega

theorem decorated_total {V R : Type} (privateStep : Nat → Cache V → Report V V)
    (publicStep : Nat → Cache V → Report V R) (output : V → R) (fee : Nat → Nat)
    (spec : Nat → V) (invariant : Cache V → Prop)
    (indices : List Nat)
    (success : ∀ n ∈ indices, ∀ state, invariant state →
      (privateStep n state).result=some (spec n) ∧ invariant (privateStep n state).cache)
    (law : ∀ n ∈ indices, ∀ state, invariant state →
      publicStep n state=decorate (privateStep n state) output (fee n))
    (cache : Cache V) (valid : invariant cache) :
    SchoofWeightedMemoBounds.total (collect publicStep indices cache)=
      SchoofWeightedMemoBounds.total (SchoofWeightedMemo.children privateStep indices cache)+
        (indices.map fee).sum := by
  rw [(decorated_sequence privateStep publicStep output fee spec invariant indices success law cache valid).2]
  unfold SchoofWeightedMemoBounds.total
  dsimp only
  omega

end Cryptopals.SchoofWeightedReportSequence
