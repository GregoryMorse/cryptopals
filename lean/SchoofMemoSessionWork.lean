import SchoofMemoScheduleMeaning
import SchoofMemoLookupWork

set_option autoImplicit false

/-! Persistent tagged-cache sessions across the actual selected index list.
This charges prior retained entries and repeated roots rather than resetting
the C# cache between calls. Prime selection itself is a separate theorem. -/
namespace Cryptopals.SchoofMemoSessionWork

open SchoofMemoizedRecurrence SchoofMemoScheduleWork SchoofMemoScheduleMeaning

def weight (indices : List Nat) : Nat := (indices.map (fun n => n.size+1)).sum

def session (indices : List Nat) (cache : Finset Nat) : Report :=
  walk (fun n => run .tagged (n+1) n) indices cache

theorem weight_cons (first : Nat) (rest : List Nat) :
    weight (first::rest)=first.size+1+weight rest := by rfl

theorem session_accounting (indices : List Nat) (cache : Finset Nat) :
    Accounting (fun _ => True) cache (session indices cache) indices.length :=
  walk_accounting (fun _ => True) (fun n => run .tagged (n+1) n) indices
    (fun n _ state => accounting_mono _ _ _ _ _
      (run_accounting .tagged (n+1) n state) (fun _ _ => True.intro)) cache

theorem session_misses_bound (indices : List Nat) (cache : Finset Nat) :
    (session indices cache).misses ≤ 9*weight indices := by
  induction indices generalizing cache with
  | nil => simp [session,walk,idle,weight]
  | cons first rest ih =>
      have head := misses_bound .tagged (first+1) first cache
      have tail := ih (run .tagged (first+1) first cache).cache
      change (run .tagged (first+1) first cache).misses+
          (session rest (run .tagged (first+1) first cache).cache).misses ≤
        9*weight (first::rest)
      rw [weight_cons]
      omega

theorem session_reads_bound (indices : List Nat) (cache : Finset Nat) :
    (session indices cache).reads ≤ 63*weight indices+indices.length := by
  have reads := (session_accounting indices cache).readUpper
  have misses := session_misses_bound indices cache
  omega

theorem session_cache_bound (indices : List Nat) (cache : Finset Nat) :
    (session indices cache).cache.card ≤ cache.card+9*weight indices := by
  have growth := (session_accounting indices cache).growth
  have misses := session_misses_bound indices cache
  omega

def cost (probe insertion : Nat) (indices : List Nat) (cache : Finset Nat) : Nat :=
  SchoofMemoLookupWork.walkCost (fun n => run .tagged (n+1) n)
    (fun n => SchoofMemoLookupWork.cost .tagged probe insertion (n+1) n) indices cache

theorem cost_bound (probe insertion : Nat) (indices : List Nat) (cache : Finset Nat) :
    cost probe insertion indices cache ≤
      (63*weight indices+indices.length)*((cache.card+9*weight indices)*probe+1)+
        9*weight indices*insertion := by
  have work := SchoofMemoLookupWork.walk_cost_bound (fun n => run .tagged (n+1) n)
    (fun n => SchoofMemoLookupWork.cost .tagged probe insertion (n+1) n)
    probe insertion indices (fun n _ state => (run_accounting .tagged (n+1) n state).retained)
    (fun n _ state => SchoofMemoLookupWork.cost_bound .tagged probe insertion (n+1) n state) cache
  change cost probe insertion indices cache ≤
    (session indices cache).reads*((session indices cache).cache.card*probe+1)+
      (session indices cache).misses*insertion at work
  have cells := session_cache_bound indices cache
  have reads := session_reads_bound indices cache
  have misses := session_misses_bound indices cache
  have readWork := Nat.mul_le_mul reads
    (Nat.add_le_add_right (Nat.mul_le_mul_right probe cells) 1)
  have insertWork := Nat.mul_le_mul_right insertion misses
  omega

theorem value_session_projection (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p)*(half : ZMod p)=1) (indices : List Nat)
    (cache : Cache SchoofDivisionMemo.Value)
    (valid : Valid (SchoofDivisionMemo.spec p a b half halfLaw) cache) :
    ∃ final, SchoofMemoizedRecurrence.children
        (fun n => SchoofDivisionMemo.memoPsi p a b half (n+1) n) indices cache =
          some (indices.map (SchoofDivisionMemo.spec p a b half halfLaw),final) ∧
      keys final = (session indices (keys cache)).cache ∧
      Valid (SchoofDivisionMemo.spec p a b half halfLaw) final :=
  children_projection (SchoofDivisionMemo.spec p a b half halfLaw)
    (fun n => SchoofDivisionMemo.memoPsi p a b half (n+1) n)
    (fun n => run .tagged (n+1) n) indices
    (fun n _ state stateValid => tagged_evaluator_projection p a b half halfLaw
      (n+1) n (by omega) state stateValid) cache valid

theorem value_session_bounds (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p)*(half : ZMod p)=1) (indices : List Nat)
    (cache : Cache SchoofDivisionMemo.Value)
    (valid : Valid (SchoofDivisionMemo.spec p a b half halfLaw) cache) :
    ∃ final, SchoofMemoizedRecurrence.children
        (fun n => SchoofDivisionMemo.memoPsi p a b half (n+1) n) indices cache =
          some (indices.map (SchoofDivisionMemo.spec p a b half halfLaw),final) ∧
      (keys final).card ≤ (keys cache).card+9*weight indices ∧
      (session indices (keys cache)).reads ≤ 63*weight indices+indices.length := by
  obtain ⟨final,returned,projected,_⟩ :=
    value_session_projection p a b half halfLaw indices cache valid
  exact ⟨final,returned,by rw [projected]; exact session_cache_bound indices (keys cache),
    session_reads_bound indices (keys cache)⟩

end Cryptopals.SchoofMemoSessionWork
