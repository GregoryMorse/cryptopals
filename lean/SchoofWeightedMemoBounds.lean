import SchoofWeightedMemoCache
import SchoofMemoSessionWork

set_option autoImplicit false

/-! Total arithmetic plus cache work, including retained tagged sessions.
The supplied index list is executed literally; selection bounds are separate. -/
namespace Cryptopals.SchoofWeightedMemoBounds

open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning SchoofRecurrenceSchedule

def total {V R : Type} (report : SchoofWeightedMemo.Report V R) : Nat :=
  report.arithmetic+report.cacheWork

def budget (doubleHit : Bool) (initial n bits unit : Nat) : Nat :=
  9*(n.size+1)*unit+
    (63*(n.size+1)+1)*SchoofWeightedMemo.accessFactor doubleHit*
      ((initial+9*(n.size+1))*SchoofMemoLookupWork.probeBudget bits+1)+
    9*(n.size+1)*(bits+2)

theorem checked_bound {V : Type} (doubleHit : Bool) (route : Route) (spec : Nat → V)
    (fuel n bits unit : Nat) (cache : Cache V) (report : SchoofWeightedMemo.Report V V)
    (checked : SchoofWeightedMemoCache.Checked spec (spec n) cache
      (SchoofMemoScheduleWork.run route fuel n (keys cache)) report bits unit doubleHit) :
    total report ≤ budget doubleHit (keys cache).card n bits unit := by
  have misses := SchoofMemoScheduleWork.misses_bound route fuel n (keys cache)
  have reads := SchoofMemoScheduleWork.reads_bound route fuel n (keys cache)
  have cells := SchoofMemoScheduleWork.final_cache_bound route fuel n (keys cache)
  have arithmetic := checked.semantic.work
  have arithBound := Nat.mul_le_mul_right unit misses
  have cacheWork := checked.work
  rw [checked.semantic.keyEq] at cacheWork
  have readBound := Nat.mul_le_mul
    (Nat.mul_le_mul_right (SchoofWeightedMemo.accessFactor doubleHit) reads)
    (Nat.add_le_add_right (Nat.mul_le_mul_right (SchoofMemoLookupWork.probeBudget bits) cells) 1)
  have insertBound := Nat.mul_le_mul_right (bits+2) misses
  unfold total budget
  omega

theorem evaluator_bound {V : Type} (doubleHit : Bool) (route : Route)
    (assemble : Nat → List V → Option V) (assemblyWork : Nat → List V → Nat)
    (spec : Nat → V)
    (assembly : ∀ n, assemble n ((SchoofRecurrenceSchedule.children route n).map spec)=some (spec n))
    (limit bits unit : Nat) (limitBits : limit.size ≤ bits)
    (localWork : ∀ n ≤ limit, assemblyWork n ((SchoofRecurrenceSchedule.children route n).map spec) ≤ unit)
    (n : Nat) (bounded : n ≤ limit) (cache : Cache V)
    (invariant : SchoofMemoCacheQuery.Invariant spec bits cache) :
    (SchoofWeightedMemo.evaluate doubleHit (SchoofRecurrenceSchedule.children route)
      assemble assemblyWork (n+1) n cache).result=some (spec n) ∧
    SchoofMemoCacheQuery.Invariant spec bits
      (SchoofWeightedMemo.evaluate doubleHit (SchoofRecurrenceSchedule.children route)
        assemble assemblyWork (n+1) n cache).cache ∧
    total (SchoofWeightedMemo.evaluate doubleHit (SchoofRecurrenceSchedule.children route)
      assemble assemblyWork (n+1) n cache) ≤ budget doubleHit (keys cache).card n bits unit := by
  have checked := SchoofWeightedMemoCache.evaluator_checked doubleHit route assemble assemblyWork spec assembly
    limit bits unit limitBits localWork (n+1) n (by omega) bounded cache invariant
  exact ⟨checked.semantic.resultEq,checked.state,checked_bound doubleHit route spec (n+1) n bits unit cache _ checked⟩

def session {V : Type} (doubleHit : Bool) (assemble : Nat → List V → Option V)
    (assemblyWork : Nat → List V → Nat) (indices : List Nat) (cache : Cache V) :
    SchoofWeightedMemo.Report V (List V) :=
  SchoofWeightedMemo.children
    (fun n state => SchoofWeightedMemo.evaluate doubleHit
      (SchoofRecurrenceSchedule.children .tagged) assemble assemblyWork (n+1) n state) indices cache

def sessionBudget (doubleHit : Bool) (initial bits unit : Nat) (indices : List Nat) : Nat :=
  9*SchoofMemoSessionWork.weight indices*unit+
    (63*SchoofMemoSessionWork.weight indices+indices.length)*SchoofWeightedMemo.accessFactor doubleHit*
      ((initial+9*SchoofMemoSessionWork.weight indices)*SchoofMemoLookupWork.probeBudget bits+1)+
    9*SchoofMemoSessionWork.weight indices*(bits+2)

theorem session_checked {V : Type} (doubleHit : Bool)
    (assemble : Nat → List V → Option V) (assemblyWork : Nat → List V → Nat)
    (spec : Nat → V)
    (assembly : ∀ n, assemble n ((SchoofRecurrenceSchedule.children .tagged n).map spec)=some (spec n))
    (limit bits unit : Nat) (limitBits : limit.size ≤ bits)
    (localWork : ∀ n ≤ limit, assemblyWork n ((SchoofRecurrenceSchedule.children .tagged n).map spec) ≤ unit)
    (indices : List Nat) (bounded : ∀ n ∈ indices, n ≤ limit) (cache : Cache V)
    (invariant : SchoofMemoCacheQuery.Invariant spec bits cache) :
    SchoofWeightedMemoCache.Checked spec (indices.map spec) cache
      (SchoofMemoSessionWork.session indices (keys cache))
      (session doubleHit assemble assemblyWork indices cache) bits unit doubleHit :=
  SchoofWeightedMemoCache.children_checked spec bits unit doubleHit _ _ indices
    (fun n member state stateInvariant =>
      SchoofWeightedMemoCache.evaluator_checked doubleHit .tagged assemble assemblyWork spec assembly
        limit bits unit limitBits localWork (n+1) n (by omega) (bounded n member) state stateInvariant) cache invariant

theorem session_bound {V : Type} (doubleHit : Bool)
    (assemble : Nat → List V → Option V) (assemblyWork : Nat → List V → Nat)
    (spec : Nat → V)
    (assembly : ∀ n, assemble n ((SchoofRecurrenceSchedule.children .tagged n).map spec)=some (spec n))
    (limit bits unit : Nat) (limitBits : limit.size ≤ bits)
    (localWork : ∀ n ≤ limit, assemblyWork n ((SchoofRecurrenceSchedule.children .tagged n).map spec) ≤ unit)
    (indices : List Nat) (bounded : ∀ n ∈ indices, n ≤ limit) (cache : Cache V)
    (invariant : SchoofMemoCacheQuery.Invariant spec bits cache) :
    (session doubleHit assemble assemblyWork indices cache).result=some (indices.map spec) ∧
    SchoofMemoCacheQuery.Invariant spec bits (session doubleHit assemble assemblyWork indices cache).cache ∧
    total (session doubleHit assemble assemblyWork indices cache) ≤
      sessionBudget doubleHit (keys cache).card bits unit indices := by
  have checked := session_checked doubleHit assemble assemblyWork spec assembly limit bits unit limitBits localWork
    indices bounded cache invariant
  refine ⟨checked.semantic.resultEq,checked.state,?_⟩
  have misses := SchoofMemoSessionWork.session_misses_bound indices (keys cache)
  have reads := SchoofMemoSessionWork.session_reads_bound indices (keys cache)
  have cells := SchoofMemoSessionWork.session_cache_bound indices (keys cache)
  have arithmetic := checked.semantic.work
  have arithBound := Nat.mul_le_mul_right unit misses
  have cacheWork := checked.work
  rw [checked.semantic.keyEq] at cacheWork
  have readBound := Nat.mul_le_mul
    (Nat.mul_le_mul_right (SchoofWeightedMemo.accessFactor doubleHit) reads)
    (Nat.add_le_add_right (Nat.mul_le_mul_right (SchoofMemoLookupWork.probeBudget bits) cells) 1)
  have insertBound := Nat.mul_le_mul_right (bits+2) misses
  unfold total sessionBudget
  omega

end Cryptopals.SchoofWeightedMemoBounds
