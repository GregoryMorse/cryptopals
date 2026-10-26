import SchoofWeightedMemo

set_option autoImplicit false

/-! Arithmetic is summed only at actual memo misses, using the child
values computed by the evaluator. The local budget premise is discharged
by the division-polynomial specializations, not supplied as a cache oracle. -/
namespace Cryptopals.SchoofWeightedMemoArithmetic

open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning SchoofRecurrenceSchedule

structure Certified {V R : Type} (spec : Nat → V) (expected : R)
    (schedule : SchoofMemoScheduleWork.Report) (report : SchoofWeightedMemo.Report V R)
    (unit : Nat) : Prop where
  resultEq : report.result=some expected
  valid : Valid spec report.cache
  keyEq : keys report.cache=schedule.cache
  work : report.arithmetic ≤ schedule.misses*unit

theorem children_certified {V : Type} (spec : Nat → V)
    (step : Nat → Cache V → SchoofWeightedMemo.Report V V)
    (schedule : Nat → Finset Nat → SchoofMemoScheduleWork.Report)
    (indices : List Nat) (unit : Nat)
    (law : ∀ n ∈ indices, ∀ cache, Valid spec cache →
      Certified spec (spec n) (schedule n (keys cache)) (step n cache) unit)
    (cache : Cache V) (valid : Valid spec cache) :
    Certified spec (indices.map spec)
      (SchoofMemoScheduleWork.walk schedule indices (keys cache))
      (SchoofWeightedMemo.children step indices cache) unit := by
  induction indices generalizing cache with
  | nil =>
      exact ⟨rfl,valid,rfl,by simp [SchoofWeightedMemo.children,SchoofMemoScheduleWork.walk,
        SchoofMemoScheduleWork.idle]⟩
  | cons first rest ih =>
      have head := law first (by simp) cache valid
      have tail := ih (fun n member => law n (List.mem_cons_of_mem first member))
        (step first cache).cache head.valid
      have output : SchoofWeightedMemo.children step (first::rest) cache =
          ⟨some (spec first::rest.map spec),
            (SchoofWeightedMemo.children step rest (step first cache).cache).cache,
            (step first cache).arithmetic+
              (SchoofWeightedMemo.children step rest (step first cache).cache).arithmetic,
            (step first cache).cacheWork+
              (SchoofWeightedMemo.children step rest (step first cache).cache).cacheWork⟩ := by
        simp only [SchoofWeightedMemo.children,head.resultEq,tail.resultEq,Option.map_some]
      rw [output]
      refine ⟨rfl,tail.valid,?_,?_⟩
      · change keys (SchoofWeightedMemo.children step rest (step first cache).cache).cache =
          (SchoofMemoScheduleWork.walk schedule rest (schedule first (keys cache)).cache).cache
        rw [tail.keyEq,head.keyEq]
      · have headWork := head.work
        have tailWork := tail.work
        rw [head.keyEq] at tailWork
        change (step first cache).arithmetic+
            (SchoofWeightedMemo.children step rest (step first cache).cache).arithmetic ≤
          ((schedule first (keys cache)).misses+
            (SchoofMemoScheduleWork.walk schedule rest (schedule first (keys cache)).cache).misses)*unit
        rw [Nat.add_mul]
        omega

theorem evaluator_certified {V : Type} (doubleHit : Bool) (route : Route)
    (assemble : Nat → List V → Option V) (assemblyWork : Nat → List V → Nat)
    (spec : Nat → V)
    (assembly : ∀ n, assemble n ((SchoofRecurrenceSchedule.children route n).map spec)=some (spec n))
    (limit unit : Nat)
    (localWork : ∀ n ≤ limit, assemblyWork n
      ((SchoofRecurrenceSchedule.children route n).map spec) ≤ unit)
    (fuel n : Nat) (enough : n < fuel) (bounded : n ≤ limit) (cache : Cache V)
    (valid : Valid spec cache) :
    Certified spec (spec n) (SchoofMemoScheduleWork.run route fuel n (keys cache))
      (SchoofWeightedMemo.evaluate doubleHit (SchoofRecurrenceSchedule.children route)
        assemble assemblyWork fuel n cache) unit := by
  induction fuel generalizing n cache with
  | zero => omega
  | succ fuel ih =>
      cases found : (SchoofMemoCacheQuery.lookup n cache).found with
      | some value =>
          have lookup := (SchoofMemoCacheQuery.lookup_value n cache).symm.trans found
          have same := valid n value lookup
          subst value
          have member : n ∈ keys cache := by
            by_contra absent
            have impossible := (lookup_none_iff cache n).mpr absent
            rw [lookup] at impossible
            cases impossible
          rw [SchoofWeightedMemo.cache_hit_exact doubleHit _ assemble assemblyWork fuel n cache (spec n) lookup,
            SchoofMemoScheduleWork.run,ite_eq_left member]
          exact ⟨rfl,valid,rfl,by simp⟩
      | none =>
          have lookup := (SchoofMemoCacheQuery.lookup_value n cache).symm.trans found
          have absent := (lookup_none_iff cache n).mp lookup
          have after := children_certified spec
            (fun child state => SchoofWeightedMemo.evaluate doubleHit
              (SchoofRecurrenceSchedule.children route) assemble assemblyWork fuel child state)
            (SchoofMemoScheduleWork.run route fuel)
            (SchoofRecurrenceSchedule.children route n) unit
            (fun child member state stateValid => ih child
              (by have := child_descends route n child member; omega)
              (by have := child_descends route n child member; omega) state stateValid) cache valid
          have output : SchoofWeightedMemo.evaluate doubleHit
              (SchoofRecurrenceSchedule.children route) assemble assemblyWork (fuel+1) n cache =
              ⟨some (spec n),
                (n,spec n)::(SchoofWeightedMemo.children
                  (fun child state => SchoofWeightedMemo.evaluate doubleHit
                    (SchoofRecurrenceSchedule.children route) assemble assemblyWork fuel child state)
                  (SchoofRecurrenceSchedule.children route n) cache).cache,
                (SchoofWeightedMemo.children
                  (fun child state => SchoofWeightedMemo.evaluate doubleHit
                    (SchoofRecurrenceSchedule.children route) assemble assemblyWork fuel child state)
                  (SchoofRecurrenceSchedule.children route n) cache).arithmetic+
                    assemblyWork n ((SchoofRecurrenceSchedule.children route n).map spec),
                (SchoofMemoCacheQuery.lookup n cache).cost+
                  (SchoofWeightedMemo.children
                    (fun child state => SchoofWeightedMemo.evaluate doubleHit
                      (SchoofRecurrenceSchedule.children route) assemble assemblyWork fuel child state)
                    (SchoofRecurrenceSchedule.children route n) cache).cacheWork+(n.size+2)⟩ := by
            simp only [SchoofWeightedMemo.evaluate,found,after.resultEq,assembly n]
          rw [output,SchoofMemoScheduleWork.run,ite_eq_right absent]
          refine ⟨rfl,insert_valid spec _ after.valid n,?_,?_⟩
          · rw [keys_insert,after.keyEq]
          · have childrenWork := after.work
            have nodeWork := localWork n bounded
            change _+assemblyWork n ((SchoofRecurrenceSchedule.children route n).map spec) ≤
              ((SchoofMemoScheduleWork.walk (SchoofMemoScheduleWork.run route fuel)
                (SchoofRecurrenceSchedule.children route n) (keys cache)).misses+1)*unit
            rw [Nat.add_mul,Nat.one_mul]
            omega

theorem logarithmic_arithmetic_bound {V : Type} (doubleHit : Bool) (route : Route)
    (assemble : Nat → List V → Option V) (assemblyWork : Nat → List V → Nat)
    (spec : Nat → V)
    (assembly : ∀ n, assemble n ((SchoofRecurrenceSchedule.children route n).map spec)=some (spec n))
    (limit unit : Nat)
    (localWork : ∀ n ≤ limit, assemblyWork n
      ((SchoofRecurrenceSchedule.children route n).map spec) ≤ unit)
    (n : Nat) (bounded : n ≤ limit) (cache : Cache V) (valid : Valid spec cache) :
    (SchoofWeightedMemo.evaluate doubleHit (SchoofRecurrenceSchedule.children route)
      assemble assemblyWork (n+1) n cache).arithmetic ≤ 9*(n.size+1)*unit := by
  have value := evaluator_certified doubleHit route assemble assemblyWork spec assembly limit unit
    localWork (n+1) n (by omega) bounded cache valid
  have misses := SchoofMemoScheduleWork.misses_bound route (n+1) n (keys cache)
  exact value.work.trans (Nat.mul_le_mul_right unit misses)

end Cryptopals.SchoofWeightedMemoArithmetic
