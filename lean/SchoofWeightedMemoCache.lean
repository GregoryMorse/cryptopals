import SchoofWeightedMemoArithmetic

set_option autoImplicit false

/-! Complete manual cache work along the value-computing evaluator.
Uniqueness, key heights and retained entries are derived at every prefix.
The second Python free-route hit scan is charged by the same real query. -/
namespace Cryptopals.SchoofWeightedMemoCache

open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning SchoofRecurrenceSchedule
open SchoofWeightedMemoArithmetic

structure Checked {V R : Type} (spec : Nat → V) (expected : R) (initial : Cache V)
    (schedule : SchoofMemoScheduleWork.Report) (report : SchoofWeightedMemo.Report V R)
    (bits unit : Nat) (doubleHit : Bool) : Prop where
  semantic : Certified spec expected schedule report unit
  state : SchoofMemoCacheQuery.Invariant spec bits report.cache
  retained : keys initial ⊆ keys report.cache
  work : report.cacheWork ≤
    schedule.reads*SchoofWeightedMemo.accessFactor doubleHit*
      ((keys report.cache).card*SchoofMemoLookupWork.probeBudget bits+1)+schedule.misses*(bits+2)

theorem children_checked {V : Type} (spec : Nat → V) (bits unit : Nat) (doubleHit : Bool)
    (step : Nat → Cache V → SchoofWeightedMemo.Report V V)
    (schedule : Nat → Finset Nat → SchoofMemoScheduleWork.Report)
    (indices : List Nat)
    (law : ∀ n ∈ indices, ∀ cache, SchoofMemoCacheQuery.Invariant spec bits cache →
      Checked spec (spec n) cache (schedule n (keys cache)) (step n cache) bits unit doubleHit)
    (cache : Cache V) (invariant : SchoofMemoCacheQuery.Invariant spec bits cache) :
    Checked spec (indices.map spec) cache
      (SchoofMemoScheduleWork.walk schedule indices (keys cache))
      (SchoofWeightedMemo.children step indices cache) bits unit doubleHit := by
  induction indices generalizing cache with
  | nil =>
      refine ⟨?_,invariant,fun _ h => h,?_⟩
      · exact ⟨rfl,invariant.valid,rfl,by simp [SchoofWeightedMemo.children,
          SchoofMemoScheduleWork.walk,SchoofMemoScheduleWork.idle]⟩
      · simp [SchoofWeightedMemo.children,SchoofMemoScheduleWork.walk,SchoofMemoScheduleWork.idle]
  | cons first rest ih =>
      have head := law first (by simp) cache invariant
      have tail := ih (fun n member => law n (List.mem_cons_of_mem first member))
        (step first cache).cache head.state
      have output : SchoofWeightedMemo.children step (first::rest) cache =
          ⟨some (spec first::rest.map spec),
            (SchoofWeightedMemo.children step rest (step first cache).cache).cache,
            (step first cache).arithmetic+
              (SchoofWeightedMemo.children step rest (step first cache).cache).arithmetic,
            (step first cache).cacheWork+
              (SchoofWeightedMemo.children step rest (step first cache).cache).cacheWork⟩ := by
        simp only [SchoofWeightedMemo.children,head.semantic.resultEq,tail.semantic.resultEq,Option.map_some]
      have semantic : Certified spec ((first::rest).map spec)
          (SchoofMemoScheduleWork.walk schedule (first::rest) (keys cache))
          (SchoofWeightedMemo.children step (first::rest) cache) unit := by
        rw [output]
        refine ⟨rfl,tail.state.valid,?_,?_⟩
        · change keys (SchoofWeightedMemo.children step rest (step first cache).cache).cache =
            (SchoofMemoScheduleWork.walk schedule rest (schedule first (keys cache)).cache).cache
          rw [tail.semantic.keyEq,head.semantic.keyEq]
        · have headWork := head.semantic.work
          have tailWork := tail.semantic.work
          rw [head.semantic.keyEq] at tailWork
          change (step first cache).arithmetic+
              (SchoofWeightedMemo.children step rest (step first cache).cache).arithmetic ≤
            ((schedule first (keys cache)).misses+
              (SchoofMemoScheduleWork.walk schedule rest (schedule first (keys cache)).cache).misses)*unit
          rw [Nat.add_mul]
          omega
      rw [output] at semantic ⊢
      refine ⟨semantic,tail.state,Finset.Subset.trans head.retained tail.retained,?_⟩
      have cardinal := Finset.card_le_card tail.retained
      have base := Nat.add_le_add_right (Nat.mul_le_mul_right (SchoofMemoLookupWork.probeBudget bits) cardinal) 1
      have enlarged := Nat.mul_le_mul_left
        ((schedule first (keys cache)).reads*SchoofWeightedMemo.accessFactor doubleHit) base
      have headWork := head.work
      have tailWork := tail.work
      rw [head.semantic.keyEq] at tailWork
      change (step first cache).cacheWork+
          (SchoofWeightedMemo.children step rest (step first cache).cache).cacheWork ≤
        ((schedule first (keys cache)).reads+
          (SchoofMemoScheduleWork.walk schedule rest (schedule first (keys cache)).cache).reads)*
          SchoofWeightedMemo.accessFactor doubleHit*
          ((keys (SchoofWeightedMemo.children step rest (step first cache).cache).cache).card*
            SchoofMemoLookupWork.probeBudget bits+1)+
        ((schedule first (keys cache)).misses+
          (SchoofMemoScheduleWork.walk schedule rest (schedule first (keys cache)).cache).misses)*(bits+2)
      simp only [Nat.add_mul]
      omega

theorem evaluator_checked {V : Type} (doubleHit : Bool) (route : Route)
    (assemble : Nat → List V → Option V) (assemblyWork : Nat → List V → Nat)
    (spec : Nat → V)
    (assembly : ∀ n, assemble n ((SchoofRecurrenceSchedule.children route n).map spec)=some (spec n))
    (limit bits unit : Nat) (limitBits : limit.size ≤ bits)
    (localWork : ∀ n ≤ limit, assemblyWork n ((SchoofRecurrenceSchedule.children route n).map spec) ≤ unit)
    (fuel n : Nat) (enough : n < fuel) (bounded : n ≤ limit) (cache : Cache V)
    (invariant : SchoofMemoCacheQuery.Invariant spec bits cache) :
    Checked spec (spec n) cache (SchoofMemoScheduleWork.run route fuel n (keys cache))
      (SchoofWeightedMemo.evaluate doubleHit (SchoofRecurrenceSchedule.children route)
        assemble assemblyWork fuel n cache) bits unit doubleHit := by
  induction fuel generalizing n cache with
  | zero => omega
  | succ fuel ih =>
      have queryBits := (Nat.size_le_size bounded).trans limitBits
      have queryCost := SchoofMemoCacheQuery.lookup_key_cost_bound spec n bits cache invariant queryBits
      cases found : (SchoofMemoCacheQuery.lookup n cache).found with
      | some value =>
          have lookup := (SchoofMemoCacheQuery.lookup_value n cache).symm.trans found
          have same := invariant.valid n value lookup
          subst value
          have member : n ∈ keys cache := by
            by_contra absent
            have impossible := (lookup_none_iff cache n).mpr absent
            rw [lookup] at impossible
            cases impossible
          rw [SchoofWeightedMemo.cache_hit_exact doubleHit _ assemble assemblyWork fuel n cache (spec n) lookup,
            SchoofMemoScheduleWork.run,ite_eq_left member]
          refine ⟨⟨rfl,invariant.valid,rfl,by simp⟩,invariant,fun _ h => h,?_⟩
          have enlarged := Nat.mul_le_mul_right (SchoofWeightedMemo.accessFactor doubleHit) queryCost
          simpa only [Nat.one_mul,Nat.zero_mul,Nat.add_zero,Nat.mul_comm] using enlarged
      | none =>
          have lookup := (SchoofMemoCacheQuery.lookup_value n cache).symm.trans found
          have absent := (lookup_none_iff cache n).mp lookup
          have after := children_checked spec bits unit doubleHit
            (fun child state => SchoofWeightedMemo.evaluate doubleHit
              (SchoofRecurrenceSchedule.children route) assemble assemblyWork fuel child state)
            (SchoofMemoScheduleWork.run route fuel)
            (SchoofRecurrenceSchedule.children route n)
            (fun child member state stateInvariant => ih child
              (by have := child_descends route n child member; omega)
              (by have := child_descends route n child member; omega) state stateInvariant) cache invariant
          have frame := SchoofMemoScheduleWork.walk_accounting (fun key => key < n)
            (SchoofMemoScheduleWork.run route fuel) (SchoofRecurrenceSchedule.children route n)
            (fun child member state => SchoofMemoScheduleWork.accounting_mono _ _ _ _ _
              (SchoofMemoScheduleWork.run_accounting route fuel child state)
              (fun key smaller => Nat.lt_of_le_of_lt smaller (child_descends route n child member)))
            (keys cache)
          have fresh : n ∉ keys (SchoofWeightedMemo.children
              (fun child state => SchoofWeightedMemo.evaluate doubleHit
                (SchoofRecurrenceSchedule.children route) assemble assemblyWork fuel child state)
              (SchoofRecurrenceSchedule.children route n) cache).cache := by
            intro member
            rw [after.semantic.keyEq] at member
            rcases frame.newKeys n member with old | smaller
            · exact absent old
            · omega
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
            simp only [SchoofWeightedMemo.evaluate,found,after.semantic.resultEq,assembly n]
          have semantic := evaluator_certified doubleHit route assemble assemblyWork spec assembly limit unit localWork
            (fuel+1) n enough bounded cache invariant.valid
          rw [output] at semantic ⊢
          rw [SchoofMemoScheduleWork.run,ite_eq_right absent] at semantic ⊢
          refine ⟨semantic,SchoofMemoCacheQuery.insert_invariant spec bits _ after.state n fresh queryBits,?_,?_⟩
          · rw [keys_insert]
            exact fun key member => Finset.mem_insert_of_mem (after.retained member)
          · rw [keys_insert]
            have afterCard := Finset.card_le_card (Finset.subset_insert n
              (keys (SchoofWeightedMemo.children
                (fun child state => SchoofWeightedMemo.evaluate doubleHit
                  (SchoofRecurrenceSchedule.children route) assemble assemblyWork fuel child state)
                (SchoofRecurrenceSchedule.children route n) cache).cache))
            have beforeCard := le_trans (Finset.card_le_card after.retained) afterCard
            have queryEnlarged := queryCost.trans
              (Nat.add_le_add_right (Nat.mul_le_mul_right (SchoofMemoLookupWork.probeBudget bits) beforeCard) 1)
            have queryFactor := Nat.mul_le_mul_right
              ((insert n (keys (SchoofWeightedMemo.children
                (fun child state => SchoofWeightedMemo.evaluate doubleHit
                  (SchoofRecurrenceSchedule.children route) assemble assemblyWork fuel child state)
                (SchoofRecurrenceSchedule.children route n) cache).cache)).card*
                SchoofMemoLookupWork.probeBudget bits+1) (SchoofWeightedMemo.factor_positive doubleHit)
            have enlarge := Nat.mul_le_mul_left
              ((SchoofMemoScheduleWork.walk (SchoofMemoScheduleWork.run route fuel)
                (SchoofRecurrenceSchedule.children route n) (keys cache)).reads*
                  SchoofWeightedMemo.accessFactor doubleHit)
              (Nat.add_le_add_right (Nat.mul_le_mul_right (SchoofMemoLookupWork.probeBudget bits) afterCard) 1)
            have childrenWork := after.work
            change (SchoofMemoCacheQuery.lookup n cache).cost+_+(n.size+2) ≤
              ((SchoofMemoScheduleWork.walk (SchoofMemoScheduleWork.run route fuel)
                (SchoofRecurrenceSchedule.children route n) (keys cache)).reads+1)*
                SchoofWeightedMemo.accessFactor doubleHit*
                ((insert n (keys (SchoofWeightedMemo.children
                  (fun child state => SchoofWeightedMemo.evaluate doubleHit
                    (SchoofRecurrenceSchedule.children route) assemble assemblyWork fuel child state)
                  (SchoofRecurrenceSchedule.children route n) cache).cache)).card*
                    SchoofMemoLookupWork.probeBudget bits+1)+
              ((SchoofMemoScheduleWork.walk (SchoofMemoScheduleWork.run route fuel)
                (SchoofRecurrenceSchedule.children route n) (keys cache)).misses+1)*(bits+2)
            simp only [Nat.add_mul,Nat.one_mul] at queryFactor ⊢
            omega

end Cryptopals.SchoofWeightedMemoCache
