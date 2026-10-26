import SchoofMemoScheduleWork
import SchoofDivisionMemo

set_option autoImplicit false

/-! Exact cache-key projection from the existing manual value evaluator.
The value specification appears only in proofs, never in the evaluator. -/
namespace Cryptopals.SchoofMemoScheduleMeaning

open SchoofMemoizedRecurrence SchoofRecurrenceSchedule
open SchoofMemoScheduleWork

def keys {V : Type} (cache : Cache V) : Finset Nat := (cache.map Prod.fst).toFinset

theorem keys_insert {V : Type} (cache : Cache V) (n : Nat) (value : V) :
    keys ((n,value)::cache) = insert n (keys cache) := by
  simp only [keys,List.map_cons,List.toFinset_cons]

theorem lookup_none_iff {V : Type} (cache : Cache V) (n : Nat) :
    cache.lookup n = none ↔ n ∉ keys cache := by
  induction cache with
  | nil => simp [keys]
  | cons pair rest ih =>
      obtain ⟨index,value⟩ := pair
      by_cases same : n=index
      · subst index
        simp [keys_insert]
      · simp only [List.lookup_cons,beq_eq_false_iff_ne.mpr same,keys_insert]
        simpa only [Finset.mem_insert,not_or,same,false_or,not_false_eq_true,true_and] using ih

theorem children_projection {V : Type} (spec : Nat → V)
    (step : Nat → Cache V → Option (V × Cache V))
    (schedule : Nat → Finset Nat → Report) (indices : List Nat)
    (law : ∀ n ∈ indices, ∀ cache, Valid spec cache →
      ∃ final, step n cache = some (spec n,final) ∧
        keys final = (schedule n (keys cache)).cache ∧ Valid spec final)
    (cache : Cache V) (valid : Valid spec cache) :
    ∃ final, SchoofMemoizedRecurrence.children step indices cache =
        some (indices.map spec,final) ∧
      keys final = (walk schedule indices (keys cache)).cache ∧ Valid spec final := by
  induction indices generalizing cache with
  | nil => exact ⟨cache,rfl,rfl,valid⟩
  | cons first rest ih =>
      obtain ⟨after,head,headKeys,afterValid⟩ := law first (by simp) cache valid
      obtain ⟨final,tail,tailKeys,finalValid⟩ := ih
        (fun n member => law n (List.mem_cons_of_mem first member)) after afterValid
      refine ⟨final,?_,?_,finalValid⟩
      · simp [SchoofMemoizedRecurrence.children,head,tail]
      · change keys final = (walk schedule rest (schedule first (keys cache)).cache).cache
        rw [tailKeys,headKeys]

theorem evaluator_projection {V : Type} (route : Route)
    (assemble : Nat → List V → Option V) (spec : Nat → V)
    (assembly : ∀ n, assemble n ((SchoofRecurrenceSchedule.children route n).map spec) =
      some (spec n)) (fuel n : Nat) (enough : n < fuel)
    (cache : Cache V) (valid : Valid spec cache) :
    ∃ final, evaluate (SchoofRecurrenceSchedule.children route) assemble fuel n cache =
        some (spec n,final) ∧
      keys final = (run route fuel n (keys cache)).cache ∧ Valid spec final := by
  induction fuel generalizing n cache with
  | zero => omega
  | succ fuel ih =>
      cases hit : cache.lookup n with
      | some value =>
          have same := valid n value hit
          subst value
          have member : n ∈ keys cache := by
            by_contra absent
            have impossible := (lookup_none_iff cache n).mpr absent
            rw [hit] at impossible
            cases impossible
          exact ⟨cache,by simp only [evaluate,hit],
            by simp only [run,ite_eq_left member],valid⟩
      | none =>
          obtain ⟨after,returned,afterKeys,afterValid⟩ := children_projection spec
            (fun child => evaluate (SchoofRecurrenceSchedule.children route) assemble fuel child)
            (run route fuel) (SchoofRecurrenceSchedule.children route n)
            (fun child member state stateValid => ih child
              (by have := child_descends route n child member; omega) state stateValid)
            cache valid
          have absent := (lookup_none_iff cache n).mp hit
          refine ⟨(n,spec n)::after,?_,?_,insert_valid spec after afterValid n⟩
          · simp [evaluate,hit,returned,assembly]
          · simp only [keys_insert,run,ite_eq_right absent]
            rw [afterKeys]

theorem tagged_schedule (n : Nat) :
    SchoofRecurrenceSchedule.children .tagged n = SchoofDivisionMemo.dependencies n := by
  rfl

theorem tagged_evaluator_projection (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p)*(half : ZMod p)=1) (fuel n : Nat)
    (enough : n < fuel) (cache : Cache SchoofDivisionMemo.Value)
    (valid : Valid (SchoofDivisionMemo.spec p a b half halfLaw) cache) :
    ∃ final, SchoofDivisionMemo.memoPsi p a b half fuel n cache =
        some (SchoofDivisionMemo.spec p a b half halfLaw n,final) ∧
      keys final = (run .tagged fuel n (keys cache)).cache ∧
      Valid (SchoofDivisionMemo.spec p a b half halfLaw) final := by
  have assembly : ∀ index, SchoofDivisionMemo.assemble p a b half index
      ((SchoofRecurrenceSchedule.children .tagged index).map
        (SchoofDivisionMemo.spec p a b half halfLaw)) =
      some (SchoofDivisionMemo.spec p a b half halfLaw index) := by
    intro index
    rw [tagged_schedule]
    exact SchoofDivisionMemo.assemble_spec p a b half halfLaw index
  exact evaluator_projection .tagged (SchoofDivisionMemo.assemble p a b half)
    (SchoofDivisionMemo.spec p a b half halfLaw) assembly fuel n enough cache valid

theorem tagged_retained_cache_bound (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p)*(half : ZMod p)=1) (fuel n : Nat)
    (enough : n < fuel) (cache : Cache SchoofDivisionMemo.Value)
    (valid : Valid (SchoofDivisionMemo.spec p a b half halfLaw) cache) :
    ∃ final, SchoofDivisionMemo.memoPsi p a b half fuel n cache =
        some (SchoofDivisionMemo.spec p a b half halfLaw n,final) ∧
      (keys final).card ≤ (keys cache).card+9*(n.size+1) ∧
      (run .tagged fuel n (keys cache)).misses ≤ 9*(n.size+1) ∧
      (run .tagged fuel n (keys cache)).reads ≤ 63*(n.size+1)+1 := by
  obtain ⟨final,returned,projected,_⟩ :=
    tagged_evaluator_projection p a b half halfLaw fuel n enough cache valid
  exact ⟨final,returned,by rw [projected]; exact final_cache_bound .tagged fuel n (keys cache),
    misses_bound .tagged fuel n (keys cache),reads_bound .tagged fuel n (keys cache)⟩

end Cryptopals.SchoofMemoScheduleMeaning
