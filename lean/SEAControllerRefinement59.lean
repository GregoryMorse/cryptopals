import SEAControllerObservations59
import SEAControllerResolve59
import Mathlib.Data.List.Infix

set_option autoImplicit false
set_option maxHeartbeats 2600000

/-! The actual descending-ambiguity refinement schedule. Each intermediate
state preserves the selected primes and true residue. Completion is finite
even when every point search or matching attempt declines. -/
namespace Cryptopals.SEAControllerRefinement59

open SEAControllerFallback SEAControllerExactCompletion SEAControllerPrimePartition59
open SEAControllerObservations59 SEAControllerResolve59

def pending (observations : List Observation) : List Observation :=
  (observations.filter fun o => 1<o.candidates.length).mergeSort fun a b => b.candidates.length≤a.candidates.length

def refineSelected (schoof : Int → Int) (keys : List Int) (observations : List Observation) : List Observation :=
  observations.map fun o => if o.ell∈keys then refine schoof o else o

theorem refine_ell (schoof : Int → Int) (o : Observation) : (refine schoof o).ell=o.ell := by
  unfold refine
  split <;> rfl

theorem refine_idempotent (schoof : Int → Int) (o : Observation) : refine schoof (refine schoof o)=refine schoof o := by
  by_cases multiple : 1<o.candidates.length
  · simp [refine,multiple]
  · simp [refine,multiple]

theorem refine_selected_step (schoof : Int → Int) (keys : List Int) (ell : Int) (observations : List Observation) :
    refineSelected schoof (keys++[ell]) observations=
      (refineSelected schoof keys observations).map (fun o => if o.ell=ell then refine schoof o else o) := by
  simp only [refineSelected,List.map_map]
  apply List.map_congr_left
  intro o _
  by_cases selected : o.ell=ell
  · subst ell
    by_cases previous : o.ell∈keys <;> simp [previous,refine_ell,refine_idempotent]
  · by_cases previous : o.ell∈keys <;> simp [previous,selected,refine_ell]

theorem refine_selected_ells (schoof : Int → Int) (keys : List Int) (observations : List Observation) :
    (refineSelected schoof keys observations).map Observation.ell=observations.map Observation.ell := by
  simp only [refineSelected,List.map_map]
  apply List.map_congr_left
  intro o _
  by_cases selected : o.ell∈keys
  · by_cases multiple : 1<o.candidates.length <;> simp [selected,refine,multiple]
  · simp [selected]

theorem refine_selected_retains (actual : Int) (schoof : Int → Int) (keys : List Int) (observations : List Observation)
    (retains : ∀ o∈observations,Retains actual o)
    (exact : ∀ o∈observations,actual%o.ell=schoof o.ell%o.ell) :
    ∀ o∈refineSelected schoof keys observations,Retains actual o := by
  intro o member
  obtain ⟨original,belongs,same⟩ := List.mem_map.mp member
  subst o
  by_cases selected : original.ell∈keys
  · simp only [selected,ite_true]
    exact refined_retains actual schoof [original]
      (by intro o member; have same := List.mem_singleton.mp member; subst o; exact retains original belongs)
      (by intro o member; have same := List.mem_singleton.mp member; subst o; exact exact original belongs)
      _ (by simp [refineAll])
  · simpa only [selected,ite_false] using retains original belongs

theorem refine_selected_ready (schoof : Int → Int) (keys : List Int) (observations : List Observation) (modulus : Nat)
    (ready : PrimeReady observations modulus) : PrimeReady (refineSelected schoof keys observations) modulus :=
  ready_from_same_ells observations _ modulus ready (refine_selected_ells schoof keys observations).symm

theorem refine_selected_product (schoof : Int → Int) (keys : List Int) (observations : List Observation) :
    product (refineSelected schoof keys observations)=product observations := by
  have same := congrArg (List.map Int.toNat) (refine_selected_ells schoof keys observations)
  simpa only [product,List.map_map,Function.comp_def] using congrArg List.prod same

theorem pending_covers (observations : List Observation) (o : Observation)
    (member : o∈observations) (multiple : 1<o.candidates.length) : o.ell∈(pending observations).map Observation.ell := by
  apply List.mem_map.mpr
  refine ⟨o,?_,rfl⟩
  exact (List.mergeSort_perm _ _).mem_iff.mpr (List.mem_filter.mpr ⟨member,decide_eq_true multiple⟩)

theorem complete_refinement (schoof : Int → Int) (observations : List Observation) :
    refineSelected schoof ((pending observations).map Observation.ell) observations=refineAll schoof observations := by
  apply List.map_congr_left
  intro o member
  by_cases multiple : 1<o.candidates.length
  · simp only [pending_covers observations o member multiple,ite_true]
  · simp only [refine,multiple,ite_false,ite_self]

def refinementStates (schoof : Int → Int) (observations : List Observation) : List (List Observation) :=
  (pending observations).inits.tail.map fun done => refineSelected schoof (done.map Observation.ell) observations

theorem refinement_state_invariant (actual : Int) (schoof : Int → Int) (observations state : List Observation)
    (ready : PrimeReady observations 1) (retains : ∀ o∈observations,Retains actual o)
    (exact : ∀ o∈observations,actual%o.ell=schoof o.ell%o.ell)
    (member : state∈refinementStates schoof observations) :
    PrimeReady state 1 ∧ (∀ o∈state,Retains actual o) ∧ product state=product observations := by
  obtain ⟨done,_,same⟩ := List.mem_map.mp member
  subst state
  exact ⟨refine_selected_ready _ _ _ _ ready,refine_selected_retains _ _ _ _ retains exact,
    refine_selected_product _ _ _⟩

theorem prefix_state_invariant (actual : Int) (observations state : List Observation)
    (ready : PrimeReady observations 1) (retains : ∀ o∈observations,Retains actual o)
    (member : state∈observations.inits) : PrimeReady state 1 ∧ (∀ o∈state,Retains actual o) := by
  obtain ⟨tail,same⟩ := List.prefix_iff_exists_append_eq.mp ((List.mem_inits state observations).mp member)
  rw [← same] at ready
  refine ⟨((ready_append state tail 1).mp ready).1,?_⟩
  intro o member
  exact retains o (by rw [← same]; exact List.mem_append_left tail member)

noncomputable def firstResolve {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field : Int) (points : List G) (bound budget : Nat) : List (List Observation) → Option Int
  | [] => none
  | state::rest => (resolve field state points bound budget).orElse fun _ => firstResolve field points bound budget rest

theorem first_resolve_some_actual {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field actual : Int) (points : List G) (bound budget : Nat) (states : List (List Observation))
    (valid : ∀ state∈states,PrimeReady state 1 ∧ ∀ o∈state,Retains actual o)
    (lower : -(bound:Int)≤actual) (upper : actual≤bound)
    (orders : ∀ point∈points,(field+1-actual) • point=0) (selected : Int)
    (returned : firstResolve field points bound budget states=some selected) : selected=actual := by
  induction states with
  | nil => simp [firstResolve] at returned
  | cons state rest ih =>
    cases found : resolve field state points bound budget with
    | none =>
      apply ih (fun state member => valid state (by simp [member]))
      simpa only [firstResolve,found,Option.orElse_none] using returned
    | some value =>
      have selectedEq : value=selected := by simpa only [firstResolve,found,Option.orElse_some,Option.some.injEq] using returned
      rw [← selectedEq]
      exact resolve_some_actual field actual state points bound budget (valid state (by simp)).1
        (valid state (by simp)).2 lower upper orders value found

theorem first_resolve_completes {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field actual : Int) (points : List G) (bound budget : Nat) (states : List (List Observation))
    (valid : ∀ state∈states,PrimeReady state 1 ∧ ∀ o∈state,Retains actual o)
    (lower : -(bound:Int)≤actual) (upper : actual≤bound)
    (orders : ∀ point∈points,(field+1-actual) • point=0)
    (eventual : ∃ state∈states,resolve field state points bound budget=some actual) :
    firstResolve field points bound budget states=some actual := by
  induction states with
  | nil => simp at eventual
  | cons state rest ih =>
    cases found : resolve field state points bound budget with
    | some value =>
      have same := resolve_some_actual field actual state points bound budget (valid state (by simp)).1
        (valid state (by simp)).2 lower upper orders value found
      simp only [firstResolve,found,Option.orElse_some,same]
    | none =>
      obtain ⟨final,member,returned⟩ := eventual
      have inRest : final∈rest := by
        rcases List.mem_cons.mp member with same|member
        · subst final; rw [found] at returned; contradiction
        · exact member
      have completed := ih (fun state member => valid state (by simp [member])) ⟨final,inRest,returned⟩
      simp only [firstResolve,found,Option.orElse_none,completed]

theorem nonempty_self_inits_tail {α : Type*} (values : List α) (nonempty : values≠[]) : values∈values.inits.tail := by
  cases values with
  | nil => contradiction
  | cons value rest =>
    simp only [List.inits_cons,List.tail_cons]
    exact List.mem_map.mpr ⟨rest,(List.mem_inits rest rest).mpr ⟨[],by simp⟩,rfl⟩

theorem initial_empty_resolve_declines {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field : Int) (points : List G) (bound budget : Nat) (positive : 0<bound) :
    resolve field [] points bound budget=none := by
  have narrow : ¬2*bound<1 := by omega
  simp [resolve,SEAControllerSingletonState59.singleState,SEAControllerSingletonState59.singles,
    SEAControllerSingletonState59.foldSingles,product,narrow]

theorem final_state_is_scheduled (schoof : Int → Int) (observations : List Observation) :
    refineAll schoof observations∈observations.inits++refinementStates schoof observations := by
  by_cases empty : pending observations=[]
  · have same : refineAll schoof observations=observations := by
      rw [← complete_refinement schoof observations,empty]
      simp [refineSelected]
    rw [same]
    exact List.mem_append_left _ ((List.mem_inits observations observations).mpr ⟨[],by simp⟩)
  · apply List.mem_append_right
    apply List.mem_map.mpr
    exact ⟨pending observations,nonempty_self_inits_tail _ empty,complete_refinement schoof observations⟩

theorem schedule_length (schoof : Int → Int) (observations : List Observation) :
    (refinementStates schoof observations).length≤observations.length := by
  simp only [refinementStates,List.length_map,List.length_tail,List.length_inits,Nat.add_sub_cancel]
  exact (List.mergeSort_perm _ _).length_eq.trans_le (List.length_filter_le _ _)

end Cryptopals.SEAControllerRefinement59
