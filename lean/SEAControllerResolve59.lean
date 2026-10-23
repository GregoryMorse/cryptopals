import SEAControllerCompleteMatching59
import Mathlib.GroupTheory.OrderOfElement

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! The source controller's complete resolve operation. Bounded matching may
decline; a partial bucket scan is never accepted. Further point filters
preserve the actual trace, including infinity and low-order points. -/
namespace Cryptopals.SEAControllerResolve59

open SEAControllerFallback SEAControllerExactCompletion SEAControllerPrimePartition59
open SEAControllerSingletonState59 SEAControllerCompleteMatching59 SchoofTraceCRT

noncomputable def filterPoints {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field : Int) : List G → Finset Int → Finset Int
  | [], values => values
  | point::rest, values => if values.card≤1 then values else
      filterPoints field rest (values.filter fun value => (field+1-value) • point=0)

theorem filter_points_retains {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field actual : Int) (points : List G) (values : Finset Int)
    (member : actual∈values) (orders : ∀ point∈points,(field+1-actual) • point=0) :
    actual∈filterPoints field points values := by
  induction points generalizing values with
  | nil => exact member
  | cons point rest ih =>
    simp only [filterPoints]
    split
    · exact member
    · exact ih _ (Finset.mem_filter.mpr ⟨member,orders point (by simp)⟩)
        (fun point member => orders point (by simp [member]))

noncomputable def unique (values : Finset Int) : Option Int :=
  if values.card=1 then values.toList.head? else none

theorem unique_eq_actual (values : Finset Int) (actual selected : Int)
    (member : actual∈values) (returned : unique values=some selected) : selected=actual := by
  classical
  have one : values.card=1 := by by_contra rejected; simp [unique,rejected] at returned
  obtain ⟨value,same⟩ := Finset.card_eq_one.mp one
  subst values
  have actualEq : actual=value := Finset.mem_singleton.mp member
  have selectedEq : value=selected := by simpa [unique] using returned
  exact selectedEq.symm.trans actualEq.symm

noncomputable def resolve {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field : Int) (observations : List Observation) (points : List G) (bound budget : Nat) : Option Int :=
  let state := singleState observations
  if 2*bound<state.2 then some (centeredTrace state.1.toNat state.2 bound)
  else if 2*bound<product observations then
    match points with
    | [] => none
    | point::rest => do
      let values ← matchingResults point field observations bound budget
      unique (filterPoints field rest values.toFinset)
  else none

theorem single_state_centered (actual : Int) (observations : List Observation) (bound : Nat)
    (ready : PrimeReady observations 1) (retains : ∀ o∈observations,Retains actual o)
    (wide : 2*bound<(singleState observations).2)
    (lower : -(bound:Int)≤actual) (upper : actual≤bound) :
    centeredTrace (singleState observations).1.toNat (singleState observations).2 bound=actual := by
  obtain ⟨_,same,nonnegative,under⟩ := single_state_correct actual observations ready retains
  apply centeredTrace_recovers_bounded_trace _ _ _ wide
    ((Int.toNat_lt_toNat (by omega)).mpr under) actual lower upper
  rw [Int.toNat_of_nonneg nonnegative]
  exact same

theorem resolve_some_actual {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field actual : Int) (observations : List Observation) (points : List G) (bound budget : Nat)
    (ready : PrimeReady observations 1) (retains : ∀ o∈observations,Retains actual o)
    (lower : -(bound:Int)≤actual) (upper : actual≤bound)
    (orders : ∀ point∈points,(field+1-actual) • point=0) (selected : Int)
    (returned : resolve field observations points bound budget=some selected) : selected=actual := by
  classical
  by_cases singlesWide : 2*bound<(singleState observations).2
  · have same := single_state_centered actual observations bound ready retains singlesWide lower upper
    simpa [resolve,singlesWide,same] using returned.symm
  · by_cases wide : 2*bound<product observations
    · cases points with
      | nil => simp [resolve,singlesWide,wide] at returned
      | cons point rest =>
        simp only [resolve,singlesWide,wide,ite_false,ite_true] at returned
        cases matched : matchingResults point field observations bound budget with
        | none => simp [matched] at returned
        | some values =>
          simp only [matched] at returned
          have included := matching_some_contains_actual point field actual observations bound budget ready retains wide lower upper
            (orders point (by simp)) values matched
          exact unique_eq_actual _ actual selected
            (filter_points_retains field actual rest values.toFinset (by simpa using included)
              (fun point member => orders point (by simp [member]))) returned
    · simp [resolve,singlesWide,wide] at returned

theorem resolve_singletons {G : Type*} [AddCommGroup G] [DecidableEq G]
    (field actual : Int) (observations : List Observation) (points : List G) (bound budget : Nat)
    (ready : PrimeReady observations 1) (retains : ∀ o∈observations,Retains actual o)
    (one : ∀ o∈observations,o.candidates.length=1) (wide : 2*bound<product observations)
    (lower : -(bound:Int)≤actual) (upper : actual≤bound) :
    resolve field observations points bound budget=some actual := by
  have allSingles : singles observations=observations := List.filter_eq_self.mpr (by
    intro o member
    exact decide_eq_true (one o member))
  have stateMod := (single_state_correct actual observations ready retains).1
  rw [allSingles] at stateMod
  have singlesWide : 2*bound<(singleState observations).2 := by simpa only [stateMod] using wide
  simp only [resolve,singlesWide,ite_true,
    single_state_centered actual observations bound ready retains singlesWide lower upper]

theorem curve_order_kills_every_point {G : Type*} [AddCommGroup G] [Finite G]
    (field actual : Int) (cardinality : (Nat.card G:Int)=field+1-actual) (point : G) :
    (field+1-actual) • point=0 := by
  rw [← cardinality]
  simp

end Cryptopals.SEAControllerResolve59
