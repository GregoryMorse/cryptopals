import SEAControllerSingletonState59
import SEAControllerSourceBudget

set_option autoImplicit false
set_option maxHeartbeats 2600000

/-! Instantiate all CRT arithmetic for the native balanced bucket scan.
Prime-prefix validity and actual observation retention supply every inverse,
coprimality, range, partition and true-collision condition internally. -/
namespace Cryptopals.SEAControllerCompleteMatching59

open SEAControllerFallback SEAControllerExactCompletion SEAControllerCombinationList
open SEAControllerCompositeInverse59 SEAControllerPrimePartition59 SEAControllerSingletonState59
open SEAControllerGroupPrecheck SEAControllerSourceBudget SEAControllerEarlyReturn
open SEAControllerCombinationCollision SEAControllerMatchScan

def sortedRestrictions (observations : List Observation) : List Observation :=
  (restrictions observations).mergeSort fun a b => b.candidates.length≤a.candidates.length

theorem sorted_restrictions_perm (observations : List Observation) :
    (sortedRestrictions observations).Perm (restrictions observations) :=
  List.mergeSort_perm _ _

theorem combinations_modulus (groupInverse : Int → Int → Int) (observations : List Observation)
    (modulus : Int) (values : List Int) :
    (combinations groupInverse observations modulus values).1=modulus*(observations.map Observation.ell).prod := by
  induction observations generalizing modulus values with
  | nil => simp [combinations]
  | cons o rest ih => simp only [combinations,ih,List.map_cons,List.prod_cons,mul_assoc]

theorem ready_integer_product (observations : List Observation) (modulus : Nat) (ready : PrimeReady observations modulus) :
    (product observations:Int)=(observations.map Observation.ell).prod := by
  induction observations generalizing modulus with
  | nil => simp [product]
  | cons o rest ih =>
    obtain ⟨positive,_,_,tail⟩ := ready
    simp only [product,List.map_cons,List.prod_cons,Nat.cast_mul]
    rw [Int.toNat_of_nonneg (le_of_lt positive),← ih _ tail]
    rfl

theorem ready_combinations_modulus (groupInverse : Int → Int → Int) (observations : List Observation)
    (ready : PrimeReady observations 1) :
    (combinations groupInverse observations 1 [0]).1=(product observations:Int) := by
  rw [combinations_modulus,one_mul,← ready_integer_product observations 1 ready]

noncomputable def matchingResults {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (field : Int) (observations : List Observation) (bound budget : Nat) : Option (List Int) :=
  let state := singleState observations
  let remaining := sortedRestrictions observations
  let left := combinations inverse (leftGroup remaining) 1 [0]
  let right := combinations inverse (rightGroup remaining) 1 [0]
  sourceBudgetedResults point field state.1 state.2 bound remaining inverse
    (inverse (state.2*right.1) left.1) (inverse (state.2*left.1) right.1) budget

theorem matching_some_contains_actual {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (field actual : Int) (observations : List Observation) (bound budget : Nat)
    (ready : PrimeReady observations 1) (retains : ∀ o∈observations,Retains actual o)
    (wide : 2*bound<product observations) (lower : -(bound:Int)≤actual) (upper : actual≤bound)
    (order : (field+1-actual) • point=0) (results : List Int)
    (returned : matchingResults point field observations bound budget=some results) : actual∈results := by
  let remaining := sortedRestrictions observations
  let L := leftGroup remaining
  let R := rightGroup remaining
  let state := singleState observations
  let left := combinations inverse L 1 [0]
  let right := combinations inverse R 1 [0]
  have groupPerm : (L++R).Perm (restrictions observations) :=
    (distributed_groups_perm remaining).trans (sorted_restrictions_perm observations)
  have partition : observations.Perm (singles observations++L++R) := by
    simpa only [List.append_assoc] using ((groupPerm.append_left (singles observations)).trans (partition_perm observations)).symm
  obtain ⟨singleReady,leftReady,rightReady,ml,mlr,mrl⟩ := partition_arithmetic observations _ L R ready partition
  have leftRetains : ∀ o∈L,Retains actual o := by
    intro o member
    exact retains o (partition.mem_iff.mpr (List.mem_append.mpr (Or.inl (List.mem_append.mpr (Or.inr member)))))
  have rightRetains : ∀ o∈R,Retains actual o := by
    intro o member
    exact retains o (partition.mem_iff.mpr (List.mem_append.mpr (Or.inr member)))
  have leftValid := valid_group_from_ready actual L 1 (by decide) leftReady leftRetains
  have rightValid := valid_group_from_ready actual R 1 (by decide) rightReady rightRetains
  have leftMod : left.1=(product L:Int) := ready_combinations_modulus inverse L leftReady
  have rightMod : right.1=(product R:Int) := ready_combinations_modulus inverse R rightReady
  obtain ⟨stateMod,stateActual,traceNonnegative,traceUnder⟩ := single_state_correct actual observations ready retains
  change state.2=product (singles observations) at stateMod
  have modulusPositive : (0:Int)<state.2 := by
    rw [stateMod]
    exact_mod_cast ready_product_positive (singles observations) 1 singleReady
  have leftPositive : 0<left.1 := by rw [leftMod]; exact_mod_cast ready_product_positive L 1 leftReady
  have rightPositive : 0<right.1 := by rw [rightMod]; exact_mod_cast ready_product_positive R 1 rightReady
  have coprimeLeft : (state.2:Int).natAbs.Coprime left.1.natAbs := by
    rw [stateMod,leftMod,Int.natAbs_natCast,Int.natAbs_natCast]
    exact ml
  have coprimeRight : ((state.2:Int)*left.1).natAbs.Coprime right.1.natAbs := by
    rw [stateMod,leftMod,rightMod,← Nat.cast_mul,Int.natAbs_natCast,Int.natAbs_natCast]
    exact mlr
  have coprimeLeftInverse : ((state.2:Int)*right.1).natAbs.Coprime left.1.natAbs := by
    rw [stateMod,leftMod,rightMod,← Nat.cast_mul,Int.natAbs_natCast,Int.natAbs_natCast]
    exact mrl
  have leftInverse := inverse_correct ((state.2:Int)*right.1) left.1 (mul_pos modulusPositive rightPositive) leftPositive coprimeLeftInverse
  have rightInverse := inverse_correct ((state.2:Int)*left.1) right.1 (mul_pos modulusPositive leftPositive) rightPositive coprimeRight
  have productEq : product observations=product (singles observations)*product L*product R := by
    have same := (partition.map (fun o => o.ell.toNat)).prod_eq
    simpa only [product,List.map_append,List.prod_append] using same
  have fullWidth : 2*(bound:Int)<(state.2:Int)*left.1*right.1 := by
    rw [stateMod,leftMod,rightMod]
    rw [productEq] at wide
    exact_mod_cast wide
  have baseCorrect : actual%(state.2:Int)=state.1%(state.2:Int) := by rw [← stateActual,Int.emod_emod]
  have witness := source_combination_lists_have_true_collision point field actual state.1 state.2 bound L R inverse
    (inverse ((state.2:Int)*right.1) left.1) (inverse ((state.2:Int)*left.1) right.1)
    leftValid rightValid modulusPositive leftPositive rightPositive traceNonnegative traceUnder
    coprimeLeft coprimeRight leftInverse rightInverse baseCorrect fullWidth lower upper order
  have included := full_scan_contains_true_from_lists point field actual state.1 state.2 left.1 right.1 bound
    left.2 right.2 (inverse ((state.2:Int)*right.1) left.1) (inverse ((state.2:Int)*left.1) right.1) witness lower upper
  have complete := source_budgeted_some_eq_complete point field state.1 state.2 bound remaining inverse
    (inverse ((state.2:Int)*right.1) left.1) (inverse ((state.2:Int)*left.1) right.1) budget results returned
  rw [complete]
  exact included

theorem matching_singleton_actual {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (field actual : Int) (observations : List Observation) (bound budget : Nat)
    (ready : PrimeReady observations 1) (retains : ∀ o∈observations,Retains actual o)
    (wide : 2*bound<product observations) (lower : -(bound:Int)≤actual) (upper : actual≤bound)
    (order : (field+1-actual) • point=0) (results : List Int) (selected : Int)
    (returned : matchingResults point field observations bound budget=some results)
    (unique : results.toFinset={selected}) : selected=actual :=
  unique_complete_scan_is_actual actual selected results
    (matching_some_contains_actual point field actual observations bound budget ready retains wide lower upper order results returned) unique

end Cryptopals.SEAControllerCompleteMatching59
