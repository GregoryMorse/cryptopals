import SEAResolveCompleteWork

set_option autoImplicit false
set_option Elab.async false

/-! Soundness and exact singleton completion of the actual paid resolve
program. The matching branch uses the full R6 result, not a supplied
successful matching oracle or a favorable point-order premise. -/
namespace Cryptopals.SEAResolveMeaning

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion SEAControllerSingletonState59
open SEAControllerPrimePartition59 SEAResolveProgramWork

theorem selected_actual (csharp verified certifiedComplete : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat)
    (ready : PrimeReady observations 1) (canonical : SEAMatchRestrictionWork.Canonical observations)
    (actual : Int) (retained : ∀ item ∈ observations, Retains actual item)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound)
    (orders : ∀ point ∈ points, ((p : Int)+1-actual) • point=0)
    (selected : Int) (returned : (compute csharp verified certifiedComplete p a b points observations bound limit).result=.ok (some selected)) :
    selected=actual := by
  unfold compute at returned
  split at returned
  · cases returned
  · dsimp only at returned
    rw [SEACrtSingletonWork.source_result csharp observations ready] at returned
    dsimp only at returned
    rw [SEAResolveCrtDomain.computed_full_product observations] at returned
    split at returned
    · rename_i wide
      have centered := SEAResolvePreludeWork.center_actual csharp actual observations bound ready retained wide lower upper
      have chosen := Option.some.inj (Except.ok.inj returned)
      exact chosen.symm.trans centered
    · split at returned
      · cases returned
      · rename_i enabled
        cases points with
        | nil => cases returned
        | cons first rest =>
            obtain ⟨_, actualCorrect, nonnegative, under⟩ := single_state_correct actual observations ready retained
            have remainingRetained : ∀ item ∈ restrictions observations, Retains actual item :=
              fun item member => retained item (List.mem_filter.mp member).1
            have baseCorrect : actual % ((singleState observations).2 : Int)=
                (singleState observations).1 % ((singleState observations).2 : Int) := by
              rw [actualCorrect, Int.emod_eq_of_lt nonnegative under]
            have fullWidth : 2*bound < product observations := by omega
            have groupedProduct : product (SEACrtPreparationProgram.groups (restrictions observations)).left*
                product (SEACrtPreparationProgram.groups (restrictions observations)).right=product (restrictions observations) := by
              have same := ((SEACrtPreparationProgram.groups_valid (restrictions observations)).2.map (fun item => item.ell.toNat)).prod_eq
              simpa only [product, List.map_append, List.prod_append] using same
            have matchingWidth : 2*bound < (singleState observations).2*
                product (SEACrtPreparationProgram.groups (restrictions observations)).left*
                product (SEACrtPreparationProgram.groups (restrictions observations)).right := by
              rw [Nat.mul_assoc, groupedProduct, SEAResolveCrtDomain.complete_product]
              exact fullWidth
            exact SEAResolvedMatchingWork.selected_actual csharp p a b first rest (singleState observations).1 actual
              (singleState observations).2 bound (restrictions observations) limit (by omega)
              (SEAResolveCrtDomain.remaining_ready observations ready) (SEAResolveCrtDomain.remaining_canonical observations canonical)
              remainingRetained nonnegative under baseCorrect matchingWidth lower upper (orders first List.mem_cons_self)
              (fun point member => orders point (List.mem_cons_of_mem _ member)) selected returned

theorem singletons_complete (csharp verified certifiedComplete : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (observations : List Observation) (bound limit : Nat)
    (enabled : verified=false ∨ certifiedComplete=true) (ready : PrimeReady observations 1)
    (actual : Int) (retained : ∀ item ∈ observations, Retains actual item)
    (one : ∀ item ∈ observations, item.candidates.length=1) (wide : 2*bound < product observations)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound) :
    (compute csharp verified certifiedComplete p a b points observations bound limit).result=.ok (some actual) := by
  have gate : (verified && !certifiedComplete)=false := by
    rcases enabled with disabled | complete
    · simp [disabled]
    · simp [complete]
  have allSingles : singles observations=observations := List.filter_eq_self.mpr (fun item member => decide_eq_true (one item member))
  have modulus := SEAResolveCrtDomain.single_modulus observations
  rw [allSingles] at modulus
  have wideState : 2*bound < (singleState observations).2 := by rw [modulus]; exact wide
  have centered := SEAResolvePreludeWork.center_actual csharp actual observations bound ready retained wideState lower upper
  simp only [compute, gate, Bool.false_eq_true, ite_false,
    SEACrtSingletonWork.source_result csharp observations ready, wideState, ite_true, centered]

end Cryptopals.SEAResolveMeaning
