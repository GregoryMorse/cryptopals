import SEARestrictionProductWork
import SEAMatchRestrictionWork

set_option autoImplicit false
set_option Elab.async false

/-! Domains of the computed singleton/remaining partition at resolve.
No distinguished actual trace is needed for canonicality or coprimality. -/
namespace Cryptopals.SEAResolveCrtDomain

open SEAControllerFallback SEAControllerExactCompletion SEAControllerPrimePartition59 SEAControllerSingletonState59

theorem fold_modulus (observations : List Observation) (trace : Int) (modulus : Nat) :
    (foldSingles observations trace modulus).2=modulus*product observations := by
  induction observations generalizing trace modulus with
  | nil => simp [foldSingles, product]
  | cons item rest ih => simp only [foldSingles, ih, product, List.map_cons, List.prod_cons, Nat.mul_assoc]

theorem single_modulus (observations : List Observation) : (singleState observations).2=product (singles observations) := by
  simpa only [singleState, Nat.one_mul] using fold_modulus (singles observations) 0 1

theorem run_canonical (observations : List Observation) (csharp : Bool) (trace : Int) (modulus : Nat) (remaining : List Observation)
    (canonical : 0 ≤ trace ∧ trace < modulus) (state : SEACrtStepWork.State × List Observation)
    (returned : (SEACrtSingletonWork.run observations csharp trace modulus remaining).result=some state) :
    0 ≤ state.1.1 ∧ state.1.1 < state.1.2 := by
  induction observations generalizing trace modulus remaining with
  | nil =>
      have same := Option.some.inj returned
      rw [← same]
      exact canonical
  | cons item rest ih =>
      unfold SEACrtSingletonWork.run at returned
      dsimp only at returned
      split at returned
      · split at returned
        · cases returned
        · rename_i next found
          have nextCanonical := SEACrtStepWork.returned_canonical csharp trace modulus item.ell.toNat (SEAControllerFallback.chosen item)
            (by omega) next found
          exact ih next.1 next.2 remaining nextCanonical.2 returned
      · exact ih trace modulus (remaining++[item]) canonical returned

theorem single_canonical (csharp : Bool) (observations : List Observation) (ready : PrimeReady observations 1) :
    0 ≤ (singleState observations).1 ∧ (singleState observations).1 < (singleState observations).2 :=
  run_canonical observations csharp 0 1 [] (by omega) _ (SEACrtSingletonWork.source_result csharp observations ready)

theorem remaining_ready (observations : List Observation) (ready : PrimeReady observations 1) :
    PrimeReady (restrictions observations) (singleState observations).2 := by
  have reordered := ready_perm observations _ (partition_perm observations).symm 1 ready
  have split := (ready_append (singles observations) (restrictions observations) 1).mp reordered
  simpa only [Nat.one_mul, single_modulus] using split.2

theorem complete_product (observations : List Observation) :
    (singleState observations).2*product (restrictions observations)=product observations := by
  have same := ((partition_perm observations).map (fun item => item.ell.toNat)).prod_eq
  simpa only [single_modulus, product, List.map_append, List.prod_append] using same

theorem computed_full_product (observations : List Observation) :
    (SEARestrictionProductWork.run (restrictions observations) (singleState observations).2).value=product observations := by
  rw [SEARestrictionProductWork.returned_value, complete_product]

theorem remaining_canonical (observations : List Observation) (canonical : SEAMatchRestrictionWork.Canonical observations) :
    SEAMatchRestrictionWork.Canonical (restrictions observations) := by
  intro item member value valueMember
  exact canonical item (List.mem_filter.mp member).1 value valueMember

end Cryptopals.SEAResolveCrtDomain
