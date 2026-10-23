import SEAControllerPrimePartition59

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! The host's singleton-only CRT fold, with its actual manual inverse.
The remaining observations are precisely the multivalued restrictions;
no retained-residue or inversion fact is supplied after the fold. -/
namespace Cryptopals.SEAControllerSingletonState59

open SEAControllerFallback SEAControllerExactCompletion SchoofTraceCRT
open SEAControllerCompositeInverse59 SEAControllerPrimePartition59

def singles (observations : List Observation) : List Observation :=
  observations.filter fun o => o.candidates.length=1

def restrictions (observations : List Observation) : List Observation :=
  observations.filter fun o => o.candidates.length≠1

def foldSingles : List Observation → Int → Nat → Int×Nat
  | [], trace, modulus => (trace,modulus)
  | o::rest, trace, modulus => foldSingles rest
      (crtStep trace modulus o.ell (chosen o) (inverse modulus o.ell)) (modulus*o.ell.toNat)

def singleState (observations : List Observation) : Int×Nat := foldSingles (singles observations) 0 1

theorem partition_perm (observations : List Observation) :
    (singles observations++restrictions observations).Perm observations := by
  induction observations with
  | nil => simp [singles,restrictions]
  | cons o rest ih =>
    by_cases one : o.candidates.length=1
    · simpa [singles,restrictions,one] using ih.cons o
    · have moved : (singles rest++[o]).Perm ([o]++singles rest) := List.perm_append_comm
      have head := (moved.append_right (restrictions rest)).trans (ih.cons o)
      simpa [singles,restrictions,one,List.append_assoc] using head

theorem chosen_singleton_correct (actual : Int) (o : Observation) (one : o.candidates.length=1)
    (retained : Retains actual o) : actual%o.ell=chosen o%o.ell := by
  obtain ⟨value,singleton⟩ := List.length_eq_one_iff.mp one
  simpa only [Retains,singleton,chosen,List.head?_cons,Option.getD_some,List.map_cons,List.map_nil,
    List.mem_singleton] using retained.2

theorem fold_singles_correct (actual : Int) (observations : List Observation) (trace : Int) (modulus : Nat)
    (positive : 0<modulus) (ready : PrimeReady observations modulus)
    (retains : ∀ o∈observations,Retains actual o) (one : ∀ o∈observations,o.candidates.length=1)
    (start : actual%(modulus:Int)=trace) :
    (foldSingles observations trace modulus).2=modulus*product observations ∧
      actual%((foldSingles observations trace modulus).2:Int)=(foldSingles observations trace modulus).1 := by
  induction observations generalizing trace modulus with
  | nil => exact ⟨by simp [foldSingles,product],start⟩
  | cons o rest ih =>
    obtain ⟨ellPositive,_,coprime,tail⟩ := ready
    have ellCast : (o.ell.toNat:Int)=o.ell := Int.toNat_of_nonneg (le_of_lt ellPositive)
    have coprimeInt : (modulus:Int).natAbs.Coprime o.ell.natAbs := by
      rw [← ellCast]
      simpa only [Int.natAbs_natCast] using coprime
    have current : actual%(modulus:Int)=trace%(modulus:Int) := by rw [← start,Int.emod_emod]
    have chosenCorrect := chosen_singleton_correct actual o (one o (by simp)) (retains o (by simp))
    have next := crtStep_preserves_actual_trace actual trace modulus o.ell (chosen o) (inverse modulus o.ell)
      coprimeInt current chosenCorrect (inverse_correct _ _ (by exact_mod_cast positive) ellPositive coprimeInt)
    have next' : actual%((modulus*o.ell.toNat:Nat):Int)=
        crtStep trace modulus o.ell (chosen o) (inverse modulus o.ell) := by
      simpa only [Nat.cast_mul,ellCast] using next
    have result := ih _ (modulus*o.ell.toNat) (Nat.mul_pos positive (by omega)) tail
      (fun item member => retains item (by simp [member])) (fun item member => one item (by simp [member])) next'
    simpa only [foldSingles,product,List.map_cons,List.prod_cons,Nat.mul_assoc] using result

theorem single_state_correct (actual : Int) (observations : List Observation)
    (ready : PrimeReady observations 1) (retains : ∀ o∈observations,Retains actual o) :
    (singleState observations).2=product (singles observations) ∧
      actual%((singleState observations).2:Int)=(singleState observations).1 ∧
      0≤(singleState observations).1 ∧ (singleState observations).1<(singleState observations).2 := by
  have reordered := ready_perm observations _ (partition_perm observations).symm 1 ready
  have singleReady := ((ready_append _ _ 1).mp reordered).1
  have result := fold_singles_correct actual (singles observations) 0 1 (by decide) singleReady
    (fun o member => retains o ((List.mem_filter.mp member).1))
    (fun o member => of_decide_eq_true (List.mem_filter.mp member).2) (by simp)
  have positive := ready_product_positive (singles observations) 1 singleReady
  change (singleState observations).2=1*product (singles observations) ∧
    actual%((singleState observations).2:Int)=(singleState observations).1 at result
  have modulusPositive : (0:Int)<(singleState observations).2 := by rw [result.1,Nat.one_mul]; exact_mod_cast positive
  exact ⟨by simpa only [Nat.one_mul] using result.1,result.2,
    by rw [← result.2]; exact Int.emod_nonneg _ (ne_of_gt modulusPositive),
    by rw [← result.2]; exact Int.emod_lt_of_pos _ modulusPositive⟩

end Cryptopals.SEAControllerSingletonState59
