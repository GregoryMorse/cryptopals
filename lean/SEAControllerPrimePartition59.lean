import SEAControllerCompositeInverse59
import SEAControllerGroupPrecheck

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! Reordering, balancing and partitioning the selected prime prefix
preserve every composite CRT inverse condition. No inverse witnesses or
pairwise-prime assumptions are added after native prime selection. -/
namespace Cryptopals.SEAControllerPrimePartition59

open SEAControllerFallback SEAControllerExactCompletion SEAControllerGroupPrecheck

def product (observations : List Observation) : Nat := (observations.map fun o => o.ell.toNat).prod

theorem ready_weaken (observations : List Observation) (modulus factor : Nat)
    (divides : factor∣modulus) (ready : PrimeReady observations modulus) : PrimeReady observations factor := by
  induction observations generalizing modulus factor with
  | nil => trivial
  | cons o rest ih =>
    obtain ⟨positive,prime,coprime,tail⟩ := ready
    exact ⟨positive,prime,Nat.Coprime.of_dvd_left divides coprime,
      ih (modulus*o.ell.toNat) (factor*o.ell.toNat) (mul_dvd_mul divides (dvd_refl _)) tail⟩

theorem ready_append (left right : List Observation) (modulus : Nat) :
    PrimeReady (left++right) modulus ↔ PrimeReady left modulus ∧ PrimeReady right (modulus*product left) := by
  induction left generalizing modulus with
  | nil => simp [PrimeReady,product]
  | cons o rest ih =>
    simp only [List.cons_append,PrimeReady,ih,product,List.map_cons,List.prod_cons]
    rw [Nat.mul_assoc]
    tauto

theorem ready_perm (left right : List Observation) (permutation : left.Perm right)
    (modulus : Nat) (ready : PrimeReady left modulus) : PrimeReady right modulus := by
  induction permutation generalizing modulus with
  | nil => trivial
  | cons o permutation ih =>
    obtain ⟨positive,prime,coprime,tail⟩ := ready
    exact ⟨positive,prime,coprime,ih _ tail⟩
  | swap a b rest =>
    obtain ⟨aPositive,aPrime,ma,bPositive,bPrime,mab,tail⟩ := ready
    obtain ⟨mb,ab⟩ := Nat.coprime_mul_iff_left.mp mab
    refine ⟨bPositive,bPrime,mb,aPositive,aPrime,Nat.coprime_mul_iff_left.mpr ⟨ma,ab.symm⟩,?_⟩
    simpa only [Nat.mul_right_comm] using tail
  | trans first second ihFirst ihSecond => exact ihSecond _ (ihFirst _ ready)

theorem ready_product_positive (observations : List Observation) (modulus : Nat)
    (ready : PrimeReady observations modulus) : 0<product observations := by
  induction observations generalizing modulus with
  | nil => simp [product]
  | cons o rest ih =>
    obtain ⟨positive,_,_,tail⟩ := ready
    change 0<o.ell.toNat*product rest
    exact Nat.mul_pos (by omega) (ih _ tail)

theorem ready_product_coprime (observations : List Observation) (modulus : Nat)
    (ready : PrimeReady observations modulus) : modulus.Coprime (product observations) := by
  induction observations generalizing modulus with
  | nil => simp [product]
  | cons o rest ih =>
    obtain ⟨_,_,coprime,tail⟩ := ready
    have restCoprime := (Nat.coprime_mul_iff_left.mp (ih _ tail)).1
    exact Nat.coprime_mul_iff_right.mpr ⟨coprime,restCoprime⟩

theorem foldl_groups_perm (observations : List Observation) (state : GroupState) :
    ((observations.foldl step state).left++(observations.foldl step state).right).Perm
      (state.left++state.right++observations) := by
  induction observations generalizing state with
  | nil => simp
  | cons o rest ih =>
    rw [List.foldl_cons]
    refine (ih (step state o)).trans ?_
    by_cases smaller : state.leftCount≤state.rightCount
    · simp only [step,smaller,ite_true]
      have moved : ([o]++state.right).Perm (state.right++[o]) := List.perm_append_comm
      simpa only [List.append_assoc,List.singleton_append] using
        (moved.append_left state.left).append_right rest
    · simp only [step,smaller,ite_false]
      simp only [List.append_assoc,List.singleton_append]
      exact List.Perm.refl _

theorem distributed_groups_perm (observations : List Observation) :
    ((distribute observations).left++(distribute observations).right).Perm observations := by
  simpa only [distribute,initial,List.nil_append] using foldl_groups_perm observations initial

theorem partition_arithmetic (observations singles left right : List Observation)
    (ready : PrimeReady observations 1) (partition : observations.Perm (singles++left++right)) :
    PrimeReady singles 1 ∧ PrimeReady left 1 ∧ PrimeReady right 1 ∧
      (product singles).Coprime (product left) ∧
      (product singles*product left).Coprime (product right) ∧
      (product singles*product right).Coprime (product left) := by
  have reordered := ready_perm observations _ partition 1 ready
  rw [List.append_assoc,ready_append] at reordered
  obtain ⟨singleReady,tailReady⟩ := reordered
  simp only [Nat.one_mul] at tailReady
  obtain ⟨leftReady,rightReady⟩ := (ready_append left right (product singles)).mp tailReady
  have ml := ready_product_coprime left _ leftReady
  have mlr := ready_product_coprime right _ rightReady
  have lr := (Nat.coprime_mul_iff_left.mp mlr).2
  exact ⟨singleReady,ready_weaken left _ 1 (Nat.one_dvd _) leftReady,
    ready_weaken right _ 1 (Nat.one_dvd _) rightReady,ml,mlr,
    Nat.coprime_mul_iff_left.mpr ⟨ml,lr.symm⟩⟩

end Cryptopals.SEAControllerPrimePartition59
