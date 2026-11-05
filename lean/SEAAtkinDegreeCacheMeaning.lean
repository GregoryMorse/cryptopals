import SEAAtkinDegreeCacheWork
import SEAAtkinFrobeniusScanMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Derived prefix/reciprocal invariant for every reached degree-test
call. It is initialized by the computed seed and preserved through the
actual returned state, never supplied by an ideal stream. -/
namespace Cryptopals.SEAAtkinDegreeCacheMeaning

open SchoofModularProductWork SEAAtkinFrobeniusSeedWork SEAAtkinDegreeInput
open SEAAtkinMutableCache SEAAtkinSourceCache

def Correct (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (state : Runtime) : Prop :=
  Reciprocal p initial state.cache ∧ state.powers=towerPrefix p initial state.powers.length ∧ 0<state.powers.length

theorem seed_correct (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) :
    Correct p input.cells.dropLast (SEAAtkinFrobeniusSeedWork.compute host p (quotient p ell input level shape)).state := by
  refine ⟨SEAAtkinFrobeniusSeedWork.reciprocal host p _,?_,?_⟩
  · rw [SEAAtkinFrobeniusSeedWork.length_exact]
    exact SEAAtkinFrobeniusSeedMeaning.seed_prefix host p _
  · rw [SEAAtkinFrobeniusSeedWork.length_exact]; omega

theorem seed_value (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) :
    (SEAAtkinFrobeniusSeedWork.compute host p (quotient p ell input level shape)).state.powers[0]! =
      sourceTower p input.cells.dropLast 0 := by
  have same := congrArg (fun values : List (List Int) => values[0]!)
    (SEAAtkinFrobeniusSeedMeaning.seed_prefix host p (quotient p ell input level shape))
  rw [show (quotient p ell input level shape).initial=input.cells.dropLast from rfl] at same
  simpa only [towerPrefix,List.range_succ,List.range_zero,List.map_append,List.map_nil,List.map_singleton,List.nil_append,
    List.getElem!_cons_zero] using same

theorem call_correct (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (iterations : Nat) (state : Runtime)
    (correct : Correct p input.cells.dropLast state) :
    Correct p input.cells.dropLast (SEAAtkinDegreeCacheWork.call host p ell input level shape iterations state).state ∧
      (SEAAtkinDegreeCacheWork.call host p ell input level shape iterations state).value=sourcePower p input.cells.dropLast iterations := by
  let result := SEAAtkinDegreeCacheWork.call host p ell input level shape iterations state
  have source := SEAAtkinFrobeniusScanMeaning.call_from_prefix host p (quotient p ell input level shape)
    iterations state.powers.length state correct.1 correct.2.1 correct.2.2
  have powers : result.state.powers=towerPrefix p input.cells.dropLast (max state.powers.length iterations.size) := congrArg Prod.fst source
  have length := SEAAtkinDegreeCacheWork.length_exact host p ell input level shape iterations state
  have reciprocal : Reciprocal p input.cells.dropLast result.state.cache :=
    SEAAtkinFrobeniusScanWork.reciprocal host p (quotient p ell input level shape) 0 iterations x state correct.1
  refine ⟨⟨reciprocal,?_,?_⟩,congrArg Prod.snd source⟩
  · change result.state.powers=towerPrefix p input.cells.dropLast result.state.powers.length
    rw [length]
    exact powers
  · change 0<result.state.powers.length
    rw [length]
    have positive := correct.2.2
    omega

end Cryptopals.SEAAtkinDegreeCacheMeaning
