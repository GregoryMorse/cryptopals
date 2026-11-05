import SEACrtPartitionWork
import SEACrtSingletonWork
import SEACrtSignedWork
import SEACrtCombinationState

set_option autoImplicit false
set_option Elab.async false

/-! Actual two-list arithmetic preparation before point/table operations.
Sort and partition precede the budget check; both Cartesian lists precede
the left then right signed loops. No inverse is supplied by a caller. -/
namespace Cryptopals.SEACrtPreparationProgram

open SEAControllerFallback SEAControllerExactCompletion SEAControllerPrimePartition59
open SEAControllerGroupPrecheck SEAControllerCombinationLengths SEAControllerCombinationList
open SEAControllerCompositeInverse59 SchoofCrtStepWork

structure State where
  leftMod : Nat
  rightMod : Nat
  lefts : List Int
  rights : List Int

structure Report where
  result : Option State
  work : Nat

def groups (observations : List Observation) : GroupState := (SEACrtPartitionWork.prepare observations).state

def precheckCost (state : GroupState) (limit : Nat) : Nat :=
  charge 2 state.rightCount + charge state.leftCount (2 * state.rightCount) +
    charge (state.leftCount + 2 * state.rightCount) limit + 5

def compute (csharp : Bool) (trace : Int) (base : Nat) (observations : List Observation) (limit : Nat) : Report :=
  let grouped := SEACrtPartitionWork.prepare observations
  let state := grouped.state
  let paid := grouped.work + precheckCost state limit
  if limit < state.leftCount + 2 * state.rightCount then ⟨none, paid + 1⟩ else
    let first := SEACrtCombinationWork.compute csharp state.left
    match first.result with
    | none => ⟨none, paid + first.work + 2⟩
    | some left =>
        let second := SEACrtCombinationWork.compute csharp state.right
        match second.result with
        | none => ⟨none, paid + first.work + second.work + 3⟩
        | some right =>
            let signedLeft := SEACrtSignedWork.run csharp true trace base right.1 left.1 left.2
            match signedLeft.result with
            | none => ⟨none, paid + first.work + second.work + signedLeft.work + 4⟩
            | some lefts =>
                let signedRight := SEACrtSignedWork.run csharp false trace base left.1 right.1 right.2
                ⟨signedRight.result.map (fun rights => ⟨left.1, right.1, lefts, rights⟩),
                  paid + first.work + second.work + signedLeft.work + signedRight.work + 8⟩

def values (observations : List Observation) : List Int := (combinations inverse observations 1 [0]).2

def sourceState (trace : Int) (base : Nat) (state : GroupState) : State :=
  let left := product state.left
  let right := product state.right
  ⟨left, right,
    SEAControllerMatchScan.leftRepresentatives (values state.left) trace base right (inverse ((base * right : Nat) : Int) left) left,
    SEAControllerMatchScan.rightRepresentatives (values state.right) trace base left (inverse ((base * left : Nat) : Int) right) right⟩

theorem groups_valid (observations : List Observation) : Valid (groups observations) ∧
    ((groups observations).left ++ (groups observations).right).Perm observations := by
  have grouped := SEACrtPartitionWork.counts_and_partition (SEACrtOrderingWork.compute observations).values
  have ordered := SEACrtOrderingWork.sort_perm observations.length observations
  exact ⟨grouped.1, grouped.2.trans ordered⟩

theorem group_domains (observations : List Observation) (base : Nat) (ready : PrimeReady observations base) :
    PrimeReady (groups observations).left 1 ∧ PrimeReady (groups observations).right 1 ∧
      (base * product (groups observations).right).Coprime (product (groups observations).left) ∧
      (base * product (groups observations).left).Coprime (product (groups observations).right) := by
  have perm := (groups_valid observations).2
  have reordered := ready_perm observations _ perm.symm base ready
  obtain ⟨leftReady, rightReady⟩ := (ready_append _ _ base).mp reordered
  have baseLeft := ready_product_coprime _ _ leftReady
  have totalRight := ready_product_coprime _ _ rightReady
  have cross := (Nat.coprime_mul_iff_left.mp totalRight).2
  exact ⟨ready_weaken _ _ 1 (Nat.one_dvd _) leftReady,
    ready_weaken _ _ 1 (Nat.one_dvd _) rightReady,
    Nat.coprime_mul_iff_left.mpr ⟨baseLeft, cross.symm⟩, totalRight⟩

theorem combination_result (csharp : Bool) (observations : List Observation) (ready : PrimeReady observations 1) :
    (SEACrtCombinationWork.compute csharp observations).result = some (product observations, values observations) := by
  have source := SEACrtCombinationWork.source_result csharp observations ready
  have modulus := SEACrtCombinationWork.modulus_result observations 1 [0] ready
  have period : (combinations inverse observations 1 [0]).1 = (product observations : Int) := by
    simpa only [Nat.cast_one, Nat.one_mul] using modulus
  simpa only [period, Int.toNat_natCast, values] using source

theorem prepared_result (csharp : Bool) (trace : Int) (base : Nat) (observations : List Observation) (limit : Nat)
    (ready : PrimeReady observations base) :
    (compute csharp trace base observations limit).result =
      if limit < (groups observations).leftCount + 2 * (groups observations).rightCount then none
      else some (sourceState trace base (groups observations)) := by
  obtain ⟨leftReady, rightReady, leftInverse, rightInverse⟩ := group_domains observations base ready
  have leftPositive := ready_product_positive _ 1 leftReady
  have rightPositive := ready_product_positive _ 1 rightReady
  have left := combination_result csharp _ leftReady
  have right := combination_result csharp _ rightReady
  have signedLeft := SEACrtSignedWork.left_list csharp trace base (product (groups observations).right)
    (product (groups observations).left) (values (groups observations).left) leftPositive leftInverse
  have signedRight := SEACrtSignedWork.right_list csharp trace base (product (groups observations).left)
    (product (groups observations).right) (values (groups observations).right) rightPositive rightInverse
  by_cases exceeded : limit < (groups observations).leftCount + 2 * (groups observations).rightCount
  · dsimp only [groups] at exceeded ⊢
    simp only [compute, exceeded, ite_true]
  · dsimp only [groups] at exceeded left right signedLeft signedRight ⊢
    simp only [compute, exceeded, ite_false, left, right, signedLeft, signedRight, sourceState, Option.map_some,
      Nat.cast_mul]

def constructionCost (csharp : Bool) (trace : Int) (base : Nat) (state : GroupState) : Nat :=
  (SEACrtCombinationWork.compute csharp state.left).work + (SEACrtCombinationWork.compute csharp state.right).work +
    (SEACrtSignedWork.run csharp true trace base (product state.right) (product state.left) (values state.left)).work +
    (SEACrtSignedWork.run csharp false trace base (product state.left) (product state.right) (values state.right)).work

theorem work_schedule (csharp : Bool) (trace : Int) (base : Nat) (observations : List Observation) (limit : Nat)
    (ready : PrimeReady observations base) :
    (compute csharp trace base observations limit).work =
      (SEACrtPartitionWork.prepare observations).work + precheckCost (groups observations) limit +
        if limit < (groups observations).leftCount + 2 * (groups observations).rightCount then 1
        else constructionCost csharp trace base (groups observations) + 8 := by
  obtain ⟨leftReady, rightReady, leftInverse, _⟩ := group_domains observations base ready
  have leftPositive := ready_product_positive _ 1 leftReady
  have left := combination_result csharp _ leftReady
  have right := combination_result csharp _ rightReady
  have signedLeft := SEACrtSignedWork.left_list csharp trace base (product (groups observations).right)
    (product (groups observations).left) (values (groups observations).left) leftPositive leftInverse
  by_cases exceeded : limit < (groups observations).leftCount + 2 * (groups observations).rightCount
  · dsimp only [groups] at exceeded ⊢
    simp only [compute, exceeded, ite_true]
  · dsimp only [groups] at exceeded left right signedLeft ⊢
    simp only [compute, exceeded, ite_false, left, right, signedLeft, constructionCost]
    omega

theorem precheck_exact (trace : Int) (base : Nat) (observations : List Observation) :
    let result := sourceState trace base (groups observations)
    result.lefts.length + result.rights.length =
      (groups observations).leftCount + 2 * (groups observations).rightCount := by
  obtain ⟨leftCount, rightCount⟩ := (groups_valid observations).1
  dsimp only [sourceState]
  rw [left_representatives_length, right_representatives_length]
  rw [leftCount, rightCount, ← source_combinations_length inverse (groups observations).left,
    ← source_combinations_length inverse (groups observations).right]
  rfl

theorem accepted_lengths (csharp : Bool) (trace : Int) (base : Nat) (observations : List Observation) (limit : Nat)
    (ready : PrimeReady observations base) (state : State)
    (returned : (compute csharp trace base observations limit).result = some state) :
    state.lefts.length + state.rights.length ≤ limit := by
  rw [prepared_result csharp trace base observations limit ready] at returned
  split at returned
  · cases returned
  · rename_i passed
    have same := Option.some.inj returned
    rw [← same, precheck_exact]
    omega

theorem host_agreement (trace : Int) (base : Nat) (observations : List Observation) (limit : Nat)
    (ready : PrimeReady observations base) :
    (compute false trace base observations limit).result = (compute true trace base observations limit).result := by
  rw [prepared_result false trace base observations limit ready, prepared_result true trace base observations limit ready]

end Cryptopals.SEACrtPreparationProgram
