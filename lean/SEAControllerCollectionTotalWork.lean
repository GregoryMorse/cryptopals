import SEAControllerCollectionDomain

set_option autoImplicit false
set_option Elab.async false

/-! Total collection price along the actual first-return schedule.
Every visited auxiliary keeps its own proved original-input price.
Discarded/deferred work and retained exact work are included. Root and
point/normalized-coefficient entry are joined once at the public entry. -/
namespace Cryptopals.SEAControllerCollectionTotalWork

open SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State initial advance)
open SEAControllerCollectionDomain SEAUniformControllerCalls

variable {p : Nat} [Fact (Nat.Prime p)]

noncomputable def rowsBudget (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat)
    (remaining : List (Auxiliary p)) : Nat :=
  (remaining.map (fun step => transitionPrice config selected step limit+3)).sum

noncomputable def budget (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat) : Nat :=
  SEAControllerCollectionEntry.preludeBudget config+SEAPointPreparationEntry.budget config.csharp p config.a config.b limit+
    rowsBudget config selected limit selected+finishPrice config selected+4

attribute [local irreducible] advance SEAControllerCollectionSchedule.resolve SEAControllerFinishWork.compute
  transitionPrice finishPrice

theorem loop_complete_cost (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat)
    (remaining : List (Auxiliary p)) (state : State) (spent : Nat) (domain : Domain config selected state remaining)
    (room : spent+remaining.length*SEAUniformAdministration.matchCap (p := p) limit ≤ SEAUniformAdministration.counterCap selected limit) :
    (SEAControllerCollectionSchedule.loop config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) state spent remaining).work+
    (SEAControllerCollectionSchedule.loop config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) state spent remaining).retained ≤
      rowsBudget config selected limit remaining+finishPrice config selected+1 := by
  induction remaining generalizing state spent with
  | nil => simp only [SEAControllerCollectionSchedule.loop, rowsBudget, List.map_nil, List.sum_nil, Nat.zero_add, Nat.add_zero]; omega
  | cons step rest ih =>
      have next := advance_domain config selected state step rest domain
      have ready := SEAControllerObservationDomain.reached_ready (advance config step state).state rest next.ready
      have paid := transition_prefix_cost config selected step state limit spent domain.invariant
        (domain.members step List.mem_cons_self) next.invariant ready (by omega)
      have counter := SEAControllerCollectionCallWork.resolve_counter_bound config (SEAControllerCollectionEntry.root config).value limit
        (SEAControllerPointEntry.points config limit) (advance config step state).state ready
      have cap := Nat.mul_le_mul_right limit (SEAControllerPointEntry.count_bound config limit)
      have nextRoom : spent+(SEAControllerCollectionSchedule.resolve config (SEAControllerCollectionEntry.root config).value limit
          (SEAControllerPointEntry.points config limit) (advance config step state).state).counter+
          rest.length*SEAUniformAdministration.matchCap (p := p) limit ≤ SEAUniformAdministration.counterCap selected limit := by
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul, SEAUniformAdministration.matchCap] at room ⊢
        omega
      have later := ih (advance config step state).state
        (spent+(SEAControllerCollectionSchedule.resolve config (SEAControllerCollectionEntry.root config).value limit
          (SEAControllerPointEntry.points config limit) (advance config step state).state).counter) next nextRoom
      have finished := finish_call config selected (advance config step state).state next.invariant
      simp only [SEAControllerCollectionSchedule.loop, SEAObservationCollectionTotal.advance_completes config step state, ite_true]
      split
      · dsimp only
        simp only [rowsBudget, List.map_cons, List.sum_cons] at later ⊢
        omega
      · rename_i selectedTrace matched
        have actual := SEAControllerCollectionMeaning.resolve_selected_actual config (SEAControllerCollectionEntry.root config).value limit
          (SEAControllerPointEntry.points config limit) (advance config step state).state next.invariant.sound ready
          (SEAControllerCollectionEntry.actual_hasse_interval config) selectedTrace matched
        rw [actual]
        dsimp only
        simp only [rowsBudget, List.map_cons, List.sum_cons] at later ⊢
        omega
      · dsimp only
        simp only [rowsBudget, List.map_cons, List.sum_cons] at later ⊢
        omega

theorem entry_complete_cost (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat)
    (ready : SEAControllerExactCompletion.PrimeReady (SEAControllerObservationDomain.skeleton selected) 1) :
    (SEAControllerCollectionEntry.run config limit selected).work+(SEAControllerCollectionEntry.run config limit selected).retained ≤ budget config selected limit := by
  have room : 0+selected.length*SEAUniformAdministration.matchCap (p := p) limit ≤ SEAUniformAdministration.counterCap selected limit := by
    have cap : SEAUniformAdministration.counterCap selected limit =
        selected.length*SEAUniformAdministration.matchCap (p := p) limit+
        selected.length*SEAUniformAdministration.matchCap (p := p) limit := by
      unfold SEAUniformAdministration.counterCap
      ring
    rw [cap]
    omega
  have collected := loop_complete_cost config selected limit selected initial 0 (initial_domain config selected ready) room
  have rooted := SEAControllerCollectionEntry.prelude_complete_cost config
  have points := SEAControllerPointEntry.complete_cost config limit
  dsimp only [SEAControllerCollectionEntry.run, SEAControllerCollectionSchedule.start, budget]
  omega

end Cryptopals.SEAControllerCollectionTotalWork
