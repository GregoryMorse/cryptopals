import KangarooReadout58

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.KangarooReadoutWork58

variable {G Tag : Type} [CommGroup G] [DecidableEq Tag]

/-- Even ambiguous observations cannot enlarge the complete constraint list. -/
theorem collected_length (bases : Nat → G) (tag : Nat → G → Tag) (observed : Nat → Tag)
    (orders : List Nat) (inputs : List SubgroupCrt57.Congruence)
    (returned : (SubgroupReadout57.collect bases tag observed orders).1 = some inputs) :
    inputs.length = orders.length := by
  induction orders generalizing inputs with
  | nil =>
      have same : [] = inputs := by simpa only [SubgroupReadout57.collect, Option.some.injEq] using returned
      subst inputs
      rfl
  | cons order rest ih =>
      cases first : (SubgroupSource57.scanFrom (bases order) (tag order) (observed order) order 0 1).1 with
      | none => simp only [SubgroupReadout57.collect, first] at returned; cases returned
      | some value =>
          cases tail : (SubgroupReadout57.collect bases tag observed rest).1 with
          | none => simp only [SubgroupReadout57.collect, first, tail, Option.map_none] at returned; cases returned
          | some tailInputs =>
              have same : ((value : Int), order) :: tailInputs = inputs := by
                simpa only [SubgroupReadout57.collect, first, tail, Option.map_some, Option.some.injEq] using returned
              subst inputs
              simp only [List.length_cons, ih tailInputs tail]

open KangarooReadout58

/-- Count all scans and the actual CRT fold, including a rejected update. -/
def readoutWork (tag : Nat → Group → Tag) (observed : Nat → Tag) : Nat × Nat :=
  let scanned := SubgroupReadout57.collect Confinement58.hostBase tag observed ConfinementPlan58.factorPlan
  match scanned.1 with
  | none => (scanned.2, 0)
  | some inputs => (scanned.2, (SubgroupReadoutWork57.countedFold inputs (0, 1)).2)

theorem all_observation_work (tag : Nat → Group → Tag) (observed : Nat → Tag) :
    (readoutWork tag observed).1 ≤ 174198 ∧ (readoutWork tag observed).2 ≤ 7 := by
  have scan := SubgroupReadout57.collection_work Confinement58.hostBase tag observed ConfinementPlan58.factorPlan
  rw [ConfinementPlan58.official_plan_counts.2.1] at scan
  cases returned : (SubgroupReadout57.collect Confinement58.hostBase tag observed ConfinementPlan58.factorPlan).1 with
  | none => simpa only [readoutWork, returned] using And.intro scan (Nat.zero_le 7)
  | some inputs =>
      have size := collected_length Confinement58.hostBase tag observed ConfinementPlan58.factorPlan inputs returned
      rw [ConfinementPlan58.official_plan_counts.1] at size
      have fold := SubgroupReadoutWork57.fold_work inputs (0, 1)
      rw [size] at fold
      simpa only [readoutWork, returned] using And.intro scan fold

end Cryptopals.KangarooReadoutWork58
