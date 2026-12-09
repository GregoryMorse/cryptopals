import Fault66AcceptedTableMixture
import Fault66FiniteProductMeasure

set_option autoImplicit false
set_option Elab.async false

/-! Specialize the generic finite product experiment to the 256-word
challenge-66 scalar sampler. The accepted-key table fibers are disjoint;
their joint good-event count is therefore an exact sum of products. -/
namespace Cryptopals.Fault66JointTableMeasure

open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66ScalarSamplerChoice
open Cryptopals.Rsa39FirstPrimeLaw
open Cryptopals.Fault66FiniteProductMeasure

private abbrev keyBound :=
  Cryptopals.Fault66UniformScalarSampler.scalarBound
private abbrev Table := Fin 256 → Fin (2 * 2 ^ 124)

private theorem output_event_subset_success_event
    {Candidate : Type*} [Fintype Candidate] [DecidableEq Candidate]
    (good : Candidate → Bool) (attempts : Nat) (value : Candidate) :
    outputEvent good attempts value ⊆ successEvent good attempts := by
  classical
  intro table membership
  have selected : firstGood good (List.ofFn table) = some value :=
    (Finset.mem_filter.mp membership).2
  apply Finset.mem_filter.mpr
  exact ⟨Finset.mem_univ _, by
    rw [selected]
    exact Option.some_ne_none _⟩

theorem key_tables_subset_successful (key : Fin keyBound) :
    keyTables key ⊆ successfulTables := by
  exact output_event_subset_success_event goodRaw 256 (rawOfKey key)

theorem key_tables_disjoint (first second : Fin keyBound)
    (different : first ≠ second) :
    Disjoint (keyTables first) (keyTables second) := by
  exact outputEvent_disjoint goodRaw 256
    (rawOfKey first) (rawOfKey second)
    (fun equal => different (raw_of_key_injective equal))

noncomputable def jointBase {World : Type*} [Fintype World] :
    Finset (Table × World) :=
  base successfulTables

noncomputable def jointEvent {World : Type*}
    (fresh : Finset (Fin keyBound))
    (goodWorlds : Fin keyBound → Finset World) :
    Finset (Table × World) :=
  event fresh keyTables goodWorlds

theorem joint_event_member {World : Type*}
    (fresh : Finset (Fin keyBound))
    (goodWorlds : Fin keyBound → Finset World)
    (table : Table) (world : World)
    (member : (table, world) ∈ jointEvent fresh goodWorlds) :
    ∃ key ∈ fresh,
      table ∈ keyTables key ∧ world ∈ goodWorlds key := by
  exact event_member fresh keyTables goodWorlds table world member

theorem joint_event_mem_iff {World : Type*}
    (fresh : Finset (Fin keyBound))
    (goodWorlds : Fin keyBound → Finset World)
    (table : Table) (world : World) :
    (table, world) ∈ jointEvent fresh goodWorlds ↔
      ∃ key ∈ fresh,
        table ∈ keyTables key ∧ world ∈ goodWorlds key := by
  exact event_mem_iff fresh keyTables goodWorlds table world

theorem joint_event_subset_base {World : Type*} [Fintype World]
    (fresh : Finset (Fin keyBound))
    (goodWorlds : Fin keyBound → Finset World) :
    jointEvent fresh goodWorlds ⊆
      (jointBase : Finset (Table × World)) := by
  exact event_subset_base successfulTables fresh keyTables goodWorlds
    (fun key _ => key_tables_subset_successful key)

theorem joint_event_card {World : Type*}
    (fresh : Finset (Fin keyBound))
    (goodWorlds : Fin keyBound → Finset World) :
    (jointEvent fresh goodWorlds).card =
      ∑ key ∈ fresh,
        (keyTables key).card * (goodWorlds key).card := by
  have disjoint : (fresh : Set (Fin keyBound)).PairwiseDisjoint
      keyTables := by
    intro first _ second _ different
    exact key_tables_disjoint first second different
  exact event_card fresh keyTables goodWorlds disjoint

theorem joint_base_card {World : Type*} [Fintype World] :
    (jointBase : Finset (Table × World)).card =
      successfulTables.card * Fintype.card World := by
  exact base_card successfulTables

end Cryptopals.Fault66JointTableMeasure
