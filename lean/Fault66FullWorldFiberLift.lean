import Fault66AdaptiveJointSourceLaw
import Fault66AdaptiveFreshEvent
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false

/-! Move an event-conditioned table/output count from subtype worlds into
the one shared full output-function space. This is the finite cardinal step
needed to apply the adaptive prior-state mixture to the curve source. -/
namespace Cryptopals.Fault66FullWorldFiberLift

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66FiniteProductMeasure
open Cryptopals.Fault66AdaptiveFreshEvent

noncomputable def eventWorlds {World : Type*} [Fintype World]
    (Event : World → Prop) : Finset World := by
  classical
  exact Finset.univ.filter Event

noncomputable def liftGood {Table World : Type*}
    (Event : World → Prop)
    (good : Finset (Table × {world : World // Event world})) :
    Finset (Table × World) := by
  classical
  exact good.image (fun pair => (pair.1, pair.2.val))

theorem event_worlds_card {World : Type*} [Fintype World]
    (Event : World → Prop) [Fintype {world : World // Event world}] :
    (eventWorlds Event).card = Fintype.card {world : World // Event world} := by
  classical
  simpa only [eventWorlds] using (Fintype.card_subtype Event).symm

theorem lift_good_card {Table World : Type*}
    (Event : World → Prop)
    (good : Finset (Table × {world : World // Event world})) :
    (liftGood Event good).card = good.card := by
  classical
  unfold liftGood
  apply Finset.card_image_of_injective
  intro first second equal
  have tableEq : first.1 = second.1 :=
    congrArg (fun pair : Table × World => pair.1) equal
  have worldEq : first.2 = second.2 :=
    Subtype.ext (congrArg (fun pair : Table × World => pair.2) equal)
  exact Prod.ext tableEq worldEq

theorem lift_good_subset {Table World : Type*}
    [Fintype World] (Event : World → Prop)
    [Fintype {world : World // Event world}]
    (accepted : Finset Table)
    (good : Finset (Table × {world : World // Event world}))
    (included : good ⊆ accepted.product Finset.univ) :
    liftGood Event good ⊆ accepted.product (eventWorlds Event) := by
  classical
  intro pair membership
  obtain ⟨source, sourceMem, same⟩ :=
    Finset.mem_image.mp (show pair ∈ good.image
      (fun source => (source.1, source.2.val)) from membership)
  have inBase := Finset.mem_product.mp (included sourceMem)
  subst pair
  apply Finset.mem_product.mpr
  constructor
  · exact inBase.1
  · exact Finset.mem_filter.mpr ⟨Finset.mem_univ _, source.2.property⟩

noncomputable def eventFunctionLift
    {Input Output Table : Type*}
    (Event : (Input → Output) → Prop)
    (good : Finset (Table × EventFunctions Event)) :
    Finset (Table × (Input → Output)) := by
  classical
  exact good.image (fun pair => (pair.1, pair.2.val))

theorem event_function_lift_member
    {Input Output Table : Type*}
    (Event : (Input → Output) → Prop)
    (good : Finset (Table × EventFunctions Event))
    (table : Table) (world : Input → Output)
    (member : (table, world) ∈ eventFunctionLift Event good) :
    ∃ witnessed : EventFunctions Event,
      witnessed.val = world ∧ (table, witnessed) ∈ good := by
  classical
  unfold eventFunctionLift at member
  obtain ⟨pair, inGood, same⟩ := Finset.mem_image.mp member
  rcases pair with ⟨sourceTable, witnessed⟩
  have tableEq : sourceTable = table := congrArg Prod.fst same
  have worldEq : witnessed.val = world := congrArg Prod.snd same
  exact ⟨witnessed, worldEq, tableEq ▸ inGood⟩

theorem event_function_lift_card
    {Input Output Table : Type*}
    (Event : (Input → Output) → Prop)
    (good : Finset (Table × EventFunctions Event)) :
    (eventFunctionLift Event good).card = good.card := by
  classical
  unfold eventFunctionLift
  apply Finset.card_image_of_injective
  intro first second equal
  have tableEq : first.1 = second.1 :=
    congrArg (fun pair : Table × (Input → Output) => pair.1) equal
  have worldEq : first.2 = second.2 :=
    Subtype.ext
      (congrArg (fun pair : Table × (Input → Output) => pair.2) equal)
  exact Prod.ext tableEq worldEq

theorem event_function_lift_subset
    {Input Output Table : Type*}
    [Fintype (Input → Output)]
    (Event : (Input → Output) → Prop)
    [Fintype (EventFunctions Event)]
    (accepted : Finset Table)
    (good : Finset (Table × EventFunctions Event))
    (included : good ⊆ accepted.product Finset.univ) :
    eventFunctionLift Event good ⊆
      accepted.product (eventWorlds Event) := by
  classical
  intro pair membership
  change pair ∈ good.image (fun source => (source.1, source.2.val))
    at membership
  obtain ⟨source, sourceMem, same⟩ := Finset.mem_image.mp membership
  have inBase := Finset.mem_product.mp (included sourceMem)
  subst pair
  apply Finset.mem_product.mpr
  exact ⟨inBase.1,
    Finset.mem_filter.mpr ⟨Finset.mem_univ _, source.2.property⟩⟩

theorem measured_fiber_card_bound
    {Table World : Type*} [Fintype World]
    (Event : World → Prop)
    [Fintype {world : World // Event world}]
    [MeasurableSpace (Table × {world : World // Event world})]
    [MeasurableSingletonClass (Table × {world : World // Event world})]
    (accepted : Finset Table)
    (good : Finset (Table × {world : World // Event world}))
    (included : good ⊆ accepted.product
      (Finset.univ : Finset {world : World // Event world}))
    (basePositive : 0 < (accepted.product
      (Finset.univ : Finset {world : World // Event world})).card)
    (measured : (1 : ℝ) / 4097 ≤
      (uniformOn (↑(accepted.product
        (Finset.univ : Finset {world : World // Event world})) :
        Set (Table × {world : World // Event world}))).real
          (↑good : Set (Table × {world : World // Event world}))) :
    accepted.card * (eventWorlds Event).card ≤
      4097 * (liftGood Event good).card := by
  classical
  rw [uniform_finset_subset (accepted.product Finset.univ) good included]
    at measured
  have baseRealPositive : (0 : ℝ) <
      (accepted.product
        (Finset.univ : Finset {world : World // Event world})).card := by
    exact_mod_cast basePositive
  have boundReal :
      ((accepted.product
        (Finset.univ : Finset {world : World // Event world})).card : ℝ) ≤
        4097 * (good.card : ℝ) := by
    have rearranged := (div_le_div_iff₀
      (by norm_num : (0 : ℝ) < 4097) baseRealPositive).1 measured
    nlinarith
  have boundNat :
      (accepted.product
        (Finset.univ : Finset {world : World // Event world})).card ≤
          4097 * good.card := by
    exact_mod_cast boundReal
  have boundNat' : accepted.card *
      Fintype.card {world : World // Event world} ≤ 4097 * good.card := by
    calc
      accepted.card * Fintype.card {world : World // Event world} =
          (accepted.product
            (Finset.univ : Finset {world : World // Event world})).card :=
        (Finset.card_product accepted Finset.univ).symm
      _ ≤ 4097 * good.card := boundNat
  simpa only [event_worlds_card, lift_good_card] using boundNat'

end Cryptopals.Fault66FullWorldFiberLift
