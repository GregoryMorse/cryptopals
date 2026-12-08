import Fault66FreshGoodFunctionMass
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! An adaptive event may select a history using previous observations.
If changing all values on a still-fresh input set cannot change that event,
the fresh assignment is exactly uniform even after conditioning on the
event. This is finite random-function mathematics, not a SHA-256 law. -/
namespace Cryptopals.Fault66AdaptiveFreshEvent

open Cryptopals.Fault66FreshFunctionFibers
open Cryptopals.Fault66FreshGoodFunctionMass

variable {Input Output : Type*}
  [Fintype Input] [DecidableEq Input]
  [Fintype Output] [DecidableEq Output]

def FreshInvariant (fresh : Finset Input)
    (Event : (Input → Output) → Prop) : Prop :=
  ∀ function assignment,
    Event (overwrite fresh assignment function) ↔ Event function

def EventFunctions (Event : (Input → Output) → Prop) :=
  {function : Input → Output // Event function}

def AnchoredEventFunctions (fresh : Finset Input)
    (Event : (Input → Output) → Prop)
    (chosen : fresh → Output) :=
  {function : EventFunctions Event //
    FreshCompatible fresh chosen function.val}

def GoodEventFunctions (fresh : Finset Input)
    (Event : (Input → Output) → Prop)
    (Good : (fresh → Output) → Prop) :=
  {function : EventFunctions Event //
    Good (fun input => function.val input.val)}

noncomputable instance eventFunctionsFintype
    (Event : (Input → Output) → Prop) :
    Fintype (EventFunctions Event) := by
  classical
  unfold EventFunctions
  infer_instance

noncomputable instance anchoredEventFintype
    (fresh : Finset Input) (Event : (Input → Output) → Prop)
    (chosen : fresh → Output) :
    Fintype (AnchoredEventFunctions fresh Event chosen) := by
  classical
  unfold AnchoredEventFunctions
  infer_instance

noncomputable instance goodEventFintype
    (fresh : Finset Input) (Event : (Input → Output) → Prop)
    (Good : (fresh → Output) → Prop) :
    Fintype (GoodEventFunctions fresh Event Good) := by
  classical
  unfold GoodEventFunctions
  infer_instance

noncomputable def eventSplitEquiv
    (fresh : Finset Input) (Event : (Input → Output) → Prop)
    (chosen : fresh → Output)
    (invariant : FreshInvariant fresh Event) :
    EventFunctions Event ≃
      (fresh → Output) × AnchoredEventFunctions fresh Event chosen where
  toFun function :=
    ⟨(fun input => function.val input.val),
      ⟨⟨overwrite fresh chosen function.val,
          (invariant function.val chosen).2 function.property⟩,
        overwrite_sets_fresh fresh chosen function.val⟩⟩
  invFun pair :=
    ⟨overwrite fresh pair.1 pair.2.val.val,
      (invariant pair.2.val.val pair.1).2 pair.2.val.property⟩
  left_inv function := by
    apply Subtype.ext
    funext input
    by_cases inFresh : input ∈ fresh
    · simp [overwrite, inFresh]
    · simp [overwrite, inFresh]
  right_inv pair := by
    apply Prod.ext
    · funext input
      simp [overwrite, input.property]
    · apply Subtype.ext
      apply Subtype.ext
      funext input
      by_cases inFresh : input ∈ fresh
      · have anchored := pair.2.property ⟨input, inFresh⟩
        simp [overwrite, inFresh, anchored]
      · simp [overwrite, inFresh]

noncomputable def goodEventSplitEquiv
    (fresh : Finset Input) (Event : (Input → Output) → Prop)
    (Good : (fresh → Output) → Prop)
    (chosen : fresh → Output)
    (invariant : FreshInvariant fresh Event) :
    GoodEventFunctions fresh Event Good ≃
      {assignment : fresh → Output // Good assignment} ×
        AnchoredEventFunctions fresh Event chosen where
  toFun function :=
    ⟨⟨(eventSplitEquiv fresh Event chosen invariant function.val).1,
        function.property⟩,
      (eventSplitEquiv fresh Event chosen invariant function.val).2⟩
  invFun pair :=
    ⟨(eventSplitEquiv fresh Event chosen invariant).symm
        (pair.1.val, pair.2),
      by
        have first := congrArg Prod.fst
          ((eventSplitEquiv fresh Event chosen invariant).apply_symm_apply
            (pair.1.val, pair.2))
        change Good ((eventSplitEquiv fresh Event chosen invariant
          ((eventSplitEquiv fresh Event chosen invariant).symm
            (pair.1.val, pair.2))).1)
        rw [first]
        exact pair.1.property⟩
  left_inv function := by
    apply Subtype.ext
    exact (eventSplitEquiv fresh Event chosen invariant).symm_apply_apply
      function.val
  right_inv pair := by
    have same :=
      (eventSplitEquiv fresh Event chosen invariant).apply_symm_apply
        (pair.1.val, pair.2)
    refine Prod.ext ?_ ?_
    · apply Subtype.ext
      exact congrArg Prod.fst same
    · simpa only using congrArg Prod.snd same

omit [DecidableEq Output] in
theorem good_event_card_mul_total
    (fresh : Finset Input) (Event : (Input → Output) → Prop)
    (Good : (fresh → Output) → Prop)
    (chosen : fresh → Output)
    (invariant : FreshInvariant fresh Event) :
    Fintype.card (GoodEventFunctions fresh Event Good) *
        Fintype.card (fresh → Output) =
      Fintype.card {assignment : fresh → Output // Good assignment} *
        Fintype.card (EventFunctions Event) := by
  classical
  have goodCount := Fintype.card_congr
    (goodEventSplitEquiv fresh Event Good chosen invariant)
  have eventCount := Fintype.card_congr
    (eventSplitEquiv fresh Event chosen invariant)
  rw [goodCount, eventCount]
  simp only [Fintype.card_prod]
  ring

omit [DecidableEq Output] in
theorem good_event_fraction
    (fresh : Finset Input) (Event : (Input → Output) → Prop)
    (Good : (fresh → Output) → Prop)
    (chosen : fresh → Output)
    (invariant : FreshInvariant fresh Event)
    (eventNonempty : Nonempty (EventFunctions Event)) :
    (Fintype.card (GoodEventFunctions fresh Event Good) : ℚ) /
        Fintype.card (EventFunctions Event) =
      (Fintype.card {assignment : fresh → Output // Good assignment} : ℚ) /
        Fintype.card (fresh → Output) := by
  classical
  have cross := good_event_card_mul_total fresh Event Good chosen invariant
  have eventPositive : 0 < Fintype.card (EventFunctions Event) :=
    Fintype.card_pos_iff.mpr eventNonempty
  have totalPositive : 0 < Fintype.card (fresh → Output) :=
    Fintype.card_pos_iff.mpr ⟨chosen⟩
  have eventNe : (Fintype.card (EventFunctions Event) : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt eventPositive)
  have totalNe : (Fintype.card (fresh → Output) : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt totalPositive)
  apply (div_eq_div_iff eventNe totalNe).2
  exact_mod_cast cross

omit [Fintype Input] [Fintype Output] [DecidableEq Output] in
theorem prior_determined_is_fresh_invariant
    (prior fresh : Finset Input) (Event : (Input → Output) → Prop)
    (separate : Disjoint prior fresh)
    (determined : ∀ first second,
      (∀ input ∈ prior, first input = second input) →
      (Event first ↔ Event second)) :
    FreshInvariant fresh Event := by
  intro function assignment
  apply determined
  intro input inPrior
  have outside : input ∉ fresh :=
    (Finset.disjoint_left.mp separate) inPrior
  simp [overwrite, outside]

def PriorEvent (prior : Finset Input)
    (Rule : (prior → Output) → Prop)
    (function : Input → Output) : Prop :=
  Rule (fun input => function input.val)

omit [Fintype Input] [Fintype Output] [DecidableEq Input]
    [DecidableEq Output] in
theorem prior_event_determined
    (prior : Finset Input) (Rule : (prior → Output) → Prop) :
    ∀ first second,
      (∀ input ∈ prior, first input = second input) →
      (PriorEvent prior Rule first ↔ PriorEvent prior Rule second) := by
  intro first second equal
  have same : (fun input : prior => first input.val) =
      (fun input : prior => second input.val) := by
    funext input
    exact equal input.val input.property
  simp only [PriorEvent, same]

omit [DecidableEq Output] in
theorem prior_event_good_fraction
    (prior fresh : Finset Input)
    (Rule : (prior → Output) → Prop)
    (Good : (fresh → Output) → Prop)
    (chosen : fresh → Output)
    (separate : Disjoint prior fresh)
    (eventNonempty : Nonempty (EventFunctions (PriorEvent prior Rule))) :
    (Fintype.card
      (GoodEventFunctions fresh (PriorEvent prior Rule) Good) : ℚ) /
        Fintype.card (EventFunctions (PriorEvent prior Rule)) =
      (Fintype.card {assignment : fresh → Output // Good assignment} : ℚ) /
        Fintype.card (fresh → Output) := by
  exact good_event_fraction fresh (PriorEvent prior Rule) Good chosen
    (prior_determined_is_fresh_invariant prior fresh
      (PriorEvent prior Rule) separate (prior_event_determined prior Rule))
    eventNonempty

end Cryptopals.Fault66AdaptiveFreshEvent
