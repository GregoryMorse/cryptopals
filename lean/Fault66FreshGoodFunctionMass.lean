import Fault66FreshFunctionFibers
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Conditional counting for any predicate on a disjoint fresh set of
random-function inputs. The prior outputs may be arbitrary and fixed. -/
namespace Cryptopals.Fault66FreshGoodFunctionMass

open Cryptopals.Fault66FreshFunctionFibers

variable {Input Output : Type*}
  [Fintype Input] [DecidableEq Input]
  [Fintype Output] [DecidableEq Output]

def GoodPastFunctions (prior fresh : Finset Input)
    (known : Input → Output) (Good : (fresh → Output) → Prop) :=
  {function : PastFiber prior known //
    Good (fun input => function.val input.val)}

noncomputable instance goodPastFintype
    (prior fresh : Finset Input) (known : Input → Output)
    (Good : (fresh → Output) → Prop) :
    Fintype (GoodPastFunctions prior fresh known Good) := by
  classical
  letI : Fintype (PastFiber prior known) :=
    pastFiberFintype prior known
  unfold GoodPastFunctions
  infer_instance

noncomputable instance goodAssignmentFintype
    (fresh : Finset Input) (Good : (fresh → Output) → Prop) :
    Fintype {assignment : fresh → Output // Good assignment} := by
  classical
  exact Fintype.ofFinite _

noncomputable def goodPastEquiv
    (prior fresh : Finset Input) (known : Input → Output)
    (Good : (fresh → Output) → Prop) :
    GoodPastFunctions prior fresh known Good ≃
      Σ assignment : {assignment : fresh → Output // Good assignment},
        Fiber prior fresh known assignment.val where
  toFun function :=
    ⟨⟨fun input => function.val.val input.val, function.property⟩,
      ⟨function.val.val, function.val.property,
        by intro input; rfl⟩⟩
  invFun assignment :=
    ⟨⟨assignment.2.val, assignment.2.property.1⟩,
      by
        change Good (fun input : fresh => assignment.2.val input.val)
        convert assignment.1.property using 1
        funext input
        exact assignment.2.property.2 input⟩
  left_inv function := by
    apply Subtype.ext
    apply Subtype.ext
    rfl
  right_inv assignment := by
    rcases assignment with ⟨⟨values, good⟩, ⟨function, past, freshCompatible⟩⟩
    have same : (fun input : fresh => function input.val) = values := by
      funext input
      exact freshCompatible input
    subst values
    rfl

theorem good_past_card_mul_total
    (prior fresh : Finset Input) (known : Input → Output)
    (Good : (fresh → Output) → Prop)
    (separate : Disjoint prior fresh)
    (chosen : fresh → Output) :
    Fintype.card (GoodPastFunctions prior fresh known Good) *
        Fintype.card (fresh → Output) =
      Fintype.card {assignment : fresh → Output // Good assignment} *
        Fintype.card (PastFiber prior known) := by
  classical
  have goodCount :
      Fintype.card (GoodPastFunctions prior fresh known Good) =
        Fintype.card {assignment : fresh → Output // Good assignment} *
          Fintype.card (Fiber prior fresh known chosen) := by
    calc
      Fintype.card (GoodPastFunctions prior fresh known Good) =
          Fintype.card
            (Σ assignment : {assignment : fresh → Output // Good assignment},
              Fiber prior fresh known assignment.val) :=
            Fintype.card_congr (goodPastEquiv prior fresh known Good)
      _ = (Finset.univ : Finset
          {assignment : fresh → Output // Good assignment}).sum
            (fun assignment =>
              Fintype.card (Fiber prior fresh known assignment.val)) :=
            Fintype.card_sigma
      _ = (Finset.univ : Finset
          {assignment : fresh → Output // Good assignment}).sum
            (fun _assignment =>
              Fintype.card (Fiber prior fresh known chosen)) := by
        apply Finset.sum_congr rfl
        intro assignment _
        exact all_fresh_assignment_fibers_equal prior fresh known
          separate assignment.val chosen
      _ = Fintype.card {assignment : fresh → Output // Good assignment} *
            Fintype.card (Fiber prior fresh known chosen) := by simp
  have totalCount := past_fiber_card_mul_fresh_fiber
    prior fresh known separate chosen
  rw [goodCount, totalCount]
  ring

theorem good_past_fraction
    (prior fresh : Finset Input) (known : Input → Output)
    (Good : (fresh → Output) → Prop)
    (separate : Disjoint prior fresh)
    (chosen : fresh → Output) :
    (Fintype.card (GoodPastFunctions prior fresh known Good) : ℚ) /
        Fintype.card (PastFiber prior known) =
      (Fintype.card {assignment : fresh → Output // Good assignment} : ℚ) /
        Fintype.card (fresh → Output) := by
  classical
  have cross := good_past_card_mul_total
    prior fresh known Good separate chosen
  have pastPositive : 0 < Fintype.card (PastFiber prior known) :=
    Fintype.card_pos_iff.mpr ⟨⟨known, by intro _ _; rfl⟩⟩
  have totalPositive : 0 < Fintype.card (fresh → Output) :=
    Fintype.card_pos_iff.mpr ⟨chosen⟩
  have pastNonzero : (Fintype.card (PastFiber prior known) : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt pastPositive)
  have totalNonzero : (Fintype.card (fresh → Output) : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt totalPositive)
  apply (div_eq_div_iff pastNonzero totalNonzero).2
  exact_mod_cast cross

end Cryptopals.Fault66FreshGoodFunctionMass
