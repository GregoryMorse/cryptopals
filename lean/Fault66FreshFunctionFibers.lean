import Mathlib.Data.Fintype.Card
import Mathlib.Data.Fintype.EquivFin
import Mathlib.Data.Fintype.Pi
import Mathlib.Data.Fintype.Sigma
import Mathlib.Data.Fintype.BigOperators
import Mathlib.Data.Finset.Card
import Mathlib.Tactic

set_option autoImplicit false

/-! Conditional finite random-function mathematics. Once values on `prior`
are fixed, every prescribed assignment on a disjoint `fresh` set has the
same number of compatible total functions. The result is independent of
the sizes of the curve-point-pair and six-bit output spaces. -/
namespace Cryptopals.Fault66FreshFunctionFibers

variable {Input Output : Type*}
  [Fintype Input] [DecidableEq Input]
  [Fintype Output] [DecidableEq Output]

def PastCompatible (prior : Finset Input)
    (known : Input → Output) (function : Input → Output) : Prop :=
  ∀ input ∈ prior, function input = known input

def FreshCompatible (fresh : Finset Input)
    (assignment : fresh → Output) (function : Input → Output) : Prop :=
  ∀ input : fresh, function input.val = assignment input

abbrev Fiber (prior fresh : Finset Input)
    (known : Input → Output) (assignment : fresh → Output) :=
  {function : Input → Output //
    PastCompatible prior known function ∧
      FreshCompatible fresh assignment function}

abbrev PastFiber (prior : Finset Input) (known : Input → Output) :=
  {function : Input → Output // PastCompatible prior known function}

noncomputable instance pastFiberFintype
    (prior : Finset Input) (known : Input → Output) :
    Fintype (PastFiber prior known) := by
  classical
  exact Fintype.ofFinite _

noncomputable instance fiberFintype
    (prior fresh : Finset Input) (known : Input → Output)
    (assignment : fresh → Output) :
    Fintype (Fiber prior fresh known assignment) := by
  classical
  exact Fintype.ofFinite _

def overwrite (fresh : Finset Input)
    (assignment : fresh → Output) (function : Input → Output) :
    Input → Output :=
  fun input => if membership : input ∈ fresh then
    assignment ⟨input, membership⟩ else function input

omit [Fintype Input] [Fintype Output] [DecidableEq Output] in
theorem overwrite_preserves_past
    (prior fresh : Finset Input) (known : Input → Output)
    (assignment : fresh → Output) (function : Input → Output)
    (separate : Disjoint prior fresh)
    (past : PastCompatible prior known function) :
    PastCompatible prior known (overwrite fresh assignment function) := by
  intro input inPrior
  have outside : input ∉ fresh :=
    (Finset.disjoint_left.mp separate) inPrior
  simpa [overwrite, outside] using past input inPrior

omit [Fintype Input] [Fintype Output] [DecidableEq Output] in
theorem overwrite_sets_fresh
    (fresh : Finset Input) (assignment : fresh → Output)
    (function : Input → Output) :
    FreshCompatible fresh assignment (overwrite fresh assignment function) := by
  intro input
  simp [overwrite, input.property]

noncomputable def fiberEquiv
    (prior fresh : Finset Input) (known : Input → Output)
    (separate : Disjoint prior fresh)
    (first second : fresh → Output) :
    Fiber prior fresh known first ≃ Fiber prior fresh known second where
  toFun function :=
    ⟨overwrite fresh second function.val,
      overwrite_preserves_past prior fresh known second function.val
        separate function.property.1,
      overwrite_sets_fresh fresh second function.val⟩
  invFun function :=
    ⟨overwrite fresh first function.val,
      overwrite_preserves_past prior fresh known first function.val
        separate function.property.1,
      overwrite_sets_fresh fresh first function.val⟩
  left_inv function := by
    apply Subtype.ext
    funext input
    by_cases inFresh : input ∈ fresh
    · have initial := function.property.2 ⟨input, inFresh⟩
      simp [overwrite, inFresh, initial]
    · simp [overwrite, inFresh]
  right_inv function := by
    apply Subtype.ext
    funext input
    by_cases inFresh : input ∈ fresh
    · have initial := function.property.2 ⟨input, inFresh⟩
      simp [overwrite, inFresh, initial]
    · simp [overwrite, inFresh]

omit [DecidableEq Output] in
theorem all_fresh_assignment_fibers_equal
    (prior fresh : Finset Input) (known : Input → Output)
    (separate : Disjoint prior fresh)
    (first second : fresh → Output) :
    Fintype.card (Fiber prior fresh known first) =
      Fintype.card (Fiber prior fresh known second) := by
  exact Fintype.card_congr
    (fiberEquiv prior fresh known separate first second)

noncomputable def fiberAsPastEquiv
    (prior fresh : Finset Input) (known : Input → Output)
    (assignment : fresh → Output) :
    Fiber prior fresh known assignment ≃
      {function : PastFiber prior known //
        (fun input : fresh => function.val input.val) = assignment} where
  toFun function :=
    ⟨⟨function.val, function.property.1⟩,
      by funext input; exact function.property.2 input⟩
  invFun function :=
    ⟨function.val.val, function.val.property,
      by intro input; exact congrFun function.property input⟩
  left_inv function := by
    apply Subtype.ext
    rfl
  right_inv function := by
    apply Subtype.ext
    apply Subtype.ext
    rfl

theorem past_fiber_card_mul_fresh_fiber
    (prior fresh : Finset Input) (known : Input → Output)
    (separate : Disjoint prior fresh)
    (chosen : fresh → Output) :
    Fintype.card (PastFiber prior known) =
      Fintype.card (fresh → Output) *
        Fintype.card (Fiber prior fresh known chosen) := by
  classical
  let restrict : PastFiber prior known → (fresh → Output) :=
    fun function input => function.val input.val
  calc
    Fintype.card (PastFiber prior known) =
        Fintype.card
          (Σ assignment : fresh → Output,
            {function : PastFiber prior known //
              restrict function = assignment}) :=
              Fintype.card_congr (Equiv.sigmaFiberEquiv restrict).symm
    _ = (Finset.univ : Finset (fresh → Output)).sum
          (fun assignment =>
            Fintype.card {function : PastFiber prior known //
              restrict function = assignment}) :=
            Fintype.card_sigma
    _ = (Finset.univ : Finset (fresh → Output)).sum
          (fun assignment =>
            Fintype.card (Fiber prior fresh known assignment)) := by
      apply Finset.sum_congr rfl
      intro assignment _
      exact (Fintype.card_congr
        (fiberAsPastEquiv prior fresh known assignment)).symm
    _ = (Finset.univ : Finset (fresh → Output)).sum
          (fun _assignment =>
            Fintype.card (Fiber prior fresh known chosen)) := by
      apply Finset.sum_congr rfl
      intro assignment _
      exact all_fresh_assignment_fibers_equal prior fresh known
        separate assignment chosen
    _ = Fintype.card (fresh → Output) *
          Fintype.card (Fiber prior fresh known chosen) := by simp

theorem fresh_assignment_fraction
    (prior fresh : Finset Input) (known : Input → Output)
    (separate : Disjoint prior fresh)
    (chosen : fresh → Output) :
    (Fintype.card (Fiber prior fresh known chosen) : ℚ) /
        Fintype.card (PastFiber prior known) =
      (1 : ℚ) / Fintype.card (fresh → Output) := by
  have count := past_fiber_card_mul_fresh_fiber
    prior fresh known separate chosen
  have assignPositive : 0 < Fintype.card (fresh → Output) :=
    Fintype.card_pos_iff.mpr ⟨chosen⟩
  have fiberPositive : 0 < Fintype.card
      (Fiber prior fresh known chosen) := by
    refine Fintype.card_pos_iff.mpr ⟨?_
      ⟩
    exact ⟨overwrite fresh chosen known,
      overwrite_preserves_past prior fresh known chosen known separate
        (by intro input _; rfl),
      overwrite_sets_fresh fresh chosen known⟩
  have countQ : (Fintype.card (PastFiber prior known) : ℚ) =
      Fintype.card (fresh → Output) *
        Fintype.card (Fiber prior fresh known chosen) := by
    exact_mod_cast count
  have assignNe : (Fintype.card (fresh → Output) : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt assignPositive)
  have fiberNe : (Fintype.card
      (Fiber prior fresh known chosen) : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt fiberPositive)
  rw [countQ]
  rw [mul_comm (Fintype.card (fresh → Output) : ℚ)
    (Fintype.card (Fiber prior fresh known chosen) : ℚ)]
  rw [div_mul_eq_div_div, div_self fiberNe]

end Cryptopals.Fault66FreshFunctionFibers
