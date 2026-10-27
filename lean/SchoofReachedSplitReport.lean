import SchoofRetryNodeDomain
import SchoofConstructedCoverage

set_option autoImplicit false

/-! A single actual reached split dispatcher. The failed coordinate and
retained runtime determine the norm-factor or whole-norm report. Every
branch decision, child domain, geometric coverage, measure and local work
is derived. There is no successful-split or local-cost callback. -/
namespace Cryptopals.SchoofReachedSplitReport

open Polynomial SchoofFixedCanonicalArrays SchoofPointRuntime SchoofPreparedRootTransport
open SchoofWholeNormSplitWork SchoofRetryNodeDomain

abbrev Value := SchoofPairProductWork.Value
abbrev Report := SchoofConstructedProperReport.Report

variable {p height width : Nat} [Fact (Nat.Prime p)]

structure Failure (child : Child p height width) (value : Value) (state : Runtime) : Prop where
  reduced : SchoofReducedTraceOperands.ReducedValue p child.context.initial.length value
  valid : Valid child.context state
  failed : uncached child.context value=none
  signed : ∀ raw, child.prepared.root=some raw → SchoofSignedTraceOperands.Constant value

theorem whole_domain (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (whole : (SchoofSplitGcdPrefix.execute child.context value state).kind=.whole) :
    Domain child.context value state :=
  ⟨failure.reduced,failure.valid,failure.failed,whole,good.squarefree,good.two,good.cubicUnit⟩

theorem whole_unsigned (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (whole : (SchoofSplitGcdPrefix.execute child.context value state).kind=.whole) :
    child.prepared.root=none :=
  SchoofWholeNormRefinement.root_none child.context value failure.reduced child.prepared.root failure.signed
    good.squarefree state failure.valid failure.failed whole

theorem proper_domain (child : Child p height width) (value : Value) (state : Runtime)
    (failure : Failure child value state) (notWhole : (SchoofSplitGcdPrefix.execute child.context value state).kind≠.whole) :
    SchoofConstructedProperReport.Domain child.context value state := by
  have notUnit := SchoofSplitGcdPrefix.failed_not_unit child.context value state failure.valid failure.failed
  refine ⟨failure.reduced,failure.valid,?_⟩
  cases kind : (SchoofSplitGcdPrefix.execute child.context value state).kind with
  | proper => rfl
  | whole => exact False.elim (notWhole kind)
  | unitRejected => exact False.elim (notUnit kind)

noncomputable def execute (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (a : Int) : Report p height width :=
  if whole : (SchoofSplitGcdPrefix.execute child.context value state).kind=.whole then
    let actual := SchoofWholeNormSplitWork.execute child.context good.built.2.2 value state
      (whole_domain child good value state failure whole) a
    ⟨actual.left,actual.right,actual.state,actual.cost⟩
  else SchoofConstructedProperReport.execute child.context value state (proper_domain child value state failure whole) a child.prepared.root

noncomputable def budget (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) : Nat :=
  if whole : (SchoofSplitGcdPrefix.execute child.context value state).kind=.whole then
    SchoofWholeNormSplitWork.budget child.context good.built.2.2 value state (whole_domain child good value state failure whole)
  else SchoofConstructedProperReport.budget child.context value state (proper_domain child value state failure whole)

theorem complete_cost (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (wide : 2≤width) (a : Int) (aBound : a.natAbs.size≤height) :
    (execute child good value state failure a).cost+statePotential child.context (execute child good value state failure a).state+
      childPotential (execute child good value state failure a).left+childPotential (execute child good value state failure a).right≤
      budget child good value state failure+statePotential child.context state := by
  by_cases whole : (SchoofSplitGcdPrefix.execute child.context value state).kind=.whole
  · simpa only [execute,budget,dite_eq_left whole] using SchoofWholeNormSplitWork.complete_cost child.context good.built.2.2 value state
      (whole_domain child good value state failure whole) wide a aBound
  · simpa only [execute,budget,dite_eq_right whole] using SchoofConstructedProperReport.complete_cost child.context value state
      (proper_domain child value state failure whole) wide a aBound child.prepared.root good.built.1.rootBound

theorem parent_valid (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (a : Int) : Valid child.context (execute child good value state failure a).state := by
  unfold execute
  split
  · exact SchoofWholeNormSplitWork.parent_valid child.context good.built.2.2 value state _ a
  · exact SchoofConstructedProperReport.parent_valid child.context value state _ a child.prepared.root

theorem parent_units (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (a : Int) : (execute child good value state failure a).state.units=state.units := by
  unfold execute
  split
  · exact SchoofWholeNormSplitWork.parent_units child.context good.built.2.2 value state _ a
  · exact SchoofConstructedProperReport.parent_units child.context value state _ a child.prepared.root

theorem children_good (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (wide : 2≤width) (a : Int) (aBound : a.natAbs.size≤height) :
    Good (execute child good value state failure a).left ∧ Good (execute child good value state failure a).right := by
  unfold execute
  split
  · exact whole_children_good child.context good.built.2.2 value state _ wide a aBound
  · exact proper_children_good child good value state _ wide a aBound

theorem weights_conserved (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (a : Int) :
    SchoofConstructedChildMeasure.weight (execute child good value state failure a).left+
      SchoofConstructedChildMeasure.weight (execute child good value state failure a).right=SchoofConstructedChildMeasure.weight child := by
  unfold execute
  split
  · rename_i whole
    rw [SchoofConstructedChildMeasure.whole_conserved]
    change SchoofSplitComplexity.weight (component child.context none)=SchoofSplitComplexity.weight (component child.context child.prepared.root)
    rw [whole_unsigned child good value state failure whole]
  · exact SchoofConstructedProperReport.weights_conserved child.context value state _ a child.prepared.root

theorem ranks_decrease (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (a : Int) :
    SchoofConstructedChildMeasure.rank (execute child good value state failure a).left<SchoofConstructedChildMeasure.rank child ∧
      SchoofConstructedChildMeasure.rank (execute child good value state failure a).right<SchoofConstructedChildMeasure.rank child := by
  unfold execute
  split
  · rename_i whole
    simpa only [SchoofConstructedChildMeasure.rank,whole_unsigned child good value state failure whole] using
      SchoofConstructedChildMeasure.whole_rank_decreases child.context good.built.2.2 value state (whole_domain child good value state failure whole) a
  · exact SchoofConstructedProperReport.ranks_decrease child.context value state _ a child.prepared.root

theorem children_cubic (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (a : Int) :
    (execute child good value state failure a).left.context.cubic=child.context.cubic ∧
      (execute child good value state failure a).right.context.cubic=child.context.cubic := by
  unfold execute
  split
  · exact whole_cubic child.context good.built.2.2 value state _ a
  · exact proper_cubic child.context value state _ a child.prepared.root

theorem children_valid (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (original : Polynomial (ZMod p)) (a : Int)
    (valid : SchoofComponentInvariant.Valid original (denote p child.context.cubic) (component child.context child.prepared.root)) :
    SchoofComponentInvariant.Valid original (denote p child.context.cubic)
      (component (execute child good value state failure a).left.context (execute child good value state failure a).left.prepared.root) ∧
    SchoofComponentInvariant.Valid original (denote p child.context.cubic)
      (component (execute child good value state failure a).right.context (execute child good value state failure a).right.prepared.root) := by
  unfold execute
  split
  · rename_i whole
    rw [whole_unsigned child good value state failure whole] at valid
    exact SchoofConstructedChildGeometry.whole_children_valid child.context good.built.2.2 value state _ original a valid
  · exact SchoofConstructedProperReport.children_valid child.context value state _ original a child.prepared.root valid

theorem covers (child : Child p height width) (good : Good child) (value : Value) (state : Runtime)
    (failure : Failure child value state) (a : Int) {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K)
    (point : (component child.context child.prepared.root).compatibleOver hom (denote p child.context.cubic) x y) :
    (component (execute child good value state failure a).left.context (execute child good value state failure a).left.prepared.root).compatibleOver hom (denote p child.context.cubic) x y ∨
      (component (execute child good value state failure a).right.context (execute child good value state failure a).right.prepared.root).compatibleOver hom (denote p child.context.cubic) x y := by
  unfold execute
  split
  · rename_i whole
    rw [whole_unsigned child good value state failure whole] at point
    exact SchoofConstructedCoverage.whole_report_cover child.context good.built.2.2 value state _ a hom x y point
  · exact SchoofConstructedCoverage.proper_report_cover child.context value state _ a child.prepared.root hom x y point

end Cryptopals.SchoofReachedSplitReport
