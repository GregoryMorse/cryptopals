import SchoofWholeNormRefinement
import SchoofSignChildConstruction

set_option autoImplicit false

/-! Complete whole-norm branch on the genuine mathematical domain. Every
selection uses the actual second gcd; a sign inverse, guard acceptance
and both child contracts are derived, never supplied. Both constructors
are charged before recursive continuation, retaining the parent state. -/
namespace Cryptopals.SchoofWholeNormSplitWork

open Polynomial SchoofIntBridge SchoofFixedCanonicalArrays SchoofSignedProductWork
open SchoofPointRuntime SchoofReducedTraceOperands SchoofFactorChildConstruction

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

structure Domain (ctx : Context p height width) (value : Value) (state : Runtime) : Prop where
  reduced : ReducedValue p ctx.initial.length value
  valid : Valid ctx state
  failed : uncached ctx value=none
  whole : (SchoofSplitGcdPrefix.execute ctx value state).kind=.whole
  squarefree : Squarefree (denote p (ctx.initial++[1]))
  two : (2 : ZMod p)≠0
  cubicUnit : IsCoprime (denote p (ctx.initial++[1])) (denote p ctx.cubic)

structure Child (p height width : Nat) where
  context : Context p height width
  prepared : SchoofPreparedInitializationWork.Prepared

noncomputable def build (ctx : Context p height width) (raw : Input p height width) (a : Int) (root : Option (List Int)) : Child p height width :=
  ⟨childContext ctx raw,SchoofFactorChildConstruction.prepared ctx raw a root⟩

def childPotential (child : Child p height width) : Nat :=
  SchoofCubicCacheWork.potential height child.context.initial.length width child.prepared.state

def ChildGood (child : Child p height width) : Prop :=
  SchoofPreparedStartContracts.Generated child.context child.prepared ∧ child.prepared.accepted=true ∧ child.context.initial.length+1≤width

inductive Kind where
  | coefficientFactors
  | signs
  deriving DecidableEq

structure Report (p height width : Nat) where
  kind : Kind
  left : Child p height width
  right : Child p height width
  state : Runtime
  cost : Nat

noncomputable def after (ctx : Context p height width) (value : Value) (state : Runtime) (domain : Domain ctx value state) : SchoofCoefficientGcdWork.Report :=
  SchoofCoefficientGcdWork.execute ctx value domain.reduced (SchoofSplitGcdPrefix.execute ctx value state).state

theorem after_valid (ctx : Context p height width) (value : Value) (state : Runtime) (domain : Domain ctx value state) : Valid ctx (after ctx value state domain).state := by
  unfold after
  rw [SchoofCoefficientGcdWork.state_preserved]
  exact SchoofSplitGcdPrefix.runtime_valid ctx value (reduced_good ctx value domain.reduced) state domain.valid

theorem empty_norm (ctx : Context p height width) (value : Value) (state : Runtime) (domain : Domain ctx value state) :
    SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[] :=
  SchoofWholeNormRefinement.norm_empty ctx value state domain.valid domain.whole

theorem proper_y (ctx : Context p height width) (value : Value) (state : Runtime) (domain : Domain ctx value state) :
    SchoofComputedFactor.factor ctx value.2≠ctx.initial++[1] :=
  SchoofWholeNormRefinement.y_gcd_not_whole ctx value domain.reduced domain.squarefree
    (SchoofSignedSplitRefinement.failed_details ctx value domain.failed).1 (empty_norm ctx value state domain)

theorem prefix_cost (ctx : Context p height width) (value : Value) (state : Runtime) (domain : Domain ctx value state) :
    (SchoofSplitGcdPrefix.execute ctx value state).cost+(after ctx value state domain).cost+14+
      statePotential ctx (after ctx value state domain).state≤
      SchoofSplitGcdPrefix.budget ctx+SchoofCoefficientGcdWork.budget ctx+14+statePotential ctx state :=
  SchoofWholeNormRefinement.prefix_and_second_cost ctx value domain.reduced state domain.valid

noncomputable def execute (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : Value) (state : Runtime) (domain : Domain ctx value state) (a : Int) : Report p height width :=
  let first := SchoofSplitGcdPrefix.execute ctx value state
  let next := after ctx value state domain
  let before := first.cost+next.cost+14
  if unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1] then
    let signs := SchoofSignRootValidation.execute ctx value domain.reduced unit next.state
    let raw := SchoofSignChildConstruction.modulusInput ctx room
    ⟨.signs,build ctx raw a (some signs.root),build ctx raw a (some signs.opposite),signs.state,
      before+signs.cost+SchoofSignChildConstruction.cost ctx room value domain.reduced unit next.state a+4⟩
  else
    let proper := proper_y ctx value state domain
    let l := SchoofFactorChildConstruction.left ctx value.2 unit proper
    let r := SchoofFactorChildConstruction.right ctx value.2 unit proper
    ⟨.coefficientFactors,build ctx l a none,build ctx r a none,next.state,
      before+SchoofFactorValidationWork.cost ctx value.2 unit proper+
        SchoofFactorChildConstruction.cost ctx l a none+SchoofFactorChildConstruction.cost ctx r a none+4⟩

noncomputable def budget (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : Value) (state : Runtime) (domain : Domain ctx value state) : Nat :=
  SchoofSplitGcdPrefix.budget ctx+SchoofCoefficientGcdWork.budget ctx+14+
    if unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1] then
      SchoofSignRootValidation.budget ctx+SchoofSignChildConstruction.budget ctx room+4
    else
      SchoofFactorValidationWork.budget height ctx.initial.length+
        SchoofFactorChildConstruction.budget ctx (SchoofFactorChildConstruction.left ctx value.2 unit (proper_y ctx value state domain))+
        SchoofFactorChildConstruction.budget ctx (SchoofFactorChildConstruction.right ctx value.2 unit (proper_y ctx value state domain))+4

theorem complete_cost (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : Value) (state : Runtime) (domain : Domain ctx value state) (wide : 2≤width)
    (a : Int) (aBound : a.natAbs.size≤height) :
    (execute ctx room value state domain a).cost+statePotential ctx (execute ctx room value state domain a).state+
      childPotential (execute ctx room value state domain a).left+childPotential (execute ctx room value state domain a).right≤
      budget ctx room value state domain+statePotential ctx state := by
  let next := after ctx value state domain
  have before := prefix_cost ctx value state domain
  have validNext := after_valid ctx value state domain
  unfold execute budget
  dsimp only
  split
  · rename_i unit
    have signs := SchoofSignRootValidation.complete_cost ctx value domain.reduced unit next.state validNext
    have children := SchoofSignChildConstruction.complete_cost ctx room value domain.reduced unit next.state validNext wide a aBound
    change _≤SchoofSplitGcdPrefix.budget ctx+SchoofCoefficientGcdWork.budget ctx+14+
      (SchoofSignRootValidation.budget ctx+SchoofSignChildConstruction.budget ctx room+4)+statePotential ctx state
    dsimp only [next] at signs children
    unfold SchoofSignChildConstruction.cost SchoofSignChildConstruction.selected SchoofSignChildConstruction.opposite at children
    dsimp only [childPotential,build]
    unfold SchoofSignChildConstruction.cost SchoofSignChildConstruction.selected SchoofSignChildConstruction.opposite
    omega
  · rename_i nonunit
    have validation := SchoofFactorValidationWork.complete_cost ctx value.2 domain.reduced.2.1 domain.reduced.2.2 nonunit (proper_y ctx value state domain)
    have children := SchoofFactorChildConstruction.both_construction_work ctx value.2 nonunit (proper_y ctx value state domain) wide a aBound none
      (by intro raw impossible; cases impossible)
    dsimp only at children
    dsimp only [childPotential,build]
    omega

theorem children_good (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : Value) (state : Runtime) (domain : Domain ctx value state) (wide : 2≤width)
    (a : Int) (aBound : a.natAbs.size≤height) :
    ChildGood (execute ctx room value state domain a).left ∧ ChildGood (execute ctx room value state domain a).right := by
  let next := after ctx value state domain
  have validNext := after_valid ctx value state domain
  unfold execute
  dsimp only
  split
  · rename_i unit
    have generated := SchoofSignChildConstruction.both_generated ctx room value domain.reduced unit next.state validNext wide a aBound
    have accepted := SchoofSignChildConstruction.both_accept ctx room value domain.reduced unit next.state validNext (empty_norm ctx value state domain) a
    exact ⟨⟨generated.1,accepted.1,SchoofSignChildConstruction.child_room ctx _⟩,
      ⟨generated.2,accepted.2,SchoofSignChildConstruction.child_room ctx _⟩⟩
  · rename_i nonunit
    let l := SchoofFactorChildConstruction.left ctx value.2 nonunit (proper_y ctx value state domain)
    let r := SchoofFactorChildConstruction.right ctx value.2 nonunit (proper_y ctx value state domain)
    have generatedL := prepared_generated ctx l wide a aBound none (by intro raw impossible; cases impossible)
    have generatedR := prepared_generated ctx r wide a aBound none (by intro raw impossible; cases impossible)
    have divides := both_divide ctx value.2 nonunit (proper_y ctx value state domain)
    exact ⟨⟨generatedL,prepared_acceptance ctx l divides.1 a none (by intro raw impossible; cases impossible),SchoofSignChildConstruction.child_room ctx l⟩,
      ⟨generatedR,prepared_acceptance ctx r divides.2 a none (by intro raw impossible; cases impossible),SchoofSignChildConstruction.child_room ctx r⟩⟩

theorem parent_valid (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : Value) (state : Runtime) (domain : Domain ctx value state) (a : Int) :
    Valid ctx (execute ctx room value state domain a).state := by
  have validNext := after_valid ctx value state domain
  unfold execute
  dsimp only
  split
  · exact SchoofSignRootValidation.state_valid ctx value domain.reduced _ _ validNext
  · exact validNext

theorem parent_units (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : Value) (state : Runtime) (domain : Domain ctx value state) (a : Int) :
    (execute ctx room value state domain a).state.units=state.units := by
  have retained : (after ctx value state domain).state.units=state.units := by
    unfold after
    rw [SchoofCoefficientGcdWork.state_preserved,SchoofSplitGcdPrefix.unit_cache_preserved]
  unfold execute
  dsimp only
  split
  · rw [SchoofSignRootValidation.units_preserved]
    exact retained
  · exact retained

theorem actual_sign_guards_accept (ctx : Context p height width) (value : Value) (state : Runtime) (domain : Domain ctx value state)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) :
    (SchoofSignRootValidation.execute ctx value domain.reduced unit (after ctx value state domain).state).status=.accepted :=
  SchoofSignRootValidation.accepted_of_geometry ctx value domain.reduced unit _ (after_valid ctx value state domain)
    (empty_norm ctx value state domain) domain.two domain.cubicUnit

end Cryptopals.SchoofWholeNormSplitWork
