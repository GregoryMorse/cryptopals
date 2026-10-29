import SEAClassicRootBoundary
import SEAClassicTargetValues
import SEAStateControlWork

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! The complete classic control, with once-only common preparation.
Nonsquare returns an empty list; arithmetic/search/conversion failure is
kept distinct. Both sign values execute before manual sorting/deduplication.
All prices derive from original inputs and include discarded prefixes. -/
namespace Cryptopals.SEAClassicControlWork

open SEAStateResult SEAHeightProgram SEAClassicBranchFrames SEAStateControlWork
open SEAClassicTargetValues

def Canonical (p : Nat) (value : Int) : Prop := 0 ≤ value ∧ value < p
def TargetValid (p : Nat) (target : Target Int) : Prop :=
  Canonical p target.a ∧ Canonical p target.b ∧ Canonical p target.sum
def OutputsValid (p : Nat) (targets : List (Target Int)) : Prop := ∀ target ∈ targets, TargetValid p target
def RegularFrame (q : Parameters) (after : Environment) : Prop :=
  ∀ register ∈ SEAClassicBranchLayout.regularOutputs q.csharp, Canonical q.p (after register)
def SignsFrame (q : Parameters) (after : Environment) : Prop :=
  ∀ register ∈ SEAClassicBranchLayout.signOutputs q.csharp, Canonical q.p (after register)

def regularReturn (q : Parameters) (after : Environment) : Action (List (Target Int)) Unit :=
  pay 5 (pure [SEAClassicTargetValues.regular q.csharp after])

def signsReturn (q : Parameters) (after : Environment) : Action (List (Target Int)) Unit :=
  pay (SEAOrderedPairWork.cost (after (signPlus q.csharp)) (after (signMinus q.csharp))+
    3*(signed q.csharp after).length+2) (pure (signed q.csharp after))

def signsReturnBudget (q : Parameters) : Nat := SEAOrderedPairWork.budget q.p.size q.p.size+8

theorem regular_return_bounded (q : Parameters) (after : Environment) (valid : RegularFrame q after) :
    Bounded (OutputsValid q.p) (fun _ => True) 5 (regularReturn q after) := by
  have target := regular_components (Canonical q.p) q.csharp after valid
  have output : OutputsValid q.p [SEAClassicTargetValues.regular q.csharp after] := by
    intro value member
    have equal := List.mem_singleton.mp member
    subst value
    exact target
  exact pay_bounded _ _ 5 5 0 _ (pure_bounded _ _ _ output) (Nat.le_refl _)

theorem signs_return_bounded (q : Parameters) (positive : 0<q.p) (after : Environment) (valid : SignsFrame q after) :
    Bounded (OutputsValid q.p) (fun _ => True) (signsReturnBudget q) (signsReturn q after) := by
  have output : OutputsValid q.p (signed q.csharp after) :=
    signed_components (Canonical q.p) ⟨by omega,by exact_mod_cast positive⟩ q.csharp after valid
  have registers := sign_registers q.csharp
  have left := SchoofCrtStepWork.canonical_bits _ q.p q.p.size (valid _ registers.2.1) (Nat.le_refl _)
  have right := SchoofCrtStepWork.canonical_bits _ q.p q.p.size (valid _ registers.2.2) (Nat.le_refl _)
  have comparison := SEAOrderedPairWork.complete_cost _ _ q.p.size q.p.size left right
  have count : (signed q.csharp after).length ≤ 2 := by rw [signed_length]; split_ifs <;> omega
  have allowance : SEAOrderedPairWork.cost (after (signPlus q.csharp)) (after (signMinus q.csharp))+
      3*(signed q.csharp after).length+2 ≤ signsReturnBudget q := by
    unfold signsReturnBudget
    omega
  constructor
  · intro state good
    change 0+(SEAOrderedPairWork.cost (after (signPlus q.csharp)) (after (signMinus q.csharp))+
      3*(signed q.csharp after).length+2) ≤ signsReturnBudget q
    omega
  · intro state good
    refine ⟨True.intro,?_⟩
    intro result returned
    change some (signed q.csharp after)=some result at returned
    cases Option.some.inj returned
    exact output

def regular (q : Parameters) (ready : Environment) : Action (List (Target Int)) Unit :=
  bind (branch q true ready) fun after => regularReturn q after

def regularBudget (q : Parameters) : Nat := branchBudget q true+5+1

theorem regular_bounded (q : Parameters) (positive : 0<q.p) (bounded : InputBounded q)
    (ready : Environment) (valid : Within (readyHeights q) ready) :
    Bounded (OutputsValid q.p) (fun _ => True) (regularBudget q) (regular q ready) := by
  have source := branch_bounded q positive bounded true ready valid
  have stronger := strengthen_bounded _ (RegularFrame q) _ _ _ source
    (fun state _ after returned register member => regular_output_canonical q positive ready after state returned register member)
  exact bind_bounded _ _ _ _ _ _ _ stronger
    (fun after safe => regular_return_bounded q after safe.2)

def afterRoot (q : Parameters) (ready : Environment) (root : Int) : Action (List (Target Int)) Unit :=
  bind (signs q ready root) fun after => signsReturn q after

def afterRootBudget (q : Parameters) : Nat := signsBudget q+signsReturnBudget q+1

theorem after_root_bounded (q : Parameters) (positive : 0<q.p) (bounded : InputBounded q)
    (ready : Environment) (valid : Within (branchHeights q false) ready)
    (root : Int) (canonical : Canonical q.p root) :
    Bounded (OutputsValid q.p) (fun _ => True) (afterRootBudget q) (afterRoot q ready root) := by
  have rootBits := SchoofCrtStepWork.canonical_bits root q.p q.p.size canonical (Nat.le_refl _)
  have source := signs_bounded q positive bounded ready valid root rootBits
  have stronger := strengthen_bounded _ (SignsFrame q) _ _ _ source
    (fun state _ after returned register member => signs_output_canonical q positive ready after root state returned register member)
  exact bind_bounded _ _ _ _ _ _ _ stronger
    (fun after safe => signs_return_bounded q positive after safe.2)

def afterOptionalRoot (q : Parameters) (raw : Environment) (result : Option Int) : Action (List (Target Int)) Unit :=
  pay 2 (match result with
    | none => pure []
    | some value => afterRoot q raw value)

def afterOptionalBudget (q : Parameters) : Nat := afterRootBudget q+2

def callRoot (q : Parameters) [Fact (Nat.Prime q.p)] (raw : Environment) (limit : Nat) : Action (List (Target Int)) Unit :=
  bind (SEAClassicRootBoundary.root q raw limit) (afterOptionalRoot q raw)

def callRootBudget (q : Parameters) : Nat := SEAClassicRootBoundary.rootBudget q+afterOptionalBudget q+1

def afterRaw (q : Parameters) [Fact (Nat.Prime q.p)] (raw : Environment) : Action (List (Target Int)) Unit :=
  bind (SEAClassicRootBoundary.counter q) (callRoot q raw)

def afterRawBudget (q : Parameters) : Nat := SEANativeRootCounterWork.budget q.p+callRootBudget q+1

def exceptional (q : Parameters) [Fact (Nat.Prime q.p)] (ready : Environment) : Action (List (Target Int)) Unit :=
  bind (branch q false ready) (afterRaw q)

def exceptionalBudget (q : Parameters) : Nat := branchBudget q false+afterRawBudget q+1

attribute [local irreducible] SEAClassicBranchFrames.prepareBudget SEAClassicBranchFrames.branchBudget
  SEAClassicBranchFrames.signsBudget SEAClassicBranchFrames.readyHeights SEAClassicBranchFrames.branchHeights
  SEAClassicBranchFrames.signsHeights SEAClassicRootBoundary.rootBudget SEANativeRootCounterWork.budget
  signsReturnBudget afterRootBudget regularBudget

theorem after_optional_bounded (q : Parameters) (positive : 0<q.p) (bounded : InputBounded q)
    (raw : Environment) (valid : Within (branchHeights q false) raw) (result : Option Int)
    (rootSafe : SEAClassicRootBoundary.RootBounded q.p result) :
    Bounded (OutputsValid q.p) (fun _ => True) (afterOptionalBudget q) (afterOptionalRoot q raw result) := by
  cases result with
  | none =>
    have empty : OutputsValid q.p [] := by intro target member; cases member
    have paid := pay_bounded (OutputsValid q.p) (fun _ : Unit => True) 2 2 0 _
      (pure_bounded _ (fun _ : Unit => True) ([] : List (Target Int)) empty) (Nat.le_refl _)
    exact bounded_mono _ _ _ _ _ paid (by unfold afterOptionalBudget; omega)
  | some value =>
    exact pay_bounded _ _ 2 2 (afterRootBudget q) _
      (after_root_bounded q positive bounded raw valid value (rootSafe value rfl)) (Nat.le_refl _)

theorem call_root_bounded (q : Parameters) [Fact (Nat.Prime q.p)] (bounded : InputBounded q)
    (raw : Environment) (valid : Within (branchHeights q false) raw) (limit : Nat) (exactLimit : limit=q.p.size) :
    Bounded (OutputsValid q.p) (fun _ => True) (callRootBudget q) (callRoot q raw limit) :=
  bind_bounded _ _ _ _ _ _ _ (SEAClassicRootBoundary.root_bounded q raw valid limit exactLimit)
    (fun result rootSafe => after_optional_bounded q (Fact.out : Nat.Prime q.p).pos bounded raw valid result rootSafe)

theorem after_raw_bounded (q : Parameters) [Fact (Nat.Prime q.p)] (bounded : InputBounded q)
    (raw : Environment) (valid : Within (branchHeights q false) raw) :
    Bounded (OutputsValid q.p) (fun _ => True) (afterRawBudget q) (afterRaw q raw) :=
  bind_bounded _ _ _ _ _ _ _ (SEAClassicRootBoundary.counter_bounded q)
    (fun limit exactLimit => call_root_bounded q bounded raw valid limit exactLimit)

theorem exceptional_bounded (q : Parameters) [Fact (Nat.Prime q.p)] (bounded : InputBounded q)
    (ready : Environment) (valid : Within (readyHeights q) ready) :
    Bounded (OutputsValid q.p) (fun _ => True) (exceptionalBudget q) (exceptional q ready) := by
  exact bind_bounded _ _ _ _ _ _ _
    (branch_bounded q (Fact.out : Nat.Prime q.p).pos bounded false ready valid)
    (fun raw safe => after_raw_bounded q bounded raw safe)

def guardCost (q : Parameters) (ready : Environment) : Nat :=
  SchoofCrtStepWork.charge (ready (SEAClassicBranchLayout.djRegister q.csharp)) 0+3

def guardBudget (q : Parameters) : Nat := (q.p.size+1)^2+3

theorem guard_cost (q : Parameters) (ready : Environment) (valid : Within (readyHeights q) ready) :
    guardCost q ready ≤ guardBudget q := by
  have bits := valid (SEAClassicBranchLayout.djRegister q.csharp)
  rw [ready_dj_height] at bits
  have cost := SchoofSubtractionRowWork.charge_of_sizes
    (ready (SEAClassicBranchLayout.djRegister q.csharp)) 0 q.p.size 0 bits (by decide)
  change SchoofCrtStepWork.charge (ready (SEAClassicBranchLayout.djRegister q.csharp)) 0 ≤ (q.p.size+0+1)^2 at cost
  simp only [Nat.add_zero] at cost
  unfold guardCost guardBudget
  omega

def branchAllowance (q : Parameters) : Nat := max (regularBudget q) (exceptionalBudget q)

def compute (q : Parameters) [Fact (Nat.Prime q.p)] : Action (List (Target Int)) Unit :=
  bind (prepare q) fun ready => pay (guardCost q ready)
    (if ready (SEAClassicBranchLayout.djRegister q.csharp)=0 then exceptional q ready else regular q ready)

def budget (q : Parameters) : Nat := prepareBudget q+branchAllowance q+guardBudget q+1

theorem complete_bounded (q : Parameters) [Fact (Nat.Prime q.p)] (bounded : InputBounded q) :
    Bounded (OutputsValid q.p) (fun _ => True) (budget q) (compute q) := by
  have positive := (Fact.out : Nat.Prime q.p).pos
  have body := bind_bounded _ (OutputsValid q.p) (fun _ => True) (prepareBudget q) (branchAllowance q+guardBudget q)
    (prepare q) _ (prepare_bounded q positive bounded)
    (fun ready valid => by
      have alternatives : Bounded (OutputsValid q.p) (fun _ => True) (branchAllowance q)
          (if ready (SEAClassicBranchLayout.djRegister q.csharp)=0 then exceptional q ready else regular q ready) := by
        split
        · exact bounded_mono _ _ _ _ _ (exceptional_bounded q bounded ready valid) (Nat.le_max_right _ _)
        · exact bounded_mono _ _ _ _ _ (regular_bounded q positive bounded ready valid) (Nat.le_max_left _ _)
      exact pay_bounded _ _ _ _ _ _ alternatives (guard_cost q ready valid))
  apply bounded_mono _ _ _ _ _ body
  unfold budget
  omega

theorem common_prefix_work_retained (q : Parameters) [Fact (Nat.Prime q.p)] (state : Unit) :
    (prepare q state).cost < (compute q state).cost := bind_keeps_work _ _ state

end Cryptopals.SEAClassicControlWork
