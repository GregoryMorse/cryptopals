import SEAElkiesRelationWork
import SEARegularTargetWork
import SEAVeluTargetNormalize

set_option autoImplicit false
set_option Elab.async false

/-! The actual regular signed target with a cached generated relation.
The certificate records equality to the executed generator's deterministic
view; generation is not re-executed or charged per root. Every proposal
rejection retains its scalar/jet work. All budgets use original parameters. -/
namespace Cryptopals.SEAElkiesRegularProposalWork

open SEAEtaNewtonLayout SchoofCrtStepWork

structure Input (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) where
  relation : SEAEtaGeneratorWork.Relation
  actual : relation=SEAElkiesRelationWork.relation csharp p ell integerRelation verification route

def coefficientBits (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool) (verification : Nat) : Nat :=
  SEAElkiesRelationWork.coefficientBits csharp p ell integerRelation verification

def width (ell : Nat) : Nat := SEAElkiesRelationWork.width ell

theorem input_bounds (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) :
    SEAElkiesPartialLayout.InputBounded input.relation.coefficients (width ell) (coefficientBits csharp p ell integerRelation verification) := by
  rw [input.actual]
  exact SEAElkiesRelationWork.coefficient_bounds csharp p ell three strict integerRelation verification route

theorem input_rows (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) : input.relation.coefficients.length=ell+2 := by
  rw [input.actual]
  exact SEAElkiesRelationWork.row_count csharp p ell three strict integerRelation verification route

theorem input_metadata (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) :
    input.relation.ell=ell ∧ input.relation.s=SEAEtaParameters.sourceS ell := by
  rw [input.actual]
  have metadata := SEAElkiesRelationWork.metadata csharp p ell integerRelation verification route
  exact ⟨metadata.1,metadata.2.1⟩

abbrev Target (p : Nat) := SEARegularTargetProgram.Target (SEARegularScalarInstance.Scalar p)

def triple (p : Nat) (target : Target p) : Int×Int×Int := (target.a.val,target.b.val,target.sum.val)

def copiedWork (p : Nat) (target : Target p) : Nat :=
  charge target.a.val 0+charge target.b.val 0+charge target.sum.val 0+8

def copyBudget (p : Nat) : Nat := 3*(2*p.size+1)^2+8

def initialState : SEARegularScalarInstance.State := ⟨(),True.intro⟩

structure Report where
  value : Option (Int×Int×Int)
  work : Nat

def run (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) (a b g : Int) :=
  SEARegularTargetWork.compute csharp p (Fact.out : Nat.Prime p).pos _ _ input.relation.coefficients
    (input_bounds csharp p ell three strict integerRelation verification route input)
    input.relation.ell input.relation.s a b g initialState

def compute (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) (a b g : Int) : Report :=
  let done := run csharp p ell three strict integerRelation verification route input a b g
  match done.value with
  | none => ⟨none,done.cost+2⟩
  | some target => ⟨some (triple p target),done.cost+copiedWork p target+2⟩

def bodyBudget (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (a b : Int) (gBits : Nat) : Nat :=
  let bits := coefficientBits csharp p ell integerRelation verification
  SEARegularScalarInstance.inputBudget csharp p a+SEARegularScalarInstance.inputBudget csharp p b+
    (SEAFieldScalarWork.normalizeBudget p gBits+(if csharp then 1 else 0))+
    SEARegularTargetWork.prepareBudget p bits (ell+2) (width ell) ell (SEAEtaParameters.sourceS ell)+
    SEARegularTargetWork.fourthBudget p bits (ell+2) (width ell) ell (SEAEtaParameters.sourceS ell)+
    SEARegularTargetWork.finishBudget p bits (ell+2) (width ell) ell (SEAEtaParameters.sourceS ell)+6

def budget (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (a b : Int) (gBits : Nat) : Nat :=
  bodyBudget csharp p ell integerRelation verification a b gBits+copyBudget p+2

theorem copy_cost (p : Nat) (target : Target p) : copiedWork p target≤copyBudget p := by
  have a := charge_bound target.a.val 0 p.size (SEAFieldTangentWork.canonical_bits p _ target.a.property) (by simp)
  have b := charge_bound target.b.val 0 p.size (SEAFieldTangentWork.canonical_bits p _ target.b.property) (by simp)
  have s := charge_bound target.sum.val 0 p.size (SEAFieldTangentWork.canonical_bits p _ target.sum.property) (by simp)
  unfold copiedWork copyBudget
  omega

attribute [local irreducible] SEARegularTargetWork.compute

theorem run_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) (a b g : Int) (gBits : Nat)
    (gBound : g.natAbs.size≤gBits) :
    (run csharp p ell three strict integerRelation verification route input a b g).cost≤
      bodyBudget csharp p ell integerRelation verification a b gBits := by
  have cost := (SEARegularTargetWork.complete_bounded csharp p (Fact.out : Nat.Prime p).pos _ _ input.relation.coefficients
    (input_bounds csharp p ell three strict integerRelation verification route input)
    input.relation.ell input.relation.s a b g).1 initialState True.intro
  have rows := input_rows csharp p ell three strict integerRelation verification route input
  have metadata := input_metadata csharp p ell integerRelation verification route input
  have normalized := SEAFieldScalarWork.normalize_budget_mono p g.natAbs.size gBits gBound
  have envelope : SEARegularTargetWork.budget csharp p (coefficientBits csharp p ell integerRelation verification)
      input.relation.coefficients.length (width ell) input.relation.ell input.relation.s a b g≤
      bodyBudget csharp p ell integerRelation verification a b gBits := by
    unfold SEARegularTargetWork.budget bodyBudget
    dsimp only
    rw [rows,metadata.1,metadata.2]
    unfold SEARegularScalarInstance.inputBudget
    omega
  exact cost.trans envelope

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) (a b g : Int) (gBits : Nat)
    (gBound : g.natAbs.size≤gBits) :
    (compute csharp p ell three strict integerRelation verification route input a b g).work≤
      budget csharp p ell integerRelation verification a b gBits := by
  have cost := run_cost csharp p ell three strict integerRelation verification route input a b g gBits gBound
  unfold compute
  dsimp only
  cases (run csharp p ell three strict integerRelation verification route input a b g).value with
  | none => dsimp only; unfold budget; omega
  | some target =>
      have copied := copy_cost p target
      dsimp only
      unfold budget
      omega

theorem returned_witness (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) (a b g : Int) (value : Int×Int×Int)
    (returned : (compute csharp p ell three strict integerRelation verification route input a b g).value=some value) :
    ∃ target,(run csharp p ell three strict integerRelation verification route input a b g).value=some target ∧ value=triple p target := by
  unfold compute at returned
  dsimp only at returned
  cases found : (run csharp p ell three strict integerRelation verification route input a b g).value with
  | none => rw [found] at returned; cases returned
  | some target =>
      rw [found] at returned
      exact ⟨target,rfl,(Option.some.inj returned).symm⟩

theorem returned_canonical (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (strict : ell<p) (integerRelation : Bool) (verification : Nat) (route : Route)
    (input : Input csharp p ell integerRelation verification route) (a b g : Int) (value : Int×Int×Int)
    (returned : (compute csharp p ell three strict integerRelation verification route input a b g).value=some value) :
    SEAVeluPreparedWork.Canonical p value := by
  obtain ⟨target,_,actual⟩ := returned_witness csharp p ell three strict integerRelation verification route input a b g value returned
  rw [actual]
  exact ⟨target.a.property,target.b.property,target.sum.property⟩

end Cryptopals.SEAElkiesRegularProposalWork
