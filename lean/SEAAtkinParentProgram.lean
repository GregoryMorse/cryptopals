import SEAAtkinParentPreludeMeaning
import SEAAtkinWholeProgram
import SEAAtkinDegreeMeaning
import SEAAtkinParentCandidateBudget

set_option autoImplicit false
set_option Elab.async false

/-! Complete Atkin source parent. None is an argument exception; some
none is an ordinary deferral to the exact controller. Every already paid
phase is retained when a later phase rejects. The first degree scan and
the independently executed whole-fiber scan are distinct computations. -/
namespace Cryptopals.SEAAtkinParentProgram

open SEAEtaNewtonLayout SchoofCrtStepWork

structure Restriction where
  ell : Nat
  order : Nat
  traces : List Nat
  deriving DecidableEq

structure Report where
  result : Option (Option Restriction)
  work : Nat

def finishCost (ell order : Nat) (values : List Nat) : Nat :=
  charge (ell : Int) 0+charge (order : Int) 0+charge (values.length : Int) 0+10

def finishBudget (ell : Nat) : Nat := 3*(2*((ell+1).size+1)+1)^2+10

attribute [local irreducible] SEAAtkinParentPreludeWork.compute SEAElkiesGeneratedSpecializationWork.compute
  SEAAtkinDegreeWork.compute SEAAtkinWholeProgram.compute SEAAtkinCandidatePublicWork.compute

noncomputable def compute (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Report :=
  let before := SEAAtkinParentPreludeWork.compute host p ell a b
  match ready : before.result with
  | none => ⟨none,before.work+1⟩
  | some none => ⟨some none,before.work+2⟩
  | some (some j) =>
      let domain := SEAAtkinParentPreludeMeaning.returned_domain host p ell a b j ready
      let prime : Fact (Nat.Prime ell) := ⟨domain.1.2.2.1⟩
      let three := domain.1.2.1
      let generated := SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j
      match made : generated.value with
      | none => ⟨some none,before.work+generated.work+3⟩
      | some value =>
          let fiber := SEAAtkinParentGeneratedWork.degreeInput host p ell integerRelation verification route j value made
          let degree := SEAAtkinDegreeWork.compute host p ell fiber (by omega)
          match degree.value with
          | none => ⟨some none,before.work+generated.work+degree.cost+4⟩
          | some order =>
              let input := SEAAtkinWholeInput.fromGenerated host p ell three integerRelation verification route j value made
              let whole := SEAAtkinWholeProgram.compute host p ell three integerRelation verification route input j
              if whole.passed then
                let candidates := SEAAtkinCandidatePublicWork.compute host ell (p : Int) order
                match candidates.values with
                | none => ⟨none,before.work+generated.work+degree.cost+whole.work+candidates.work+6⟩
                | some values =>
                    ⟨if values=[] then some none else some (some ⟨ell,order,values⟩),
                      before.work+generated.work+degree.cost+whole.work+candidates.work+finishCost ell order values+8⟩
              else ⟨some none,before.work+generated.work+degree.cost+whole.work+5⟩

def budget (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (integerRelation : Bool) (verification : Nat) (route : Route) : Nat :=
  SEAAtkinParentPreludeWork.budget p ell a b+
  SEAElkiesGeneratedSpecializationWork.budget host p ell integerRelation verification route p.size+
  SEAAtkinDegreeWork.budget host p ell (ell+2)+SEAAtkinWholeProgram.budget host p ell integerRelation verification p.size+
  SEAAtkinCandidatePublicWork.budget ell (p : Int) (ell+1)+finishBudget ell+12

theorem finish_cost (ell order : Nat) (values : List Nat) (orderBound : order≤ell+1) (count : values.length≤ell) :
    finishCost ell order values≤finishBudget ell := by
  let h := (ell+1).size+1
  have level : (ell : Int).natAbs.size≤h := by
    simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size (by omega : ell≤ell+1)).trans (by unfold h; omega)
  have degree : (order : Int).natAbs.size≤h := by
    simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size orderBound).trans (by unfold h; omega)
  have length : (values.length : Int).natAbs.size≤h := by
    simp only [Int.natAbs_natCast]
    exact (Nat.size_le_size (by omega : values.length≤ell+1)).trans (by unfold h; omega)
  have first := charge_bound (ell : Int) 0 h level (by simp)
  have second := charge_bound (order : Int) 0 h degree (by simp)
  have third := charge_bound (values.length : Int) 0 h length (by simp)
  unfold finishCost finishBudget
  change _≤3*(2*h+1)^2+10
  omega

end Cryptopals.SEAAtkinParentProgram
