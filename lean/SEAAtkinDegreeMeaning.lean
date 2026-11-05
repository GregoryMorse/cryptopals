import SEAAtkinDegreeWork
import SEAAtkinDegreeOrdersMeaning
import SEAAtkinDegreePreludeMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Full guarded source refinement, including None, plus actual
Frobenius-orbit meaning for every returned degree. Correctness is not
inferred from a successful cost transcript or a supplied factorization. -/
namespace Cryptopals.SEAAtkinDegreeMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SEAAtkinDegreeInput

attribute [local irreducible] SEAAtkinDegreeOrdersWork.scan SEAAtkinDegreePreludeWork.compute SEAAtkinDegreeSquarefreeWork.compute

theorem erases (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (level : 1≤ell) :
    (SEAAtkinDegreeWork.compute host p ell input level).value=SEAAtkinDegreeController.sourceDegreeModel p ell input.cells := by
  classical
  rw [SEAAtkinDegreeWork.compute]
  split
  · rename_i shape
    have rawShape : input.cells.length=ell+2 ∧ input.cells.getLast?=some 1 := shape
    have square := SEAAtkinDegreeSquarefreeWork.passed_iff host p ell input shape
    dsimp only
    split
    · rename_i squarePassed
      have prelude := SEAAtkinDegreePreludeMeaning.passed_iff host p ell input level shape
      split
      · rename_i initialPassed
        have source := SEAAtkinDegreeOrdersMeaning.correct host p ell input level shape (SEAAtkinDegreeWork.orders ell)
          (SEAAtkinDegreePreludeWork.compute host p ell input level shape).state
          (fun order member => (SEAAtkinDegreeWork.orders_domain ell order member).1)
          (SEAAtkinDegreePreludeMeaning.correct host p ell input level shape)
        change (SEAAtkinDegreeOrdersWork.scan host p ell input level shape (SEAAtkinDegreeWork.orders ell)
          (SEAAtkinDegreePreludeWork.compute host p ell input level shape).state).value=_
        rw [source.2]
        simp only [SEAAtkinDegreeController.sourceDegreeModel,SEAAtkinDegreeController.degreeModel,
          ite_eq_left rawShape,ite_eq_left (square.mp squarePassed),ite_eq_left (prelude.mp initialPassed)]
        rfl
      · rename_i initialFailed
        have failed := fun passed => initialFailed (prelude.mpr passed)
        simp only [SEAAtkinDegreeController.sourceDegreeModel,SEAAtkinDegreeController.degreeModel,
          ite_eq_left rawShape,ite_eq_left (square.mp squarePassed),ite_eq_right failed]
    · rename_i squareFailed
      have failed := fun passed => squareFailed (square.mpr passed)
      simp only [SEAAtkinDegreeController.sourceDegreeModel,SEAAtkinDegreeController.degreeModel,
        ite_eq_left rawShape,ite_eq_right failed]
  · rename_i badShape
    have rawBadShape : ¬(input.cells.length=ell+2 ∧ input.cells.getLast?=some 1) := badShape
    simp only [SEAAtkinDegreeController.sourceDegreeModel,SEAAtkinDegreeController.degreeModel,ite_eq_right rawBadShape]

theorem host_agreement (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (level : 1≤ell) :
    (SEAAtkinDegreeWork.compute false p ell input level).value=(SEAAtkinDegreeWork.compute true p ell input level).value := by
  rw [erases,erases]

theorem accepted_conditions (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (level : 1≤ell)
    (order : Nat) (accepted : (SEAAtkinDegreeWork.compute host p ell input level).value=some order) :
    Shape p ell input ∧
      (sourceMonicGcd p input.cells (SchoofIntegerCertificate.integerDerivative p input.cells)).length=1 ∧
        1<order ∧ (ell+1)%order=0 ∧ SEAAtkinSourceCache.sourcePower p input.cells.dropLast order=[0,1] ∧
          (∀ q : Nat,Nat.Prime q→q∣order→
            (sourceMonicGcd p input.cells (sourceIntegerAdd p (SEAAtkinSourceCache.sourcePower p input.cells.dropLast (order/q))
              (sourceIntegerNeg p [0,1]))).length=1) := by
  rw [erases] at accepted
  have checked := SEAAtkinDegreeController.source_degree_some p ell input.cells order accepted
  exact ⟨⟨checked.1,checked.2.1⟩,checked.2.2⟩

theorem accepted_root_orbit (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (level : 1≤ell)
    (order : Nat) (accepted : (SEAAtkinDegreeWork.compute host p ell input level).value=some order)
    (K : Type*) [Field K] [Algebra (ZMod p) K] (root : K)
    (rootOfFiber : aeval root (fromCoefficients (castCoefficients p input.cells))=0) :
    Function.minimalPeriod (fun value : K => value^Nat.card (ZMod p)) root=order := by
  rw [erases] at accepted
  exact SEAAtkinDegreeController.source_degree_return_root_orbit p ell input.cells order accepted K root rootOfFiber

theorem accepted_separable (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (level : 1≤ell)
    (order : Nat) (accepted : (SEAAtkinDegreeWork.compute host p ell input level).value=some order) :
    (fromCoefficients (castCoefficients p input.cells)).Separable := by
  have checked := (accepted_conditions host p ell input level order accepted).2.1
  have unit := (SEAAtkinGcdCheck.source_gcd_length_one_iff_coprime p input.cells (SchoofIntegerCertificate.integerDerivative p input.cells)).mp checked
  rw [SchoofIntegerCertificate.integerDerivative_correct] at unit
  exact SEAAtkinGcdCheck.separable_of_unit_gcd _ unit

end Cryptopals.SEAAtkinDegreeMeaning
