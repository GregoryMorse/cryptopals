import SEAAtkinParentGeneratedWork

set_option autoImplicit false
set_option Elab.async false

/-! Generated relation and first specialization agree across hosts and
Newton schedules on the actual eager denominator domain. Integer
generation is included even when the later all-roots boundary rejects. -/
namespace Cryptopals.SEAAtkinGenerationAgreement

open SEAEtaNewtonLayout SEAElkiesRelationInput SEAAtkinParentRelationDomain

theorem relation_ext (x y : SEAEtaGeneratorWork.Relation)
    (level : x.ell=y.ell) (s : x.s=y.s) (pole : x.poleOrder=y.poleOrder)
    (rows : x.coefficients=y.coefficients) (modulus : x.modulus=y.modulus)
    (terms : x.checkedPositiveTerms=y.checkedPositiveTerms) : x=y := by
  cases x
  cases y
  simp_all

theorem integer_rows (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (verification : Nat) (leftRoute rightRoute : Route) :
    (SEAElkiesRelationWork.relation false p ell true verification leftRoute).coefficients=
      (SEAElkiesRelationWork.relation true p ell true verification rightRoute).coefficients := by
  let nonzero : NeZero ell := ⟨by omega⟩
  change (SEAEtaNormalizeWork.compute (SEAEtaNewtonCoreResults.outputs (context false p true) leftRoute ell verification)).rows=
    (SEAEtaNormalizeWork.compute (SEAEtaNewtonCoreResults.outputs (context true p true) rightRoute ell verification)).rows
  apply congrArg (fun raw => (SEAEtaNormalizeWork.compute raw).rows)
  exact SEAEtaNewtonCoreResults.integer_host_order_agreement (context false p true) (context true p true)
    leftRoute rightRoute ell verification rfl rfl

theorem relation_agreement (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (leftRoute rightRoute : Route)
    (allowed : Allowed p ell integerRelation) :
    SEAElkiesRelationWork.relation false p ell integerRelation verification leftRoute=
      SEAElkiesRelationWork.relation true p ell integerRelation verification rightRoute := by
  have left := SEAElkiesRelationWork.metadata false p ell integerRelation verification leftRoute
  have right := SEAElkiesRelationWork.metadata true p ell integerRelation verification rightRoute
  apply relation_ext
  · exact left.1.trans right.1.symm
  · exact left.2.1.trans right.2.1.symm
  · exact left.2.2.1.trans right.2.2.1.symm
  · cases integerRelation with
    | false =>
        have strict : ell<p := allowed.resolve_left (by decide)
        exact SEAElkiesRelationWork.host_order_agreement false true p ell three strict false verification leftRoute rightRoute
    | true => exact integer_rows p ell three verification leftRoute rightRoute
  · exact left.2.2.2.1.trans right.2.2.2.1.symm
  · exact left.2.2.2.2.trans right.2.2.2.2.symm

theorem expected_agreement (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (leftRoute rightRoute : Route) (j : Int)
    (allowed : Allowed p ell integerRelation) :
    SEAElkiesGeneratedSpecializationWork.expected false p ell integerRelation verification leftRoute j=
      SEAElkiesGeneratedSpecializationWork.expected true p ell integerRelation verification rightRoute j := by
  unfold SEAElkiesGeneratedSpecializationWork.expected
  rw [relation_agreement p ell three integerRelation verification leftRoute rightRoute allowed]

theorem rejection (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (route : Route) (j : Int)
    (notAllowed : ¬Allowed p ell integerRelation) :
    (SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j).value=none := by
  cases found : (SEAElkiesGeneratedSpecializationWork.compute host p ell integerRelation verification route j).value with
  | none => rfl
  | some value => exact False.elim (notAllowed (SEAAtkinParentGeneratedWork.returned_allowed
      host p ell three integerRelation verification route j value found))

theorem generated_agreement (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3≤ell) (integerRelation : Bool) (verification : Nat) (leftRoute rightRoute : Route) (j : Int) :
    (SEAElkiesGeneratedSpecializationWork.compute false p ell integerRelation verification leftRoute j).value=
      (SEAElkiesGeneratedSpecializationWork.compute true p ell integerRelation verification rightRoute j).value := by
  by_cases allowed : Allowed p ell integerRelation
  · rw [SEAAtkinParentGeneratedWork.compute_returns false p ell three integerRelation verification leftRoute j allowed,
      SEAAtkinParentGeneratedWork.compute_returns true p ell three integerRelation verification rightRoute j allowed,
      expected_agreement p ell three integerRelation verification leftRoute rightRoute j allowed]
  · rw [rejection false p ell three integerRelation verification leftRoute j allowed,
      rejection true p ell three integerRelation verification rightRoute j allowed]

end Cryptopals.SEAAtkinGenerationAgreement
