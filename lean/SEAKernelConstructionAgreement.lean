import SEAKernelConstructionHost

set_option autoImplicit false
set_option Elab.async false

/-! Canonical representatives upgrade the common geometric-array meaning
to literal integer-list agreement. Either language's failure occurs at
the same mathematical boundary; their work policies may still differ. -/
namespace Cryptopals.SEAKernelConstructionAgreement

open SEAKernelConstructionPrograms SEAKernelConstructionHost SEAKernelConstructionCompletion

attribute [local irreducible] compute

theorem returned_arrays_equal (leftHost rightHost : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (a b targetA targetB coordinateSum : Int) (left right : List Int)
    (first : (compute leftHost p ell a b targetA targetB coordinateSum).value=some left)
    (second : (compute rightHost p ell a b targetA targetB coordinateSum).value=some right) : left=right := by
  have leftGood := returned_answer leftHost p ell a b targetA targetB coordinateSum left first
  have rightGood := returned_answer rightHost p ell a b targetA targetB coordinateSum right second
  have polynomials := (returned_polynomial leftHost p ell field a b targetA targetB coordinateSum left first).trans
    (returned_polynomial rightHost p ell field a b targetA targetB coordinateSum right second).symm
  have sameLength : left.length=right.length := leftGood.1.trans rightGood.1.symm
  apply List.ext_getElem
  · exact sameLength
  · intro i leftWithin rightWithin
    have same := congrArg (fun f : Polynomial (ZMod p) => f.coeff i) polynomials
    simp only [polynomial_coefficient,List.getD_eq_getElem left 0 leftWithin,List.getD_eq_getElem right 0 rightWithin] at same
    exact SEAElkiesPartialWork.canonical_int_eq p _ _
      (leftGood.2 _ (List.getElem_mem leftWithin)) (rightGood.2 _ (List.getElem_mem rightWithin)) same

theorem accepted_other_host (leftHost rightHost : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (a b targetA targetB coordinateSum : Int) (answer : List Int)
    (returned : (compute leftHost p ell a b targetA targetB coordinateSum).value=some answer) :
    ∃ other, (compute rightHost p ell a b targetA targetB coordinateSum).value=some other := by
  have done := returned_body leftHost p ell a b targetA targetB coordinateSum answer returned
  have conditions := (SEAKernelHeaderWork.accepted_iff leftHost p ell).mp done.1
  have odd : ell%2=1 := Nat.odd_iff.mp (conditions.2.2.1.odd_of_ne_two (by omega))
  exact (return_iff_characteristic rightHost p ell field conditions.2.1 conditions.2.2.1 odd a b targetA targetB coordinateSum).mpr
    ((return_iff_characteristic leftHost p ell field conditions.2.1 conditions.2.2.1 odd a b targetA targetB coordinateSum).mp ⟨answer,returned⟩)

theorem host_value_agreement (p ell : Nat) [Fact (Nat.Prime p)] (field : 3<p)
    (a b targetA targetB coordinateSum : Int) :
    (compute false p ell a b targetA targetB coordinateSum).value=
      (compute true p ell a b targetA targetB coordinateSum).value := by
  cases first : (compute false p ell a b targetA targetB coordinateSum).value with
  | none =>
    cases second : (compute true p ell a b targetA targetB coordinateSum).value with
    | none => rfl
    | some answer =>
      obtain ⟨other,found⟩ := accepted_other_host true false p ell field a b targetA targetB coordinateSum answer second
      rw [first] at found
      contradiction
  | some left =>
    obtain ⟨right,second⟩ := accepted_other_host false true p ell field a b targetA targetB coordinateSum left first
    rw [second,returned_arrays_equal false true p ell field a b targetA targetB coordinateSum left right first second]

end Cryptopals.SEAKernelConstructionAgreement
