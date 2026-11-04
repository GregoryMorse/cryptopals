import SEAElkiesScanSelection
import SEAElkiesSignedRowMeaning

set_option autoImplicit false

/-! A completed concrete array scan agrees with the entire projective
field scan at every compatible component root, over every field extension.
This includes both signs and every exceptional addition, without assuming
finite intermediate points or callback comparison laws. -/
namespace Cryptopals.SEAElkiesScanFieldMeaning

open SchoofPointRuntime SchoofPointScheduleBounds SchoofPairPowerMeaning
open SchoofFixedCanonicalArrays SEAElkiesScanProgram SEAElkiesScanControl
open SEAElkiesSignedRowMeaning (atPoint opposite)

abbrev Point := SEAElkiesScanProgram.Point

variable {K : Type*} [Field K] [DecidableEq K]

noncomputable def fieldStep (ell scalar : Nat) (frobenius current : SchoofProjective.Point K)
    (history : List Nat) : List Nat :=
  history++(if SchoofProjective.samePoint frobenius current then [scalar] else [])++
    (if SchoofProjective.samePoint frobenius (opposite current) then [ell-scalar] else [])

noncomputable def fieldScan (ell : Nat) (a : K) (frobenius seed : SchoofProjective.Point K) :
    List Nat → SchoofProjective.Point K → List Nat → List Nat
  | [],_,history => history
  | scalar::rest,current,history =>
      let saved := fieldStep ell scalar frobenius current history
      if rest.isEmpty then saved
      else fieldScan ell a frobenius seed rest (SchoofProjective.addHost a current seed) saved

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem row_result (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (ell scalar : Nat) (low : List Int) (leading : Int) (frobenius current : Point) (history result : List Nat)
    (returned : SEAElkiesSignedRowWork.reference ctx ell scalar low leading frobenius current history=.ok (some result)) :
    result=fieldStep ell scalar (atPoint hom x y frobenius) (atPoint hom x y current) history := by
  obtain ⟨plus,minus,_,hp,hn,output⟩ :=
    SEAElkiesSignedRowMeaning.reference_flags ctx hom x y root curve ell scalar low leading frobenius current history result returned
  cases plus <;> cases minus <;> simp_all [fieldStep]

theorem completed_field (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (ell : Nat) (low : List Int) (leading : Int) (input : List Int) (frobenius seed current : Point)
    (rows : List Nat) (history result : List Nat) (visits additions : Nat)
    (complete : SEAElkiesScanVisits.Completed ctx ell low leading input frobenius seed rows current history result visits additions) :
    result=fieldScan ell (polyAt p hom x input) (atPoint hom x y frobenius) (atPoint hom x y seed)
      rows (atPoint hom x y current) history := by
  induction complete with
  | done => rfl
  | last scalar current history saved row =>
      simpa only [fieldScan,List.isEmpty_nil,ite_true] using row_result ctx hom x y root curve ell scalar low leading frobenius current history saved row
  | step scalar nextScalar rest current next history saved result row advance visits additions tail ih =>
      have head := row_result ctx hom x y root curve ell scalar low leading frobenius current history saved row
      have added := SchoofPointHostWork.add_reference_field ctx input hom x y root curve current seed next advance
      change atPoint hom x y next=SchoofProjective.addHost (polyAt p hom x input) (atPoint hom x y current) (atPoint hom x y seed) at added
      rw [fieldScan]
      simp only [List.isEmpty_cons,Bool.false_eq_true,ite_false]
      rw [← head,← added]
      exact ih

theorem actual_completed_field (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (ell : Nat) (positive : 3 ≤ ell) (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (frobenius seed : Point)
    (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed)
    (state : Runtime) (valid : Valid ctx state) (result : List Nat)
    (returned : (SEAElkiesScanBudget.execute ctx ell low leading input frobenius seed state).result=.ok (some result)) :
    result=fieldScan ell (polyAt p hom x input) (atPoint hom x y frobenius) (atPoint hom x y seed)
      (indices ell) (atPoint hom x y seed) [] := by
  have erased := (SEAElkiesScanBudget.complete_checked ctx ell positive low leading input inputBound frobenius seed hf hs state valid).1
  have complete := SEAElkiesScanVisits.returned_completed ctx ell low leading input frobenius seed seed (indices ell) [] result (erased.symm.trans returned)
  exact completed_field ctx hom x y root curve ell low leading input frobenius seed seed (indices ell) [] result _ _ complete

theorem actual_selected_field (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (denote p (ctx.initial++[1])).eval₂ hom x=0) (curve : y*y=polyAt p hom x ctx.cubic)
    (ell : Nat) (positive : 3 ≤ ell) (low : List Int) (leading : Int) (input : List Int)
    (inputBound : SchoofSignedProductWork.Bounded height width input) (frobenius seed : Point)
    (hf : GoodPoint p height width frobenius) (hs : GoodPoint p height width seed)
    (state : Runtime) (valid : Valid ctx state) (value : Nat)
    (returned : (SEAElkiesScanSelection.execute ctx ell low leading input frobenius seed state).result=.ok (some value)) :
    fieldScan ell (polyAt p hom x input) (atPoint hom x y frobenius) (atPoint hom x y seed)
      (indices ell) (atPoint hom x y seed) []=[value] := by
  have complete := SEAElkiesScanSelection.actual_selected_counts ctx ell positive low leading input inputBound frobenius seed hf hs state valid value returned
  exact (completed_field ctx hom x y root curve ell low leading input frobenius seed seed (indices ell) [] [value] _ _ complete).symm

end Cryptopals.SEAElkiesScanFieldMeaning
