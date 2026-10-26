import SchoofPairNormWork
import SchoofPolynomialInverseExecution
import SchoofModulusConstructionWork

set_option autoImplicit false

/-! Generated checked norm-inverse attempts, including nonunit failure.
Every successful output has derived canonical degree/height bounds; the
work bound requires no successful inverse or proposed certificate. -/
namespace Cryptopals.SchoofNormInverseWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofSignedProductWork SchoofPolynomialArrayBounds

theorem generated_return_shape (skip : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (modulus value : List Int) (modulusCanonical : normalizeFieldArray p modulus=modulus)
    (valueCanonical : normalizeFieldArray p value=value) (positive : 1<modulus.length)
    (answer : List Int)
    (returned : SchoofPolynomialInverseExecution.result skip p modulus value modulusCanonical valueCanonical positive=some answer) :
    normalizeFieldArray p answer=answer ∧ answer.length<modulus.length := by
  unfold SchoofPolynomialInverseExecution.result at returned
  dsimp only at returned
  split at returned
  · rename_i singleton
    have checks := SchoofPolynomialInverseExecution.finishing_checks skip p modulus value modulusCanonical valueCanonical positive singleton
    simp only [checks.1,checks.2,and_self,↓reduceIte] at returned
    have same := Option.some.inj returned
    rw [← same]
    let data := SchoofPolynomialInverseExecution.inputs skip p modulus value modulusCanonical valueCanonical positive singleton
    let core := SchoofPolynomialEuclidExecution.run skip p modulus value [] [1] valueCanonical
    change normalizeFieldArray p
        (sourceDivisionResult p modulus.dropLast (multiplyIntegerLoops p core.finalC [data.gcdInverse])
          data.modulusLead data.modulusInverse data.modulusLaw).2 = _ ∧
      (sourceDivisionResult p modulus.dropLast (multiplyIntegerLoops p core.finalC [data.gcdInverse])
          data.modulusLead data.modulusInverse data.modulusLaw).2.length<modulus.length
    refine ⟨sourceDivisionResult_remainder_canonical p _ _ _ _ _,?_⟩
    have short := (sourceDivisionResult_certificate p modulus.dropLast (multiplyIntegerLoops p core.finalC [data.gcdInverse])
      data.modulusLead data.modulusInverse data.modulusLaw).2
    simpa only [data.decomposition] using short
  · cases returned

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value : List Int)
    (initialValid : Canonical p initial) (positive : 0< initial.length)
    (valueCanonical : normalizeFieldArray p value=value)

noncomputable def result : Option (List Int) :=
  SchoofPolynomialInverseExecution.result (!csharp) p (initial++[1]) value
    (SchoofModulusConstructionWork.monic_array_normalized p (Fact.out : Nat.Prime p).one_lt initial initialValid)
    valueCanonical (by simp only [List.length_append,List.length_singleton]; omega)

noncomputable def cost : Nat :=
  SchoofPolynomialInverseExecution.cost (!csharp) p (initial++[1]) value
    (SchoofModulusConstructionWork.monic_array_normalized p (Fact.out : Nat.Prime p).one_lt initial initialValid)
    valueCanonical (by simp only [List.length_append,List.length_singleton]; omega)

def budget (height degree : Nat) : Nat :=
  degree*SchoofPolynomialEuclidWork.roundBudget height (degree+2)+
    SchoofPolynomialInverseWork.finishBudget height (degree+2)+4

theorem result_isSome_iff_unit :
    (result csharp p initial value initialValid positive valueCanonical).isSome ↔
      sourceMonicGcd p value (initial++[1])=[1] :=
  SchoofPolynomialInverseExecution.result_isSome_iff_unit (!csharp) p _ _ _ _ _

theorem result_none_iff :
    result csharp p initial value initialValid positive valueCanonical=none ↔
      sourceMonicGcd p value (initial++[1])≠[1] := by
  have law := result_isSome_iff_unit csharp p initial value initialValid positive valueCanonical
  constructor
  · intro empty unit
    have alive := law.mpr unit
    rw [empty] at alive
    exact Bool.noConfusion alive
  · intro notUnit
    cases found : result csharp p initial value initialValid positive valueCanonical with
    | none => rfl
    | some candidate =>
        exfalso
        apply notUnit
        apply law.mp
        rw [found]
        rfl

theorem returned_shape (answer : List Int)
    (returned : result csharp p initial value initialValid positive valueCanonical=some answer) :
    normalizeFieldArray p answer=answer ∧ answer.length≤ initial.length := by
  have shape := generated_return_shape (!csharp) p (initial++[1]) value _ valueCanonical _ answer returned
  refine ⟨shape.1,?_⟩
  have length := shape.2
  simp only [List.length_append,List.length_singleton] at length
  omega

theorem returned_bounded (height : Nat) (within : p<2^height) (answer : List Int)
    (returned : result csharp p initial value initialValid positive valueCanonical=some answer) :
    Bounded height initial.length answer := by
  have shape := returned_shape csharp p initial value initialValid positive valueCanonical answer returned
  exact canonical_bounded p height initial.length within answer
    (canonical_cells p (Fact.out : Nat.Prime p).pos answer shape.1) shape.2

theorem returned_certificate (answer : List Int)
    (returned : result csharp p initial value initialValid positive valueCanonical=some answer) :
    ∃ quotient : Polynomial (ZMod p),
      fromCoefficients (castCoefficients p value)*fromCoefficients (castCoefficients p answer)=
        fromCoefficients (castCoefficients p (initial++[1]))*quotient+1 :=
  SchoofPolynomialInverseExecution.returned_inverse (!csharp) p _ _ _ _ _ answer returned

theorem cost_bound (height : Nat) (within : p<2^height) (length : value.length≤ initial.length) :
    cost csharp p initial value initialValid positive valueCanonical≤budget height initial.length := by
  have parentCanonical := SchoofModulusConstructionWork.monic_array_normalized p (Fact.out : Nat.Prime p).one_lt initial initialValid
  have actual := SchoofPolynomialInverseExecution.cost_bound (!csharp) p (initial++[1]) value parentCanonical valueCanonical height within
    (by simp only [List.length_append,List.length_singleton]; omega)
  have limitEq : SchoofPolynomialEuclidWork.initialLimit (initial++[1]) value=initial.length+2 := by
    unfold SchoofPolynomialEuclidWork.initialLimit
    simp only [List.length_append,List.length_singleton]
    omega
  unfold SchoofPolynomialInverseExecution.budget at actual
  rw [limitEq] at actual
  have rows := Nat.mul_le_mul_right (SchoofPolynomialEuclidWork.roundBudget height (initial.length+2)) length
  unfold cost budget
  omega

end Cryptopals.SchoofNormInverseWork
