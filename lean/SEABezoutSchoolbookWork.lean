import SchoofCoefficientBitBudget
import SchoofSignedProductWork
import SEABezoutRawCertificate

set_option autoImplicit false
set_option Elab.async false

/-! Independent external schoolbook work. Neither execution is replaced
by the inverse routine's internal fast multiplication checks. The original
signed modulus and every raw convolution cell retain derived bit bounds. -/
namespace Cryptopals.SEABezoutSchoolbookWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofSignedProductWork

def cost (skip : Bool) (p : Nat) (left right : List Int) : Nat :=
  SchoofSchoolbookWork.normalizedCost skip p left right+
    (SchoofTrimWork.run (reduceIntegerCoefficients p (SchoofSchoolbookBounds.convolution left right))).checks

def budget (p height width : Nat) : Nat :=
  SchoofCoefficientBitBudget.budget width width height height p.size+2*width+1

theorem complete_cost (skip : Bool) (p height width : Nat) (left right : List Int)
    (leftBound : Bounded height width left) (rightBound : Bounded height width right) :
    cost skip p left right ≤ budget p height width := by
  have actual := SchoofCoefficientBitBudget.complete_schoolbook_budget skip p left right height height
    (fun cell member => Nat.size_le.mp (leftBound.2 cell member))
    (fun cell member => Nat.size_le.mp (rightBound.2 cell member))
  have leftSize := Nat.size_le_size leftBound.1
  have rightSize := Nat.size_le_size rightBound.1
  have coefficientBits : SchoofCoefficientBitBudget.coefficientBits left.length right.length height height ≤
      SchoofCoefficientBitBudget.coefficientBits width width height height := by
    unfold SchoofCoefficientBitBudget.coefficientBits
    omega
  have bound : SchoofCoefficientBitBudget.budget left.length right.length height height p.size ≤
      SchoofCoefficientBitBudget.budget width width height height p.size := by
    unfold SchoofCoefficientBitBudget.budget
    dsimp only
    gcongr
    all_goals first | exact leftBound.1 | exact rightBound.1
  have normalized := actual.trans bound
  have trimmed := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p (SchoofSchoolbookBounds.convolution left right))
  rw [show (reduceIntegerCoefficients p (SchoofSchoolbookBounds.convolution left right)).length=
      (SchoofSchoolbookBounds.convolution left right).length by simp only [reduceIntegerCoefficients,List.length_map]] at trimmed
  have length : (SchoofSchoolbookBounds.convolution left right).length ≤ left.length+right.length := by
    rw [SchoofSchoolbookBounds.convolution_length]
    split_ifs <;> omega
  have leftLength := leftBound.1
  have rightLength := rightBound.1
  unfold cost budget
  omega

theorem product_comm (p : Nat) [Fact (Nat.Prime p)] (left right : List Int) :
    multiplyIntegerLoops p left right=multiplyIntegerLoops p right left := by
  have polynomial : fromCoefficients (castCoefficients p (multiplyIntegerLoops p left right))=
      fromCoefficients (castCoefficients p (multiplyIntegerLoops p right left)) := by
    rw [multiplyIntegerLoops_correct,multiplyIntegerLoops_correct]
    exact mul_comm _ _
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  simpa only [normalizeFieldArray_multiplyIntegerLoops] using arrays

theorem external_checks (p : Nat) [Fact (Nat.Prime p)] (low value inverse : List Int) (positive : 0<low.length)
    (certificate : ∃ quotient : (ZMod p)[X],
      fromCoefficients (castCoefficients p value)*fromCoefficients (castCoefficients p inverse)=
        fromCoefficients (castCoefficients p (SEAKernelGcdRawFinish.kernel low))*quotient+1) :
    let product := multiplyIntegerLoops p value inverse
    let division := sourceDivisionResult p low product 1 1 (by simp)
    division.2=[1] ∧ sourceIntegerAdd p
      (multiplyIntegerLoops p (SEAKernelGcdRawFinish.kernel low) division.1) [1]=product := by
  have first := SEABezoutRawCertificate.remainder_one p low value inverse positive certificate
  have second := SchoofPolynomialInverseCertificate.reconstruction_literal p low (multiplyIntegerLoops p value inverse) 1 1 (by simp)
    (SchoofPolynomialArrayBounds.product_canonical p value inverse)
  dsimp only at second ⊢
  rw [first] at second
  refine ⟨first,?_⟩
  rw [product_comm p (SEAKernelGcdRawFinish.kernel low)]
  exact second

theorem both_host_products (p : Nat) (left right : List Int) :
    multiplyIntegerLoopsSkip p left right=multiplyIntegerLoops p left right :=
  multiplyIntegerLoopsSkip_eq p left right

end Cryptopals.SEABezoutSchoolbookWork
