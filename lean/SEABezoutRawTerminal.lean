import SEABezoutRawCertificate
import SEABezoutRawEuclidWork

set_option autoImplicit false
set_option Elab.async false

/-! The raw monic terminal guard. Noncanonical original coefficients do
not alter unit status or degree. A successful positive-degree inverse
cannot have entered Euclid with an empty right input; the reached final
remainder is consequently canonical. Scalar witnesses are computed from
the terminating manual inverse, never supplied as a successful transcript. -/
namespace Cryptopals.SEABezoutRawTerminal

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofPolynomialEuclidExecution SEAKernelGcdRawFinish

theorem raw_unit_iff_singleton (p : Nat) [Fact (Nat.Prime p)] (low : List Int) :
    IsUnit (fromCoefficients (castCoefficients p (kernel low))) ↔ (kernel low).length=1 := by
  rw [← normalizeFieldArray_polynomial p (kernel low),normalize_kernel p (Fact.out : Nat.Prime p).one_lt]
  rw [SchoofPolynomialInverseCertificate.unit_iff_singleton p _
    (canonical_normalized p (Fact.out : Nat.Prime p).one_lt low),canonical_length]
  simp only [kernel,List.length_append,List.length_singleton]

theorem generated_terminal_iff_unit (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low value : List Int)
    (canonical : normalizeFieldArray p value=value) :
    (run skip p (kernel low) value [] [1] canonical).finalR.length=1 ↔
      sourceMonicGcd p value (kernel low)=[1] := by
  have finalUnit : IsUnit (fromCoefficients (castCoefficients p
      (run skip p (kernel low) value [] [1] canonical).finalR)) ↔
        (run skip p (kernel low) value [] [1] canonical).finalR.length=1 := by
    by_cases empty : value=[]
    · subst value
      simpa only [run,↓reduceDIte] using raw_unit_iff_singleton p low
    · exact SchoofPolynomialInverseCertificate.unit_iff_singleton p _
        (SEAKernelGcdLoopWork.final_canonical_nonempty skip p (kernel low) value [] [1] canonical empty)
  rw [← finalUnit,← gcd_correct skip p (kernel low) value [] [1] canonical]
  have symmetric : IsUnit (EuclideanDomain.gcd (fromCoefficients (castCoefficients p value))
      (fromCoefficients (castCoefficients p (kernel low)))) ↔
        IsUnit (EuclideanDomain.gcd (fromCoefficients (castCoefficients p (kernel low)))
          (fromCoefficients (castCoefficients p value))) := by
    constructor <;> intro unit <;> exact EuclideanDomain.gcd_isUnit_iff.mpr (EuclideanDomain.gcd_isUnit_iff.mp unit).symm
  exact symmetric.trans (sourceMonicGcd_eq_one_iff_gcd_isUnit p value (kernel low)).symm

theorem singleton_final_canonical (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low value : List Int)
    (canonical : normalizeFieldArray p value=value) (positive : 0<low.length)
    (singleton : (run skip p (kernel low) value [] [1] canonical).finalR.length=1) :
    normalizeFieldArray p (run skip p (kernel low) value [] [1] canonical).finalR=
      (run skip p (kernel low) value [] [1] canonical).finalR := by
  have nonempty : value≠[] := by
    intro empty
    subst value
    simp only [run,↓reduceDIte,kernel,List.length_append,List.length_singleton] at singleton
    omega
  exact SEAKernelGcdLoopWork.final_canonical_nonempty skip p (kernel low) value [] [1] canonical nonempty

structure Inputs (p : Nat) (finalR : List Int) where
  lead : Int
  inverse : Int
  found : manualInverseInt p lead=some inverse
  law : (lead : ZMod p)*(inverse : ZMod p)=1
  singleton : finalR=[lead]
  leadValid : Cell p lead
  inverseValid : Cell p inverse

noncomputable def prepare (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low value : List Int)
    (canonical : normalizeFieldArray p value=value) (positive : 0<low.length)
    (singleton : (run skip p (kernel low) value [] [1] canonical).finalR.length=1) :
    Inputs p (run skip p (kernel low) value [] [1] canonical).finalR :=
  let finalCanonical := singleton_final_canonical skip p low value canonical positive singleton
  let terminal := SchoofPolynomialInverseCertificate.singleton_nonzero p _ finalCanonical singleton
  let witness := manualInverseInt_correct p terminal.choose terminal.choose_spec.2.2
  ⟨terminal.choose,witness.choose,witness.choose_spec.1,witness.choose_spec.2,terminal.choose_spec.1,
    terminal.choose_spec.2.1,SchoofDivisionWrapperWork.manual_inverse_canonical p (Fact.out : Nat.Prime p).pos
      _ _ witness.choose_spec.1⟩

theorem modulus_manual_route (p : Nat) [Fact (Nat.Prime p)] (low : List Int) :
    manualInverseInt p 1=some 1 ∧ (kernel low).getLast (by simp [kernel])=1 := by
  exact ⟨manual_inverse_one p,by simp [kernel]⟩

end Cryptopals.SEABezoutRawTerminal
