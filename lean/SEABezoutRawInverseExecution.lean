import SEABezoutRawTerminal
import SEABezoutRawFinishWork

set_option autoImplicit false
set_option Elab.async false

/-! The generated complete inverse against the original raw monic kernel.
Both evaluated internal checks are retained. Rejection and every discarded
Euclid coefficient update are included in the original-input work bound. -/
namespace Cryptopals.SEABezoutRawInverseExecution

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofPolynomialArrayBounds SchoofPolynomialEuclidExecution SchoofPolynomialEuclidWork
open SEAKernelGcdRawFinish

variable (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low value : List Int)
    (canonical : normalizeFieldArray p value=value) (positive : 0<low.length)

noncomputable def finishing
    (singleton : (run skip p (kernel low) value [] [1] canonical).finalR.length=1) :
    SchoofPolynomialInverseWork.Report :=
  let core := run skip p (kernel low) value [] [1] canonical
  let data := SEABezoutRawTerminal.prepare skip p low value canonical positive singleton
  SchoofPolynomialInverseWork.finish skip p low value core.finalC 1 1 data.lead data.inverse (by simp)

theorem finishing_checks
    (singleton : (run skip p (kernel low) value [] [1] canonical).finalR.length=1) :
    let report := finishing skip p low value canonical positive singleton
    report.remainder=[1] ∧ report.reconstructed=report.product := by
  let core := run skip p (kernel low) value [] [1] canonical
  let data := SEABezoutRawTerminal.prepare skip p low value canonical positive singleton
  have invariant := SchoofPolynomialInverseCertificate.generated_coefficient p skip (kernel low) value canonical
  change fromCoefficients (castCoefficients p (kernel low)) ∣
    fromCoefficients (castCoefficients p core.finalR)-
      fromCoefficients (castCoefficients p core.finalC)*fromCoefficients (castCoefficients p value) at invariant
  rw [data.singleton] at invariant
  exact SEABezoutRawCertificate.finish_checks skip p low value core.finalC data.lead data.inverse data.law positive invariant

theorem finishing_certificate
    (singleton : (run skip p (kernel low) value [] [1] canonical).finalR.length=1) :
    ∃ quotient : (ZMod p)[X],
      fromCoefficients (castCoefficients p value)*fromCoefficients (castCoefficients p
        (finishing skip p low value canonical positive singleton).candidate)=
          fromCoefficients (castCoefficients p (kernel low))*quotient+1 := by
  let core := run skip p (kernel low) value [] [1] canonical
  let data := SEABezoutRawTerminal.prepare skip p low value canonical positive singleton
  have invariant := SchoofPolynomialInverseCertificate.generated_coefficient p skip (kernel low) value canonical
  change fromCoefficients (castCoefficients p (kernel low)) ∣
    fromCoefficients (castCoefficients p core.finalR)-
      fromCoefficients (castCoefficients p core.finalC)*fromCoefficients (castCoefficients p value) at invariant
  rw [data.singleton] at invariant
  exact SchoofPolynomialInverseCertificate.scaled_inverse_certificate p low value core.finalC 1 1
    data.lead data.inverse (by simp) data.law invariant

theorem finishing_cost_bound (coefficientBits : Nat)
    (bounded : SEASeriesReductionWork.Bounded (kernel low) coefficientBits)
    (singleton : (run skip p (kernel low) value [] [1] canonical).finalR.length=1) :
    (finishing skip p low value canonical positive singleton).cost ≤
      SEABezoutRawFinishWork.budget p coefficientBits (initialLimit (kernel low) value) := by
  let core := run skip p (kernel low) value [] [1] canonical
  let data := SEABezoutRawTerminal.prepare skip p low value canonical positive singleton
  have finalCanonical := SEABezoutRawEuclidWork.final_coefficient_canonical skip p (kernel low) value [] [1]
    canonical rfl (one_canonical p)
  have potential := final_potential skip p (initialLimit (kernel low) value) (kernel low) value [] [1]
    canonical (initial_potential (kernel low) value)
  obtain ⟨coefficientSize,discardedSize⟩ := potential
  simp only [List.length_nil,Nat.add_zero] at coefficientSize
  exact SEABezoutRawFinishWork.complete_cost skip p coefficientBits (initialLimit (kernel low) value)
    low value core.finalC data.lead data.inverse bounded canonical finalCanonical
    (by change (kernel low).length ≤ initialLimit (kernel low) value; unfold initialLimit; omega)
    (by unfold initialLimit; omega) coefficientSize data.leadValid data.inverseValid

noncomputable def result : Option (List Int) :=
  let core := run skip p (kernel low) value [] [1] canonical
  if singleton : core.finalR.length=1 then
    let final := finishing skip p low value canonical positive singleton
    if final.remainder=[1] ∧ final.reconstructed=final.product then some final.candidate else none
  else none

noncomputable def cost : Nat :=
  let core := run skip p (kernel low) value [] [1] canonical
  if singleton : core.finalR.length=1 then
    core.cost+(finishing skip p low value canonical positive singleton).cost+3
  else core.cost+1

def budget (p coefficientBits : Nat) (low value : List Int) : Nat :=
  SEABezoutRawEuclidWork.budget p coefficientBits (kernel low).length value.length+
    SEABezoutRawFinishWork.budget p coefficientBits (initialLimit (kernel low) value)+3

theorem complete_cost (coefficientBits : Nat) (bounded : SEASeriesReductionWork.Bounded (kernel low) coefficientBits) :
    cost skip p low value canonical positive ≤ budget p coefficientBits low value := by
  have coreCost := SEABezoutRawEuclidWork.complete_initial_cost skip p coefficientBits (kernel low) value canonical bounded
  unfold cost
  dsimp only
  split
  · rename_i singleton
    have finalCost := finishing_cost_bound skip p low value canonical positive coefficientBits bounded singleton
    unfold budget
    omega
  · unfold budget
    omega

theorem result_isSome_iff_unit :
    (result skip p low value canonical positive).isSome=true ↔ sourceMonicGcd p value (kernel low)=[1] := by
  have terminal := SEABezoutRawTerminal.generated_terminal_iff_unit skip p low value canonical
  unfold result
  dsimp only
  split
  · rename_i singleton
    have checks := finishing_checks skip p low value canonical positive singleton
    simp [checks,terminal.mp singleton]
  · rename_i singleton
    simp [mt terminal.mpr singleton]

theorem returned_certificate (answer : List Int)
    (returned : result skip p low value canonical positive=some answer) :
    ∃ quotient : (ZMod p)[X],
      fromCoefficients (castCoefficients p value)*fromCoefficients (castCoefficients p answer)=
        fromCoefficients (castCoefficients p (kernel low))*quotient+1 := by
  unfold result at returned
  dsimp only at returned
  split at returned
  · rename_i singleton
    have checks := finishing_checks skip p low value canonical positive singleton
    simp only [checks.1,checks.2,and_self,↓reduceIte] at returned
    have same := Option.some.inj returned
    rw [← same]
    exact finishing_certificate skip p low value canonical positive singleton
  · cases returned

theorem returned_shape (answer : List Int)
    (returned : result skip p low value canonical positive=some answer) :
    normalizeFieldArray p answer=answer ∧ answer.length ≤ low.length := by
  unfold result at returned
  dsimp only at returned
  split at returned
  · rename_i singleton
    have checks := finishing_checks skip p low value canonical positive singleton
    simp only [checks.1,checks.2,and_self,↓reduceIte] at returned
    have same := Option.some.inj returned
    rw [← same]
    let core := run skip p (kernel low) value [] [1] canonical
    let data := SEABezoutRawTerminal.prepare skip p low value canonical positive singleton
    change normalizeFieldArray p (sourceDivisionResult p low (multiplyIntegerLoops p core.finalC [data.inverse]) 1 1 (by simp)).2=_ ∧
      (sourceDivisionResult p low (multiplyIntegerLoops p core.finalC [data.inverse]) 1 1 (by simp)).2.length ≤ low.length
    refine ⟨sourceDivisionResult_remainder_canonical p _ _ _ _ _,?_⟩
    have short := (sourceDivisionResult_certificate p low (multiplyIntegerLoops p core.finalC [data.inverse]) 1 1 (by simp)).2
    simp only [List.length_append,List.length_singleton] at short
    omega
  · cases returned

end Cryptopals.SEABezoutRawInverseExecution
