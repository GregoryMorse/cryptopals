import SchoofPolynomialInverseWork

set_option autoImplicit false

/-! Complete generated source inverse, including nonunit rejection and
the two evaluated final guards. Scalar inverse witnesses are computed
from the existing terminating manual algorithm, never supplied by a caller. -/
namespace Cryptopals.SchoofPolynomialInverseExecution

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients SchoofPolynomialArrayBounds
open SchoofPolynomialEuclidExecution SchoofPolynomialEuclidWork SchoofPolynomialInverseWork
open SchoofPolynomialInverseCertificate

structure Inputs (p : Nat) (modulus finalR : List Int) where
  modulusLead : Int
  modulusInverse : Int
  gcdLead : Int
  gcdInverse : Int
  decomposition : modulus.dropLast ++ [modulusLead] = modulus
  modulusFound : manualInverseInt p modulusLead = some modulusInverse
  modulusLaw : (modulusLead : ZMod p)*(modulusInverse : ZMod p)=1
  gcdFound : manualInverseInt p gcdLead = some gcdInverse
  gcdLaw : (gcdLead : ZMod p)*(gcdInverse : ZMod p)=1
  singleton : finalR=[gcdLead]

noncomputable def prepare (p : Nat) [Fact (Nat.Prime p)] (modulus finalR : List Int)
    (modulusNonempty : modulus ≠ []) (modulusCanonical : normalizeFieldArray p modulus = modulus)
    (finalCanonical : normalizeFieldArray p finalR = finalR) (singleton : finalR.length=1) : Inputs p modulus finalR :=
  let modulusLead := modulus.getLast modulusNonempty
  have modulusNonzero : (modulusLead : ZMod p) ≠ 0 := by
    have h := normalizeFieldArray_lead_nonzero p modulus (by rw [modulusCanonical]; exact modulusNonempty)
    simpa only [modulusCanonical] using h
  let modulusWitness := manualInverseInt_correct p modulusLead modulusNonzero
  let terminal := singleton_nonzero p finalR finalCanonical singleton
  let gcdLead := terminal.choose
  let gcdWitness := manualInverseInt_correct p gcdLead terminal.choose_spec.2.2
  ⟨modulusLead,modulusWitness.choose,gcdLead,gcdWitness.choose,
    List.dropLast_append_getLast modulusNonempty,modulusWitness.choose_spec.1,modulusWitness.choose_spec.2,
    gcdWitness.choose_spec.1,gcdWitness.choose_spec.2,terminal.choose_spec.1⟩

theorem final_coefficients_canonical (skip : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (oldR right oldC coefficient : List Int) (canonical : normalizeFieldArray p right = right)
    (oldCanonical : normalizeFieldArray p oldC = oldC) (coefficientCanonical : normalizeFieldArray p coefficient = coefficient) :
    let report := run skip p oldR right oldC coefficient canonical
    normalizeFieldArray p report.finalC=report.finalC ∧ normalizeFieldArray p report.discarded=report.discarded := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 => exact ⟨oldCanonical,coefficientCanonical⟩
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      exact ih coefficientCanonical (source_difference_canonical p oldC product)

variable (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (modulus value : List Int)
    (modulusCanonical : normalizeFieldArray p modulus = modulus)
    (valueCanonical : normalizeFieldArray p value = value)

noncomputable def inputs (positive : 1 < modulus.length)
    (singleton : (run skip p modulus value [] [1] valueCanonical).finalR.length=1) :
    Inputs p modulus (run skip p modulus value [] [1] valueCanonical).finalR :=
  prepare p modulus _ (by intro empty; simp only [empty,List.length_nil] at positive; omega) modulusCanonical
    (final_canonical skip p modulus value [] [1] valueCanonical modulusCanonical) singleton

noncomputable def finishing (positive : 1 < modulus.length)
    (singleton : (run skip p modulus value [] [1] valueCanonical).finalR.length=1) : SchoofPolynomialInverseWork.Report :=
  let data := inputs skip p modulus value modulusCanonical valueCanonical positive singleton
  finish skip p modulus.dropLast value (run skip p modulus value [] [1] valueCanonical).finalC
    data.modulusLead data.modulusInverse data.gcdLead data.gcdInverse data.modulusLaw

theorem finishing_checks (positive : 1 < modulus.length)
    (singleton : (run skip p modulus value [] [1] valueCanonical).finalR.length=1) :
    let report := finishing skip p modulus value modulusCanonical valueCanonical positive singleton
    report.remainder=[1] ∧ report.reconstructed=report.product := by
  let core := run skip p modulus value [] [1] valueCanonical
  let data := inputs skip p modulus value modulusCanonical valueCanonical positive singleton
  have invariant := generated_coefficient p skip modulus value valueCanonical
  change fromCoefficients (castCoefficients p modulus) ∣
    fromCoefficients (castCoefficients p core.finalR)-fromCoefficients (castCoefficients p core.finalC)*fromCoefficients (castCoefficients p value) at invariant
  rw [data.singleton] at invariant
  conv_lhs at invariant => rw [← data.decomposition]
  exact finish_checks skip p modulus.dropLast value core.finalC data.modulusLead data.modulusInverse data.gcdLead data.gcdInverse
    data.modulusLaw data.gcdLaw (by have length := List.length_dropLast (xs := modulus); omega)
    (by rw [data.decomposition]; exact modulusCanonical) invariant

theorem finishing_certificate (positive : 1 < modulus.length)
    (singleton : (run skip p modulus value [] [1] valueCanonical).finalR.length=1) :
    ∃ quotient : Polynomial (ZMod p),
      fromCoefficients (castCoefficients p value)*fromCoefficients (castCoefficients p
        (finishing skip p modulus value modulusCanonical valueCanonical positive singleton).candidate) =
        fromCoefficients (castCoefficients p modulus)*quotient+1 := by
  let core := run skip p modulus value [] [1] valueCanonical
  let data := inputs skip p modulus value modulusCanonical valueCanonical positive singleton
  have invariant := generated_coefficient p skip modulus value valueCanonical
  change fromCoefficients (castCoefficients p modulus) ∣
    fromCoefficients (castCoefficients p core.finalR)-fromCoefficients (castCoefficients p core.finalC)*fromCoefficients (castCoefficients p value) at invariant
  rw [data.singleton] at invariant
  conv_lhs at invariant => rw [← data.decomposition]
  have certificate := scaled_inverse_certificate p modulus.dropLast value core.finalC data.modulusLead data.modulusInverse
    data.gcdLead data.gcdInverse data.modulusLaw data.gcdLaw invariant
  have candidate : (finishing skip p modulus value modulusCanonical valueCanonical positive singleton).candidate =
      (sourceDivisionResult p modulus.dropLast (multiplyIntegerLoops p core.finalC [data.gcdInverse]) data.modulusLead data.modulusInverse data.modulusLaw).2 := rfl
  rw [candidate]
  simpa only [data.decomposition] using certificate

theorem finishing_cost_bound (bits : Nat) (within : p<2^bits) (positive : 1 < modulus.length)
    (singleton : (run skip p modulus value [] [1] valueCanonical).finalR.length=1) :
    (finishing skip p modulus value modulusCanonical valueCanonical positive singleton).cost ≤
      finishBudget bits (initialLimit modulus value) := by
  let core := run skip p modulus value [] [1] valueCanonical
  let data := inputs skip p modulus value modulusCanonical valueCanonical positive singleton
  have fieldPositive : 0<p := (Fact.out : Nat.Prime p).pos
  have canonical := (final_coefficients_canonical skip p modulus value [] [1] valueCanonical rfl (one_canonical p)).1
  have potential := final_potential skip p (initialLimit modulus value) modulus value [] [1] valueCanonical (initial_potential modulus value)
  obtain ⟨coefficientSize,discardedSize⟩ := potential
  simp only [List.length_nil,Nat.add_zero] at coefficientSize
  change core.finalC.length ≤ initialLimit modulus value at coefficientSize
  have gcdValid : Cell p data.gcdLead := by
    have valid := canonical_cells p fieldPositive core.finalR (final_canonical skip p modulus value [] [1] valueCanonical modulusCanonical)
    rw [data.singleton] at valid
    exact valid data.gcdLead List.mem_cons_self
  exact finish_cost_bound skip p bits (initialLimit modulus value) within modulus.dropLast value core.finalC
    data.modulusLead data.modulusInverse data.gcdLead data.gcdInverse data.modulusLaw
    (by rw [data.decomposition]; exact modulusCanonical) valueCanonical canonical
    (by rw [data.decomposition]; unfold initialLimit; omega) (by unfold initialLimit; omega) coefficientSize gcdValid
    (SchoofDivisionWrapperWork.manual_inverse_canonical p fieldPositive _ _ data.gcdFound)
    (SchoofDivisionWrapperWork.manual_inverse_canonical p fieldPositive _ _ data.modulusFound)

noncomputable def result (positive : 1 < modulus.length) : Option (List Int) :=
  let core := run skip p modulus value [] [1] valueCanonical
  if singleton : core.finalR.length=1 then
    let final := finishing skip p modulus value modulusCanonical valueCanonical positive singleton
    if final.remainder=[1] ∧ final.reconstructed=final.product then some final.candidate else none
  else none

noncomputable def cost (positive : 1 < modulus.length) : Nat :=
  let core := run skip p modulus value [] [1] valueCanonical
  if singleton : core.finalR.length=1 then
    core.cost+(finishing skip p modulus value modulusCanonical valueCanonical positive singleton).cost+3
  else core.cost+1

def budget (bits : Nat) : Nat := value.length*roundBudget bits (initialLimit modulus value)+finishBudget bits (initialLimit modulus value)+4

theorem cost_bound (bits : Nat) (within : p<2^bits) (positive : 1 < modulus.length) :
    cost skip p modulus value modulusCanonical valueCanonical positive ≤ budget modulus value bits := by
  have coreCost := initial_cost_bound skip p bits within modulus value modulusCanonical valueCanonical
  unfold cost
  dsimp only
  split
  · rename_i singleton
    have finalCost := finishing_cost_bound skip p modulus value modulusCanonical valueCanonical bits within positive singleton
    unfold budget
    omega
  · unfold budget
    omega

theorem result_isSome_iff_unit (positive : 1 < modulus.length) :
    (result skip p modulus value modulusCanonical valueCanonical positive).isSome ↔ sourceMonicGcd p value modulus=[1] := by
  have terminal := generated_terminal_iff_unit p skip modulus value modulusCanonical valueCanonical
  unfold result
  dsimp only
  split
  · rename_i singleton
    have checks := finishing_checks skip p modulus value modulusCanonical valueCanonical positive singleton
    simp [checks,terminal.mp singleton]
  · rename_i singleton
    simp [mt terminal.mpr singleton]

theorem returned_inverse (positive : 1 < modulus.length) (answer : List Int)
    (returned : result skip p modulus value modulusCanonical valueCanonical positive=some answer) :
    ∃ quotient : Polynomial (ZMod p),
      fromCoefficients (castCoefficients p value)*fromCoefficients (castCoefficients p answer) =
        fromCoefficients (castCoefficients p modulus)*quotient+1 := by
  unfold result at returned
  dsimp only at returned
  split at returned
  · rename_i singleton
    have checks := finishing_checks skip p modulus value modulusCanonical valueCanonical positive singleton
    simp only [checks.1,checks.2,and_self,↓reduceIte] at returned
    have same := Option.some.inj returned
    rw [← same]
    exact finishing_certificate skip p modulus value modulusCanonical valueCanonical positive singleton
  · cases returned

end Cryptopals.SchoofPolynomialInverseExecution
