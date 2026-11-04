import SEAKernelConstructionPrograms
import SEAFieldKernelPrefix59

set_option autoImplicit false
set_option Elab.async false

/-! The complete retained-power/extraction suffix accepts its derived
exponential input, and returns the required field kernel. No residual-zero
or monic-check success is supplied as a premise. -/
namespace Cryptopals.SEAKernelConstructionMeaning

open SEAKernelConstructionPrograms SEAElkiesKernelSeriesExtraction

def coefficients (p : Nat) (values : List Int) : Nat → ZMod p := fun i => (values.getD i 0 : ZMod p)

attribute [local irreducible] SEAKernelPowerPrograms.run SEAKernelExtractionPrograms.run
attribute [local irreducible] SEAKernelExtractionChecks.compute SEAKernelSeriesCompose.compute
attribute [local irreducible] SEAKernelCoefficientInputs.compute

theorem power_table (csharp : Bool) (p d : Nat) [Fact (Nat.Prime p)] (source : List Int) :
    SEAKernelExtractionMeaning.PowersRefine p d (wpUnit (coefficients p source))
      (SEAKernelPowerPrograms.run csharp p d (SEAKernelPowerBuffers.unit source) d).state.retained := by
  intro index retained n within
  exact SEAKernelPowerMeaning.unit_retained_field csharp p d source d index retained n (by omega)

theorem after_series_returns (csharp : Bool) (p d : Nat) [Fact (Nat.Prime p)]
    (source : List Int) (logarithm : Nat → ZMod p) (series : SEAKernelSeriesCompose.Frame)
    (valid : SEAKernelSeriesPrograms.Canonical p series.exponential)
    (meaning : ∀ i, i ≤ d → (series.exponential i : ZMod p)=expStream logarithm i) :
    ∃ answer, (afterSeries csharp p d source series).value=some answer := by
  let powers := SEAKernelPowerPrograms.run csharp p d (SEAKernelPowerBuffers.unit source) d
  let eliminated := SEAKernelExtractionPrograms.run csharp p d powers.state.retained series.exponential (d+1)
  have table := power_table csharp p d source
  have zero := SEAKernelExtractionChecks.complete_residual_zero csharp p d
    (wpUnit (coefficients p source)) (expStream logarithm) (by rfl) powers.state.retained table
    series.exponential valid meaning
  have monic := SEAKernelExtractionChecks.complete_monic csharp p d (coefficients p source) logarithm
    powers.state.retained table series.exponential valid meaning
  exact ⟨SEAKernelExtractionChecks.values d eliminated.state.kernel,
    SEAKernelExtractionChecks.returns_of_checks csharp d eliminated.state zero monic⟩

theorem after_series_coefficient (csharp : Bool) (p d : Nat) [Fact (Nat.Prime p)]
    (source : List Int) (logarithm : Nat → ZMod p) (series : SEAKernelSeriesCompose.Frame)
    (meaning : ∀ i, i ≤ d → (series.exponential i : ZMod p)=expStream logarithm i)
    (answer : List Int) (returned : (afterSeries csharp p d source series).value=some answer)
    (k : Nat) (within : k ≤ d) :
    (answer.getD k 0 : ZMod p)=kernelCoefficient (coefficients p source) logarithm d k := by
  let powers := SEAKernelPowerPrograms.run csharp p d (SEAKernelPowerBuffers.unit source) d
  let eliminated := SEAKernelExtractionPrograms.run csharp p d powers.state.retained series.exponential (d+1)
  have same := SEAKernelExtractionChecks.returned_value csharp d eliminated.state answer returned
  rw [same,SEAKernelExtractionChecks.values,SEACoefficientDirectStructure.values_coefficient d _ k within]
  exact SEAKernelExtractionMeaning.complete_series_kernel csharp p d (coefficients p source) logarithm
    powers.state.retained (power_table csharp p d source) series.exponential meaning k within

theorem after_coefficients_returns (csharp : Bool) (p ell d : Nat) [Fact (Nat.Prime p)]
    (field : 3<p) (positive : 1 ≤ d) (level : d ≤ ell) (bound : 2*d<p) (coordinateSum : Int)
    (source target : List Int) (sourceValid : SEAKernelCoefficientInputs.Valid p d source)
    (targetValid : SEAKernelCoefficientInputs.Valid p d target) :
    ∃ answer, (afterCoefficients csharp p ell d coordinateSum source target).value=some answer := by
  obtain ⟨series,returned⟩ := (SEAKernelSeriesCompose.return_iff_characteristic csharp csharp p ell d (by omega)
    coordinateSum (fun i => source.getD i 0) (fun i => target.getD i 0)).mpr bound
  have seriesValid := (SEAKernelSeriesCompose.complete_bounded csharp csharp p coordinateSum.natAbs.size ell d
    level coordinateSum (Nat.le_refl _) _ _
    (SEAKernelNormalizeWork.canonical_getD p (Fact.out : Nat.Prime p).pos source sourceValid.2)
    (SEAKernelNormalizeWork.canonical_getD p (Fact.out : Nat.Prime p).pos target targetValid.2)).2 series returned
  obtain ⟨answer,last⟩ := after_series_returns csharp p d source
    (elkiesLogarithm ell (coordinateSum : ZMod p) (coefficients p source) (coefficients p target)) series seriesValid.2
    (SEAKernelSeriesCompose.returned_exponential csharp csharp p ell d positive coordinateSum _ _ series returned)
  refine ⟨answer,?_⟩
  rw [afterCoefficients,SEAWorkResult.bind_success _ _ series returned]
  exact last

theorem after_coefficients_witness (csharp : Bool) (p ell d : Nat) (coordinateSum : Int)
    (source target answer : List Int)
    (returned : (afterCoefficients csharp p ell d coordinateSum source target).value=some answer) :
    ∃ series, (SEAKernelSeriesCompose.compute csharp csharp p ell d coordinateSum
      (fun i => source.getD i 0) (fun i => target.getD i 0)).value=some series ∧
      (afterSeries csharp p d source series).value=some answer :=
  SEAWorkResult.returned_bind _ _ answer returned

theorem after_coefficients_coefficient (csharp : Bool) (p ell d : Nat) [Fact (Nat.Prime p)]
    (positive : 1 ≤ d) (coordinateSum : Int) (source target answer : List Int)
    (returned : (afterCoefficients csharp p ell d coordinateSum source target).value=some answer)
    (k : Nat) (within : k ≤ d) :
    (answer.getD k 0 : ZMod p)=kernelCoefficient (coefficients p source)
      (elkiesLogarithm ell (coordinateSum : ZMod p) (coefficients p source) (coefficients p target)) d k := by
  obtain ⟨series,first,last⟩ := after_coefficients_witness csharp p ell d coordinateSum source target answer returned
  exact after_series_coefficient csharp p d source _ series
    (SEAKernelSeriesCompose.returned_exponential csharp csharp p ell d positive coordinateSum _ _ series first)
    answer last k within

end Cryptopals.SEAKernelConstructionMeaning
