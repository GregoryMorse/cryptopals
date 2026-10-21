import SEAAtkinCachedOrbit
import SchoofIntBridge

set_option autoImplicit false

/-! The Atkin hosts accept a gcd precisely when its normalized coefficient
array has length one. The shared manual Euclid loop returns a canonical
monic array, so this literal length test is equivalent to a unit gcd. -/
namespace Cryptopals.SEAAtkinGcdCheck

open Polynomial SchoofTorsionRing SchoofIntBridge

theorem source_gcd_length_one_iff_unit (p : Nat)
    [Fact (Nat.Prime p)] (left right : List Int) :
    (sourceMonicGcd p left right).length = 1 ↔
      IsUnit (EuclideanDomain.gcd
        (fromCoefficients (castCoefficients p right))
        (fromCoefficients (castCoefficients p left))) := by
  constructor
  · intro lengthOne
    let output := sourceMonicGcd p left right
    have canonical : normalizeFieldArray p output = output :=
      sourceMonicGcd_canonical p left right
    change output.length = 1 at lengthOne
    have outputNonzero :
        fromCoefficients (castCoefficients p output) ≠ 0 := by
      intro zero
      have empty := (normalizeFieldArray_eq_nil_iff_polynomial_zero
        p output).2 zero
      rw [canonical] at empty
      have : output.length = 0 := congrArg List.length empty
      omega
    have outputMonic :
        (fromCoefficients (castCoefficients p output)).Monic := by
      rcases sourceMonicGcd_spec p left right with
        ⟨zero, _⟩ | ⟨monic, _, _, _⟩
      · exact False.elim (outputNonzero zero)
      · exact monic
    have short :
        (fromCoefficients (castCoefficients p output)).natDegree < 1 := by
      have bound := fromCoefficients_natDegree_lt_length
        (castCoefficients p output)
        (by rw [castCoefficients_length]; omega)
      simpa only [castCoefficients_length, lengthOne] using bound
    have polynomialOne :
        fromCoefficients (castCoefficients p output) = 1 :=
      eq_one_of_monic_natDegree_zero outputMonic (by omega)
    have arrayOne : output = [1] := by
      have normalized := (normalizeFieldArray_eq_one_iff_polynomial_one
        p output).2 polynomialOne
      simpa only [canonical] using normalized
    exact (sourceMonicGcd_eq_one_iff_gcd_isUnit p left right).mp arrayOne
  · intro unit
    rw [(sourceMonicGcd_eq_one_iff_gcd_isUnit p left right).mpr unit]
    rfl

theorem source_gcd_length_one_iff_coprime (p : Nat)
    [Fact (Nat.Prime p)] (fiber target : List Int) :
    (sourceMonicGcd p fiber target).length = 1 ↔
      IsUnit (EuclideanDomain.gcd
        (fromCoefficients (castCoefficients p fiber))
        (fromCoefficients (castCoefficients p target))) := by
  rw [source_gcd_length_one_iff_unit,
    EuclideanDomain.gcd_isUnit_iff, EuclideanDomain.gcd_isUnit_iff]
  exact ⟨fun h => h.symm, fun h => h.symm⟩

theorem separable_of_unit_gcd {F : Type*} [Field F]
    [DecidableEq F] (fiber : F[X])
    (unit : IsUnit (EuclideanDomain.gcd fiber (derivative fiber))) :
    fiber.Separable := by
  exact (separable_def' fiber).2
    ((EuclideanDomain.gcd_isUnit_iff).mp unit)

end Cryptopals.SEAAtkinGcdCheck
