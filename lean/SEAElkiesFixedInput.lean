import SchoofReferencePowerWork
import SEAElkiesSpecializationMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The actual specialized monic array supplies every input condition for
the fixed-root power/gcd phase. A low-prefix/one decomposition is derived
from its literal length and top cell; no polynomial factor or root is
chosen. The source producer constructs these proof fields in the parent
composition, rather than taking an independent successful transcript. -/
namespace Cryptopals.SEAElkiesFixedInput

open Polynomial SchoofTorsionRing SchoofIntBridge SchoofCanonicalCoefficients

structure Input (p ell : Nat) where
  coefficients : List Int
  length_eq : coefficients.length=ell+2
  canonical : Canonical p coefficients
  top : coefficients.getD (ell+1) 0=1

def initial (p ell : Nat) (input : Input p ell) : List Int := input.coefficients.take (ell+1)
noncomputable def polynomial (p ell : Nat) (input : Input p ell) : (ZMod p)[X] :=
  fromCoefficients (castCoefficients p input.coefficients)

theorem initial_length (p ell : Nat) (input : Input p ell) : (initial p ell input).length=ell+1 := by
  simp only [initial,List.length_take,input.length_eq,Nat.min_eq_left (by omega : ell+1 ≤ ell+2)]

theorem decomposition (p ell : Nat) (input : Input p ell) : initial p ell input++[1]=input.coefficients := by
  have inside : ell+1 < input.coefficients.length := by rw [input.length_eq]; omega
  have top : input.coefficients[ell+1]=1 := by
    simpa only [List.getD_eq_getElem _ _ inside] using input.top
  have all : input.coefficients.take ((ell+1)+1)=input.coefficients := List.take_of_length_le (by rw [input.length_eq])
  rw [List.take_succ_eq_append_getElem inside,top] at all
  exact all

theorem modulus_canonical (p ell : Nat) (input : Input p ell) : Canonical p (initial p ell input++[1]) := by
  rw [decomposition]
  exact input.canonical

theorem reduce_fixed (p : Nat) (values : List Int) (canonical : Canonical p values) :
    reduceIntegerCoefficients p values=values := by
  unfold reduceIntegerCoefficients
  have same : values.map (fun value => value%(p : Int))=values.map id :=
    List.map_congr_left (fun value member => cell_reduced p value (canonical value member))
  rw [same,List.map_id]

theorem normalized (p ell : Nat) (input : Input p ell) : normalizeFieldArray p input.coefficients=input.coefficients := by
  unfold normalizeFieldArray
  rw [reduce_fixed p input.coefficients input.canonical,←decomposition p ell input]
  exact SchoofTrimWork.trim_append_nonzero _ 1 (by decide)

theorem coefficient_bits (p ell : Nat) (input : Input p ell) :
    SEASeriesReductionWork.Bounded input.coefficients p.size := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits value p p.size (input.canonical value member) (Nat.le_refl _)

theorem polynomial_degree_monic (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    (polynomial p ell input).natDegree=ell+1 ∧ (polynomial p ell input).Monic := by
  have count : (castCoefficients p input.coefficients).length=ell+2 := by rw [castCoefficients_length,input.length_eq]
  have upper := fromCoefficients_natDegree_lt_length (castCoefficients p input.coefficients) (by omega)
  rw [count] at upper
  have top : (polynomial p ell input).coeff (ell+1)=1 := by
    rw [polynomial,SEAElkiesSpecializationMeaning.coefficient_getD,SEAElkiesSpecializationMeaning.cast_getD,input.top,Int.cast_one]
  have bound : (polynomial p ell input).natDegree ≤ ell+1 := by exact Nat.le_of_lt_succ upper
  exact ⟨Polynomial.natDegree_eq_of_le_of_coeff_ne_zero bound (by rw [top]; exact one_ne_zero),
    Polynomial.monic_of_natDegree_le_of_coeff_eq_one (ell+1) bound top⟩

theorem source_modulus (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p ell) :
    SchoofFixedCanonicalArrays.denote p (initial p ell input++[1])=polynomial p ell input := by
  rw [decomposition]
  rfl

end Cryptopals.SEAElkiesFixedInput
