import SEAActualEtaFrobenius59
import SEAAtkinDegreeController

set_option autoImplicit false
set_option maxHeartbeats 2400000
set_option linter.style.haveILetI false

/-! Compose the literal accepted source-array Atkin order scan with the
constructed geometric eta fiber. Only the actual array denotation and
explicit all-root guard domain remain upstream obligations. -/
namespace Cryptopals.SEAActualEtaSourceAtkin59

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAEtaLocalizedNorm59 SEACompiledSourceCurve59 SEACompiledKernelProduct59
open SEACyclicKernelFrobenius59 SEAComputedSubgroupFrobenius59
open SEAActualFiberLabels59 SEAActualEtaFrobenius59 SEAPrimeFrobeniusBasisMatrix

variable (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

omit [DecidableEq (Ω p)] [Fact (Nat.Prime p)] in
theorem denominator_norm_embedding_nonzero_iff {F E : Type*} [Field F] [Field E]
    (ell terms : Nat) (f : Coefficients ell →+* F) (sigma : F →+* E) (j : F) :
    (Polynomial.eval₂RingHom (sigma.comp f) (sigma j)) (denominatorNorm ell terms) ≠ 0 ↔
      (Polynomial.eval₂RingHom f j) (denominatorNorm ell terms) ≠ 0 := by
  have composition : sigma.comp (Polynomial.eval₂RingHom f j) =
      Polynomial.eval₂RingHom (sigma.comp f) (sigma j) := by
    ext r <;> simp [RingHom.comp_apply]
  rw [← composition]
  change sigma ((Polynomial.eval₂RingHom f j) (denominatorNorm ell terms)) ≠ 0 ↔ _
  constructor
  · intro nonzero zero
    apply nonzero
    rw [zero,map_zero]
  · intro nonzero zero
    apply nonzero
    apply sigma.injective
    simpa only [map_zero] using zero

theorem source_order_retains_actual_trace (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (f : Coefficients ell →+* ZMod p) (j : ZMod p)
    (nonzero : (Polynomial.eval₂RingHom ((algebraMap (ZMod p) (Ω p)).comp f)
      (algebraMap (ZMod p) (Ω p) j)) (denominatorNorm ell terms) ≠ 0)
    (cells : List Int)
    (denotation : fromCoefficients (castCoefficients p cells)=SEAEtaUniversalNewton59.fiber ell terms j)
    (order : Nat) (accepted : SEAAtkinDegreeController.sourceDegreeModel p ell cells=some order) :
    ((canonicalCurve p j).frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell (Nat.card (ZMod p) : ZMod ell) order := by
  let fOmega := (algebraMap (ZMod p) (Ω p)).comp f
  haveI := base_curve_is_elliptic p ell terms large fOmega j nonzero
  have ellNZ : (ell : Ω p) ≠ 0 := mapped_small_integer_nonzero ell fOmega ell (NeZero.pos ell) (by omega)
  let coordinates := SEAPrimeChosenTorsionBasis.chosenCoordinates (K := Ω p) (canonicalCurve p j) ell ellNZ
  obtain ⟨eta,_,norm,step⟩ := actual_eta_norm_and_frobenius p ell terms large f j nonzero coordinates
  let M := actualMatrix (canonicalCurve p j) ell coordinates
  obtain ⟨trace,determinant⟩ := actualMatrix_trace_det (canonicalCurve p j) ell ellNZ coordinates
  have entriesTrace : M 0 0+M 1 1=((canonicalCurve p j).frobeniusTrace : ZMod ell) := by
    rw [← Matrix.trace_fin_two]
    exact trace
  have entriesDet : M 0 0*M 1 1-M 0 1*M 1 0=(Nat.card (ZMod p) : ZMod ell) := by
    rw [← Matrix.det_fin_two]
    exact determinant
  have entriesNonzero : M 0 0*M 1 1-M 0 1*M 1 0 ≠ 0 := by
    rw [entriesDet]
    exact prime_field_card_nonzero p ell (Ω p) ellNZ
  have normCells : (fromCoefficients (castCoefficients p cells)).map (algebraMap (ZMod p) (Ω p)) =
      ∏ s : Option (ZMod ell), (X-C (eta s)) := by rw [denotation]; exact norm
  have entriesStep : ∀ s : Option (ZMod ell),
      eta (SEAAtkinProjectiveCoordinate.powerImage (M 0 0) (M 0 1) (M 1 0) (M 1 1) 1 s) =
        (eta s)^Nat.card (ZMod p) := by
    simpa only [matrixProjectiveStep,M] using step
  have retained := SEAAtkinDegreeController.source_degree_return_retains_actual_trace
    p ell (Ω p) cells order accepted (M 0 0) (M 0 1) (M 1 0) (M 1 1) none
    entriesNonzero large eta normCells entriesStep
  simpa only [entriesTrace,entriesDet] using retained

theorem fast_order_retains_actual_trace (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (f : Coefficients ell →+* ZMod p) (j : ZMod p)
    (nonzero : (Polynomial.eval₂RingHom ((algebraMap (ZMod p) (Ω p)).comp f)
      (algebraMap (ZMod p) (Ω p) j)) (denominatorNorm ell terms) ≠ 0)
    (cells : List Int)
    (denotation : fromCoefficients (castCoefficients p cells)=SEAEtaUniversalNewton59.fiber ell terms j)
    (order : Nat) (accepted : SEAAtkinDegreeController.fastDegreeModel p ell cells=some order) :
    ((canonicalCurve p j).frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell (Nat.card (ZMod p) : ZMod ell) order := by
  rw [SEAAtkinDegreeController.fast_degree_model_eq_source] at accepted
  exact source_order_retains_actual_trace p ell terms large f j nonzero cells denotation order accepted

theorem prime_fast_order_retains_actual_trace (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (admissible : ell+1<p) (j : ZMod p)
    (nonzero : (Polynomial.eval₂RingHom (primeSpecialization p ell admissible) j)
      (denominatorNorm ell terms) ≠ 0)
    (cells : List Int)
    (denotation : fromCoefficients (castCoefficients p cells)=SEAEtaUniversalNewton59.fiber ell terms j)
    (order : Nat) (accepted : SEAAtkinDegreeController.fastDegreeModel p ell cells=some order) :
    ((canonicalCurve p j).frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell (Nat.card (ZMod p) : ZMod ell) order := by
  have lifted := (denominator_norm_embedding_nonzero_iff ell terms (primeSpecialization p ell admissible)
    (algebraMap (ZMod p) (Ω p)) j).mpr nonzero
  exact fast_order_retains_actual_trace p ell terms large (primeSpecialization p ell admissible)
    j lifted cells denotation order accepted

end Cryptopals.SEAActualEtaSourceAtkin59
