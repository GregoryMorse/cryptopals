import SEAActualFiberLabels59
import SEAPrimeActualAtkin
import SEAPrimeChosenTorsionBasis

set_option autoImplicit false
set_option maxHeartbeats 2400000
set_option linter.style.haveILetI false

/-! The actual source fiber, reindexed by a derived torsion-kernel
bijection, has the genuine one-step geometric Frobenius law. This closes
the Atkin geometric handoff on the explicit fully accepted domain. -/
namespace Cryptopals.SEAActualEtaFrobenius59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEACompiledSourceCurve59 SEACompiledKernelProduct59
open SEACyclicKernelFrobenius59 SEAComputedSubgroupFrobenius59 SEAActualFiberLabels59
open SEAPrimeCyclicKernelExhaustive SEAPrimeTorsionLineAction
open SEAPrimeFrobeniusBasisMatrix

variable (p : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]

theorem actual_eta_norm_and_frobenius (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (f : Coefficients ell →+* ZMod p) (j : ZMod p)
    [(canonicalCurve p j).IsElliptic]
    (nonzero : (Polynomial.eval₂RingHom ((algebraMap (ZMod p) (Ω p)).comp f)
      (algebraMap (ZMod p) (Ω p) j)) (denominatorNorm ell terms) ≠ 0)
    (coordinates : AddSubgroup.torsionBy ((canonicalCurve p j)⁄(Ω p)).toAffine.Point (ell : Int)
      ≃ₗ[ZMod ell] (Fin 2 → ZMod ell)) :
    ∃ etaValue : Option (ZMod ell) → Ω p, Function.Injective etaValue ∧
      (SEAEtaUniversalNewton59.fiber ell terms j).map (algebraMap (ZMod p) (Ω p)) =
        ∏ s : Option (ZMod ell), (X-C (etaValue s)) ∧
      ∀ s : Option (ZMod ell),
        etaValue (matrixProjectiveStep ell (actualMatrix (canonicalCurve p j) ell coordinates) s) =
          (etaValue s)^Nat.card (ZMod p) := by
  classical
  let fOmega := (algebraMap (ZMod p) (Ω p)).comp f
  obtain ⟨data⟩ := base_fiber_exists p ell terms large fOmega j nonzero
  let index : Option (ZMod ell) ≃ Fin (ell+1) :=
    (projectiveKernelEquiv ell coordinates).trans data.equivalence.symm
  have meaning (s : Option (ZMod ell)) :
      (data.equivalence (index s)).val=torsionLine ell coordinates s := by
    simp only [index,Equiv.trans_apply,Equiv.apply_symm_apply,projectiveKernelEquiv_apply]
  refine ⟨fun s => data.eta (index s),data.injective.comp index.injective,?_,?_⟩
  · calc
      _ = SEAEtaUniversalNewton59.fiber ell terms (algebraMap (ZMod p) (Ω p) j) :=
        SEAEtaExpressionNaturality59.fiber_map ell terms f _ j
      _ = ∏ i : Fin (ell+1), (X-C (data.eta i)) := data.factorization
      _ = _ := (index.prod_comp (fun i => X-C (data.eta i))).symm
  · intro s
    let step := matrixProjectiveStep ell (actualMatrix (canonicalCurve p j) ell coordinates) s
    obtain ⟨r,value,subgroup⟩ := labeled_subgroup_frobenius p ell terms large fOmega j data (index s)
    have ellNZ : (ell : Ω p) ≠ 0 := mapped_small_integer_nonzero ell fOmega ell (NeZero.pos ell) (by omega)
    have actual := actual_frobenius_maps_torsionLine p ell (Ω p) (canonicalCurve p j) ellNZ coordinates s
    rw [← meaning s,← meaning step] at actual
    have same : r=index step := data.equivalence.injective (Subtype.ext (subgroup.symm.trans actual))
    rw [same] at value
    simpa only [step,Nat.card_eq_fintype_card,ZMod.card] using value

theorem accepted_atkin_retains_actual_trace (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2<ell) (f : Coefficients ell →+* ZMod p) (j : ZMod p)
    (nonzero : (Polynomial.eval₂RingHom ((algebraMap (ZMod p) (Ω p)).comp f)
      (algebraMap (ZMod p) (Ω p) j)) (denominatorNorm ell terms) ≠ 0)
    (order : Nat) (orderGreaterOne : 1<order)
    (observed : (X^Nat.card (ZMod p)^order) % (SEAEtaUniversalNewton59.fiber ell terms j) =
      X % (SEAEtaUniversalNewton59.fiber ell terms j))
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd (SEAEtaUniversalNewton59.fiber ell terms j)
        (X^Nat.card (ZMod p)^(order/q)-X))) :
    ((canonicalCurve p j).frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell (Nat.card (ZMod p) : ZMod ell) order := by
  let fOmega := (algebraMap (ZMod p) (Ω p)).comp f
  haveI := base_curve_is_elliptic p ell terms large fOmega j nonzero
  have ellNZ : (ell : Ω p) ≠ 0 := mapped_small_integer_nonzero ell fOmega ell (NeZero.pos ell) (by omega)
  let coordinates := SEAPrimeChosenTorsionBasis.chosenCoordinates (K := Ω p) (canonicalCurve p j) ell ellNZ
  obtain ⟨eta,injective,norm,step⟩ := actual_eta_norm_and_frobenius p ell terms large f j nonzero coordinates
  exact SEAPrimeActualAtkin.checked_injective_eta_retains_curve_trace_of_basis
    p ell (Ω p) (canonicalCurve p j) ellNZ coordinates (SEAEtaUniversalNewton59.fiber ell terms j)
    none order orderGreaterOne observed proper large eta injective norm step

end Cryptopals.SEAActualEtaFrobenius59
