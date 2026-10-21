import SEAEtaSourceRootCertifiedAtkin
import SEAAtkinDegreeController

set_option autoImplicit false

namespace Cryptopals.SEAEtaAcceptedSourceAtkin

open WeierstrassCurve WeierstrassCurve.Affine Polynomial
open SEAPrimeCyclicKernelExhaustive SEAEtaRelationSpecialization
open scoped Matrix

/-- An accepted return from the literal source-array degree controller
already supplies the Frobenius-orbit checks. The finite eta fiber and its
actual cyclic-kernel roots then identify the returned candidate with the
curve's true trace residue; no abstract observed/proper checks are assumed. -/
theorem accepted_source_order_retains_curve_trace
    (p ell verificationTerms : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [IsSepClosed K]
    (W : WeierstrassCurve.Affine (ZMod p)) [W.IsElliptic]
    (hEll : (ell : K) ≠ 0)
    (j : ZMod p) (cells : List Int)
    (denotation : SchoofTorsionRing.fromCoefficients
      (SchoofIntBridge.castCoefficients p cells) =
        assembledFiber (ell + 1) (SEAEtaHostFiberBridge.sourceWidth ell)
          (fieldRow p ell verificationTerms) j)
    (order : Nat)
    (accepted : SEAAtkinDegreeController.sourceDegreeModel p ell cells =
      some order)
    (direction : Option (ZMod ell)) (ellGreaterTwo : 2 < ell)
    (etaKernel : AddSubgroup
      (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) → K)
    (distinct : ∀ H J : OrderEllSubgroups
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      etaKernel H.1 = etaKernel J.1 → H = J)
    (kernelRoot : ∀ H : OrderEllSubgroups
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      ((assembledFiber (ell + 1)
        (SEAEtaHostFiberBridge.sourceWidth ell)
        (fieldRow p ell verificationTerms) j).map
          (algebraMap (ZMod p) K)).IsRoot (etaKernel H.1))
    (kernelFrobenius : ∀ H : OrderEllSubgroups
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      etaKernel
        (AddSubgroup.map
          ((TauCeti.Isogeny.Hom.ofIsogeny
            (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell).toAddMonoidHom
          H.1) = (etaKernel H.1) ^ Nat.card (ZMod p)) :
    (W.frobeniusTrace : ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell
        (Nat.card (ZMod p) : ZMod ell) order := by
  let fiber := SchoofTorsionRing.fromCoefficients
    (SchoofIntBridge.castCoefficients p cells)
  let coordinates := SEAPrimeChosenTorsionBasis.chosenCoordinates W ell hEll
  let etaValue : Option (ZMod ell) → K :=
    fun s => etaKernel
      (SEAPrimeTorsionLineAction.torsionLine ell coordinates s)
  obtain ⟨mappedMonic, mappedDegree⟩ :=
    SEAEtaAssembledMonic.source_field_fiber_map_monic_and_degree
      p ell verificationTerms j K
  rw [← denotation] at mappedMonic mappedDegree
  have roots : ∀ H : OrderEllSubgroups
      (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      (fiber.map (algebraMap (ZMod p) K)).IsRoot (etaKernel H.1) := by
    intro H
    simpa only [fiber, denotation] using kernelRoot H
  have normAll := SEAPrimeKernelRootSaturation.kernel_norm_of_distinct_roots
    ell coordinates etaKernel (fiber.map (algebraMap (ZMod p) K))
    mappedMonic mappedDegree distinct roots
  have normIndexed : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)) := by
    rw [normAll]
    exact SEAPrimeAllKernelEtaNorm.kernelNorm_eq_indexed ell
      coordinates etaKernel
  let M := SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates
  let a := M 0 0
  let b := M 0 1
  let c := M 1 0
  let d := M 1 1
  have represents : ∀ point,
      coordinates
        ((TauCeti.Isogeny.Hom.ofIsogeny
          (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell
            point) =
              SEAAtkinCompanion.matrix a b c d *ᵥ coordinates point := by
    intro point
    rw [SEAPrimeFrobeniusBasisMatrix.matrix_eq_entries]
    exact SEAPrimeFrobeniusBasisMatrix.actualMatrix_represents
      W ell coordinates point
  obtain ⟨trace, determinant⟩ :=
    SEAPrimeActualTrace.actual_atkin_entries_trace_and_determinant
      W ell hEll coordinates a b c d represents
  have fieldSizeNonzero :=
    SEAPrimeFrobeniusBasisMatrix.prime_field_card_nonzero p ell K hEll
  have step : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p) := by
    intro s
    change etaValue
        (SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep ell M s) =
          (etaValue s) ^ Nat.card (ZMod p)
    change etaKernel
        (SEAPrimeTorsionLineAction.torsionLine ell coordinates
          (SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep ell M s)) =
          (etaKernel (SEAPrimeTorsionLineAction.torsionLine ell
            coordinates s)) ^ Nat.card (ZMod p)
    rw [← SEAPrimeTorsionLineAction.actual_frobenius_maps_torsionLine
      p ell K W hEll coordinates s]
    simpa only [projectiveKernelEquiv_apply] using
      kernelFrobenius (projectiveKernelEquiv ell coordinates s)
  have acceptedTrace :=
    SEAAtkinDegreeController.source_degree_return_retains_actual_trace
      p ell K cells order accepted a b c d direction
      (determinant ▸ fieldSizeNonzero) ellGreaterTwo etaValue
      normIndexed step
  simpa only [trace, determinant] using acceptedTrace

end Cryptopals.SEAEtaAcceptedSourceAtkin
