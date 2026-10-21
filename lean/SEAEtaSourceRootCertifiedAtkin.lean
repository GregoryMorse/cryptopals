import SEAPrimeRootCertifiedAtkin
import SEAEtaAssembledMonic
import SEAAtkinGcdCheck
import SchoofIntegerCertificate
import Mathlib.FieldTheory.Separable

set_option autoImplicit false

/-! The source-compatible finite eta fiber automatically supplies the
monicity and degree needed by the actual-kernel root-saturation theorem. -/
namespace Cryptopals.SEAEtaSourceRootCertifiedAtkin

open WeierstrassCurve WeierstrassCurve.Affine Polynomial
open SEAPrimeCyclicKernelExhaustive SEAEtaRelationSpecialization

theorem source_root_certified_atkin_retains_curve_trace
    (p ell verificationTerms : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [IsSepClosed K]
    (W : WeierstrassCurve.Affine (ZMod p)) [W.IsElliptic]
    (hEll : (ell : K) ≠ 0)
    (j : ZMod p) (fiber : (ZMod p)[X])
    (fiberEq : fiber = assembledFiber (ell + 1)
      (SEAEtaHostFiberBridge.sourceWidth ell)
      (fieldRow p ell verificationTerms) j)
    (direction : Option (ZMod ell))
    (order : Nat) (orderGreaterOne : 1 < order)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (ellGreaterTwo : 2 < ell)
    (etaKernel : AddSubgroup
      (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) → K)
    (distinct : ∀ H J : OrderEllSubgroups
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      etaKernel H.1 = etaKernel J.1 → H = J)
    (kernelRoot : ∀ H : OrderEllSubgroups
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      (fiber.map (algebraMap (ZMod p) K)).IsRoot (etaKernel H.1))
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
  obtain ⟨mappedMonic, mappedDegree⟩ :=
    SEAEtaAssembledMonic.source_field_fiber_map_monic_and_degree
      p ell verificationTerms j K
  rw [← fiberEq] at mappedMonic mappedDegree
  exact SEAPrimeRootCertifiedAtkin.root_certified_atkin_retains_curve_trace
    p ell K W hEll fiber direction order orderGreaterOne observed proper
    ellGreaterTwo etaKernel mappedMonic mappedDegree
    distinct kernelRoot kernelFrobenius

/-- Once the accepted source array denotes the finite eta fiber, distinct
roots at every actual cyclic kernel force the literal manual gcd check to
accept. This does not assume a squarefree certificate from the host. -/
theorem source_squarefree_guard_of_distinct_kernel_roots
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
          (algebraMap (ZMod p) K)).IsRoot (etaKernel H.1)) :
    (SchoofIntBridge.sourceMonicGcd p cells
      (SchoofIntegerCertificate.integerDerivative p cells)).length = 1 := by
  let fiber := assembledFiber (ell + 1)
    (SEAEtaHostFiberBridge.sourceWidth ell)
    (fieldRow p ell verificationTerms) j
  obtain ⟨monic, degree⟩ :=
    SEAEtaAssembledMonic.source_field_fiber_map_monic_and_degree
      p ell verificationTerms j K
  have separated : (fiber.map (algebraMap (ZMod p) K)).Separable :=
    SEAPrimeKernelRootSaturation.kernel_fiber_separable_of_distinct_roots
      ell (SEAPrimeChosenTorsionBasis.chosenCoordinates W ell hEll)
      etaKernel (fiber.map (algebraMap (ZMod p) K)) monic degree
      distinct kernelRoot
  have baseSeparated : fiber.Separable :=
    (separable_map (algebraMap (ZMod p) K)).mp separated
  have unit : IsUnit (EuclideanDomain.gcd fiber (derivative fiber)) :=
    (EuclideanDomain.gcd_isUnit_iff).2
      ((separable_def fiber).mp baseSeparated)
  have derivativeDenotation : SchoofTorsionRing.fromCoefficients
      (SchoofIntBridge.castCoefficients p
        (SchoofIntegerCertificate.integerDerivative p cells)) =
      derivative fiber := by
    rw [SchoofIntegerCertificate.integerDerivative_correct, denotation]
  apply (SEAAtkinGcdCheck.source_gcd_length_one_iff_coprime
    p cells (SchoofIntegerCertificate.integerDerivative p cells)).2
  rwa [denotation, derivativeDenotation]

/-- The exact low-first array produced by accepted integer Newton rows
passes the hosts' derivative-gcd guard under the actual-kernel root and
distinctness laws. The source-array denotation is derived, not assumed. -/
theorem checked_newton_source_squarefree_guard
    (p ell verificationTerms : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (guard : max 7 ell < p)
    (coeff : Nat → Nat → Int)
    (base : ∀ k < SEAEtaParameters.sourceV ell + 2 + verificationTerms,
      coeff 0 k = if k = 0 then 1 else 0)
    (accepted : ∀ a k, 0 < a → a ≤ ell + 1 →
      k < SEAEtaParameters.sourceV ell + 2 + verificationTerms →
      SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(SEAEtaPhase.hostNewtonTotal
          ell (SEAEtaParameters.sourceV ell) a
          (SEAEtaParameters.sourceV ell + 2 + verificationTerms) k
          (fun b c => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) ell (SEAEtaParameters.sourceS ell)
            (SEAEtaParameters.sourceV ell) b
            (SEAEtaParameters.sourceV ell + 2 + verificationTerms) c)
          coeff)) a = some (coeff a k))
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [IsSepClosed K]
    (W : WeierstrassCurve.Affine (ZMod p)) [W.IsElliptic]
    (hEll : (ell : K) ≠ 0)
    (j : Int)
    (etaKernel : AddSubgroup
      (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) → K)
    (distinct : ∀ H J : OrderEllSubgroups
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      etaKernel H.1 = etaKernel J.1 → H = J)
    (kernelRoot : ∀ H : OrderEllSubgroups
        (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℕ)) ell,
      ((assembledFiber (ell + 1)
        (SEAEtaHostFiberBridge.sourceWidth ell)
        (fieldRow p ell verificationTerms) (j : ZMod p)).map
          (algebraMap (ZMod p) K)).IsRoot (etaKernel H.1)) :
    let cells := SEAEtaHostSpecialize.specializeRows p j
      (SEAEtaHostFiberBridge.storedRows (ell + 1)
        (SEAEtaHostFiberBridge.sourceWidth ell)
        (integerRow ell coeff))
    (SchoofIntBridge.sourceMonicGcd p cells
      (SchoofIntegerCertificate.integerDerivative p cells)).length = 1 := by
  exact source_squarefree_guard_of_distinct_kernel_roots
    p ell verificationTerms K W hEll (j : ZMod p) _
    (SEAEtaHostFiberBridge.checked_host_fiber_eq_finite_fiber
      p ell verificationTerms guard coeff base accepted j)
    etaKernel distinct kernelRoot

end Cryptopals.SEAEtaSourceRootCertifiedAtkin
