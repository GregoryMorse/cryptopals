import SEAEtaHostFiberBridge
import SEAAtkinDegreeController

set_option autoImplicit false

/-! The Atkin order checker receives the relation's stored low-first,
trimmed, specialized integer array. Compose that exact array with the
independently derived finite-field eta fiber and the accepted-order proof. -/
namespace Cryptopals.SEAEtaAtkinStoredFiber

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAEtaRelationSpecialization SEAEtaHostSpecialize
open SEAEtaHostFiberBridge SEAAtkinDegreeController

theorem accepted_stored_fiber_root_orbit
    (p ell verificationTerms : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (guard : max 7 ell < p)
    (coeff : Nat → Nat → Int)
    (base : ∀ k < SEAEtaParameters.sourceV ell + 2 + verificationTerms,
      coeff 0 k = if k = 0 then 1 else 0)
    (acceptedNewton : ∀ a k, 0 < a → a ≤ ell + 1 →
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
    (j : Int) (order : Nat)
    (acceptedOrder : sourceDegreeModel p ell
      (specializeRows p j
        (storedRows (ell + 1) (sourceWidth ell)
          (integerRow ell coeff))) = some order)
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (root : K)
    (rootOfFiniteFiber : aeval root
      (assembledFiber (ell + 1) (sourceWidth ell)
        (fieldRow p ell verificationTerms) (j : ZMod p)) = 0) :
    Function.minimalPeriod (fun x : K => x ^ Nat.card (ZMod p)) root =
      order := by
  let cells := specializeRows p j
    (storedRows (ell + 1) (sourceWidth ell) (integerRow ell coeff))
  have denotation :
      fromCoefficients (castCoefficients p cells) =
        assembledFiber (ell + 1) (sourceWidth ell)
          (fieldRow p ell verificationTerms) (j : ZMod p) :=
    checked_host_fiber_eq_finite_fiber p ell verificationTerms
      guard coeff base acceptedNewton j
  have sourceRoot : aeval root
      (fromCoefficients (castCoefficients p cells)) = 0 := by
    rw [denotation]
    exact rootOfFiniteFiber
  exact source_degree_return_root_orbit p ell cells order
    acceptedOrder K root sourceRoot

end Cryptopals.SEAEtaAtkinStoredFiber
