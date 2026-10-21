import SEAEtaHostShape
import SEAEtaFiniteNewtonLoop

set_option autoImplicit false

/-! A successful source Newton construction satisfies the literal
length/leading-cell guard of both Atkin hosts and has exact X-degree
after reduction. -/
namespace Cryptopals.SEAEtaAcceptedHostShape

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAEtaHostFiberBridge SEAEtaHostSpecialize
open SEAEtaRelationSpecialization SEAEtaHostShape

theorem checked_host_shape
    (p ell verificationTerms : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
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
    (j : Int) :
    let cells := specializeRows p j
      (storedRows (ell + 1) (sourceWidth ell)
        (integerRow ell coeff))
    cells.length = ell + 2 ∧
      cells[ell + 1]? = some 1 ∧
      (fromCoefficients (castCoefficients p cells)).natDegree = ell + 1 := by
  have top : coeff 0 0 = 1 := by
    simpa using base 0 (by omega)
  have denotation := checked_host_fiber_eq_finite_fiber
    p ell verificationTerms guard coeff base accepted j
  dsimp only
  exact ⟨specialized_length p ell coeff j,
    specialized_last p ell coeff j top,
    SEAEtaAssembledMonic.host_array_natDegree_of_denotation
      p ell verificationTerms (j : ZMod p) _ denotation⟩

end Cryptopals.SEAEtaAcceptedHostShape
