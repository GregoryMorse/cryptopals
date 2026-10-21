import SEAThreeEtaGenerated
import SEAEtaHostFiberBridge

set_option autoImplicit false

namespace Cryptopals.SEAThreeHostRelation

open SchoofTorsionRing SchoofIntBridge
open SEAEtaHostFiberBridge SEAEtaRelationSpecialization
open SEAEtaHostSpecialize

/-- The exact low-first integer array fed to the Python/C# level-three
Atkin checker denotes the geometric eta fiber, provided the source's
integer Newton divisions passed their checked guards. -/
theorem checked_host_cells_eq_relation
    (p : Nat) [Fact (Nat.Prime p)] (guard : 7 < p)
    (coeff : Nat → Nat → Int)
    (base : ∀ k < 5, coeff 0 k = if k = 0 then 1 else 0)
    (accepted : ∀ a k, 0 < a → a ≤ 4 → k < 5 →
      SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(SEAEtaPhase.hostNewtonTotal 3 1 a 5
          k (fun b c => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) 3 6 1 b 5 c) coeff)) a = some (coeff a k))
    (j : Int) :
    fromCoefficients (castCoefficients p
      (specializeRows p j
        (storedRows 4 (sourceWidth 3) (integerRow 3 coeff)))) =
      Cryptopals.SEAThreeEtaParameter.relationFiber (j : ZMod p) := by
  have liftedBase : ∀ k < SEAEtaParameters.sourceV 3 + 2 + 2,
      coeff 0 k = if k = 0 then 1 else 0 := by
    simpa [SEAThreeEtaGenerated.source_v_three] using base
  have liftedAccepted : ∀ a k, 0 < a → a ≤ 3 + 1 →
      k < SEAEtaParameters.sourceV 3 + 2 + 2 →
      SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(SEAEtaPhase.hostNewtonTotal 3
          (SEAEtaParameters.sourceV 3) a
          (SEAEtaParameters.sourceV 3 + 2 + 2) k
          (fun b c => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) 3 (SEAEtaParameters.sourceS 3)
            (SEAEtaParameters.sourceV 3) b
            (SEAEtaParameters.sourceV 3 + 2 + 2) c) coeff)) a =
          some (coeff a k) := by
    simpa [SEAThreeEtaGenerated.source_v_three,
      SEAThreeEtaGenerated.source_s_three] using accepted
  exact (checked_host_fiber_eq_finite_fiber
    p 3 2 (by simpa using guard) coeff liftedBase liftedAccepted j).trans
      (SEAThreeEtaGenerated.checked_field_fiber_eq_relation
        p guard coeff base accepted j)

end Cryptopals.SEAThreeHostRelation
