import SEAElkiesSourceSamePointTrace

set_option autoImplicit false

/-! Transport the source's sign-sensitive quotient comparison from the
prime field to each torsion root in an extension field. -/
namespace Cryptopals.SEAElkiesSamePointBaseChange

open Polynomial SchoofPairProjective
open SchoofTorsionRing (zero)
open SEAElkiesKernelBaseChange SEAElkiesBranchBaseChange
open SEAElkiesProjectiveBaseChange SEAElkiesSourceSamePointTrace

variable {F E : Type*} [Field F] [Field E]

theorem evaluate_qsameCrossX (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : RawPoint (K := F)) :
    evaluateAtHom hom x y (qsameCrossX psi f left right) =
      -SchoofProjective.crossX (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) := by
  simp only [qsameCrossX, SchoofProjective.crossX, fieldSpecializeHom,
    evaluate_qsub hom psi x y root,
    evaluate_qmul hom psi f x y root curveEquation]
  ring

theorem evaluate_qsameCrossY (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : RawPoint (K := F)) :
    evaluateAtHom hom x y (qsameCrossY psi f left right) =
      -SchoofProjective.crossY (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) := by
  simp only [qsameCrossY, SchoofProjective.crossY, fieldSpecializeHom,
    evaluate_qsub hom psi x y root,
    evaluate_qmul hom psi f x y root curveEquation]
  ring

variable [DecidableEq E]

/-- Every reached source comparison decision has the same truth value at
every compatible extension-field root, including either point at infinity
and the two sign-sensitive cross differences. -/
theorem qsamePointSource_iff_fieldSpecializeHom
    (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : RawPoint (K := F))
    (visited : VisitedSameSource psi f left right) :
    qsamePointSource psi f left right ↔
      SchoofProjective.samePoint
        (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) := by
  classical
  have leftZ : left.z = zero ↔
      (fieldSpecializeHom hom x y left).z = 0 := by
    simpa [fieldSpecializeHom] using
      (checked_value_evaluate_zero_iff hom psi f x y root
        curveEquation left.z visited.1).symm
  have rightZ : right.z = zero ↔
      (fieldSpecializeHom hom x y right).z = 0 := by
    simpa [fieldSpecializeHom] using
      (checked_value_evaluate_zero_iff hom psi f x y root
        curveEquation right.z visited.2.1).symm
  have branchStable : (left.z = zero ∨ right.z = zero) ↔
      ((fieldSpecializeHom hom x y left).z = 0 ∨
        (fieldSpecializeHom hom x y right).z = 0) :=
    or_congr leftZ rightZ
  by_cases branch : left.z = zero ∨ right.z = zero
  · have target := branchStable.mp branch
    simp [qsamePointSource, SchoofProjective.samePoint,
      target, leftZ, rightZ]
  · have lz : left.z ≠ zero := fun hz => branch (Or.inl hz)
    have rz : right.z ≠ zero := fun hz => branch (Or.inr hz)
    have target := mt branchStable.mpr branch
    have targetReversed :
        ¬(0 = (fieldSpecializeHom hom x y left).z ∨
          0 = (fieldSpecializeHom hom x y right).z) := by
      simpa [eq_comm] using target
    have crossXStable : qsameCrossX psi f left right = zero ↔
        SchoofProjective.crossX
          (fieldSpecializeHom hom x y left)
          (fieldSpecializeHom hom x y right) = 0 := by
      have checkedZero :=
        (checked_value_evaluate_zero_iff hom psi f x y root
          curveEquation _ (visited.2.2.1 lz rz)).symm
      rw [evaluate_qsameCrossX hom psi f x y root curveEquation]
        at checkedZero
      simpa only [neg_eq_zero] using checkedZero
    by_cases hx : qsameCrossX psi f left right = zero
    · have targetX := crossXStable.mp hx
      have crossYStable : qsameCrossY psi f left right = zero ↔
          SchoofProjective.crossY
            (fieldSpecializeHom hom x y left)
            (fieldSpecializeHom hom x y right) = 0 := by
        have checkedZero :=
          (checked_value_evaluate_zero_iff hom psi f x y root
            curveEquation _ (visited.2.2.2 lz rz hx)).symm
        rw [evaluate_qsameCrossY hom psi f x y root curveEquation]
          at checkedZero
        simpa only [neg_eq_zero] using checkedZero
      simp [qsamePointSource, SchoofProjective.samePoint, branch,
        targetReversed, hx, crossYStable, SchoofProjective.crossY, eq_comm]
      constructor
      · intro hy
        exact ⟨sub_eq_zero.mp targetX, sub_eq_zero.mp hy.symm⟩
      · rintro ⟨_, hy⟩
        exact (sub_eq_zero.mpr hy).symm
    · have targetX := mt crossXStable.mpr hx
      simp [qsamePointSource, SchoofProjective.samePoint,
        branch, targetReversed, hx, eq_comm]
      intro xEqual
      exact False.elim (targetX (sub_eq_zero.mpr xEqual))

theorem SameTrace.fieldSpecializeHom_iff
    (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : RawPoint (K := F)) (result : Bool)
    (trace : SameTrace psi f left right result) :
    result = true ↔
      SchoofProjective.samePoint
        (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) := by
  rw [← qsamePointSource_iff_fieldSpecializeHom hom psi f x y
    root curveEquation left right trace.visited]
  exact trace.result_iff.symm

theorem SameTrace.decodedHom_iff
    (hom : F →+* E) (psi f : F[X]) (a b x y : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : RawPoint (K := F))
    (certifiedLeft certifiedRight :
      SchoofProjectiveScale.Certified a b)
    (leftMeaning : fieldSpecializeHom hom x y left = certifiedLeft.raw)
    (rightMeaning : fieldSpecializeHom hom x y right = certifiedRight.raw)
    (result : Bool) (trace : SameTrace psi f left right result) :
    result = true ↔
      SchoofProjectiveScale.decoded certifiedLeft =
        SchoofProjectiveScale.decoded certifiedRight := by
  rw [SameTrace.fieldSpecializeHom_iff hom psi f x y root curveEquation
    left right result trace, leftMeaning, rightMeaning]
  exact SchoofProjectiveGroup.samePoint_iff_decode_eq
    a b certifiedLeft.raw certifiedRight.raw
    certifiedLeft.onCurve certifiedRight.onCurve

end Cryptopals.SEAElkiesSamePointBaseChange
