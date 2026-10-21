import SEAElkiesBranchBaseChange

set_option autoImplicit false

/-! The checked Jacobian doubling branch over base-field quotient pairs
specializes to the actual projective doubling branch in any extension. -/
namespace Cryptopals.SEAElkiesProjectiveBaseChange

open Polynomial
open SchoofTorsionRing (Pair zero one constant evaluateAt)
open SchoofPairProjective
open SchoofProjective (Point double doubleHost infinity)
open SEAElkiesKernelBaseChange SEAElkiesBranchBaseChange

variable {F E : Type*} [Field F] [Field E] [DecidableEq F]

def fieldSpecializeHom (hom : F →+* E) (x y : E)
    (point : RawPoint (K := F)) : Point E :=
  ⟨evaluateAtHom hom x y point.x, evaluateAtHom hom x y point.y,
    evaluateAtHom hom x y point.z⟩

omit [DecidableEq F] in
theorem evaluate_qadd (hom : F →+* E) (psi : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (left right : Pair F[X]) :
    evaluateAtHom hom x y (qadd psi left right) =
      evaluateAtHom hom x y left + evaluateAtHom hom x y right := by
  rw [qadd, evaluate_reducePair hom psi x y root, evaluate_add]

omit [DecidableEq F] in
theorem evaluate_qneg (hom : F →+* E) (x y : E)
    (value : Pair F[X]) :
    evaluateAtHom hom x y (qneg value) =
      -evaluateAtHom hom x y value := by
  simp [qneg, evaluateAtHom, SchoofTorsionRing.neg]
  ring

omit [DecidableEq F] in
theorem evaluate_qsub (hom : F →+* E) (psi : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (left right : Pair F[X]) :
    evaluateAtHom hom x y (qsub psi left right) =
      evaluateAtHom hom x y left - evaluateAtHom hom x y right := by
  rw [qsub, evaluate_qadd hom psi x y root, evaluate_qneg]
  ring

omit [DecidableEq F] in
theorem evaluate_qmul (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : Pair F[X]) :
    evaluateAtHom hom x y (qmul psi f left right) =
      evaluateAtHom hom x y left * evaluateAtHom hom x y right :=
  evaluate_quotientMul hom psi f x y root curveEquation left right

omit [DecidableEq F] in
theorem evaluate_qscale (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (scalar : Nat) (value : Pair F[X]) :
    evaluateAtHom hom x y (qscale psi f scalar value) =
      (scalar : E) * evaluateAtHom hom x y value := by
  rw [qscale, evaluate_qmul hom psi f x y root curveEquation]
  simp [evaluateAtHom, constant]

omit [DecidableEq F] in
theorem fieldSpecializeHom_qinfinity (hom : F →+* E) (x y : E) :
    fieldSpecializeHom hom x y (qinfinity (K := F)) = infinity := by
  apply Point.ext <;>
    simp [fieldSpecializeHom, qinfinity, infinity, evaluateAtHom,
      zero, one]

omit [DecidableEq F] in
theorem fieldSpecializeHom_qdouble (hom : F →+* E) (psi f : F[X])
    (a : F) (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (point : RawPoint (K := F)) :
    fieldSpecializeHom hom x y (qdouble psi f a point) =
      double (hom a) (fieldSpecializeHom hom x y point) := by
  apply Point.ext
  · simp only [qdouble, fieldSpecializeHom, double,
      evaluate_qadd hom psi x y root,
      evaluate_qsub hom psi x y root,
      evaluate_qmul hom psi f x y root curveEquation,
      evaluate_qscale hom psi f x y root curveEquation]
    simp only [evaluateAtHom, constant, Polynomial.eval₂_C,
      Polynomial.eval₂_zero, zero_mul, add_zero]
    ring
  · simp only [qdouble, fieldSpecializeHom, double,
      evaluate_qadd hom psi x y root,
      evaluate_qsub hom psi x y root,
      evaluate_qmul hom psi f x y root curveEquation,
      evaluate_qscale hom psi f x y root curveEquation]
    simp only [evaluateAtHom, constant, Polynomial.eval₂_C,
      Polynomial.eval₂_zero, zero_mul, add_zero]
    ring
  · simp only [qdouble, fieldSpecializeHom, double,
      evaluate_qmul hom psi f x y root curveEquation,
      evaluate_qscale hom psi f x y root curveEquation]
    ring

omit [DecidableEq F] in
theorem fieldSpecializeHom_qdoubleHost [DecidableEq E] (hom : F →+* E)
    (psi f : F[X]) (a : F) (x y : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (point : RawPoint (K := F)) (checked : CheckedDouble psi f point) :
    fieldSpecializeHom hom x y (qdoubleHost psi f a point) =
      doubleHost (hom a) (fieldSpecializeHom hom x y point) := by
  classical
  have zStable := checked_value_evaluate_zero_iff hom psi f x y
    root curveEquation point.z checked.1
  have yStable := checked_value_evaluate_zero_iff hom psi f x y
    root curveEquation point.y checked.2
  have branchStable :
      (point.z = zero ∨ point.y = zero) ↔
        ((fieldSpecializeHom hom x y point).z = 0 ∨
          (fieldSpecializeHom hom x y point).y = 0) := by
    simpa [fieldSpecializeHom] using or_congr zStable.symm yStable.symm
  by_cases branch : point.z = zero ∨ point.y = zero
  · have target := branchStable.mp branch
    simp [qdoubleHost, branch, doubleHost, target,
      fieldSpecializeHom_qinfinity]
  · have target := mt branchStable.mpr branch
    simp [qdoubleHost, branch, doubleHost, target,
      fieldSpecializeHom_qdouble hom psi f a x y root curveEquation]

omit [DecidableEq F] in
theorem evaluate_qcrossX (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : RawPoint (K := F)) :
    evaluateAtHom hom x y (qcrossX psi f left right) =
      SchoofProjective.crossX (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) := by
  simp only [qcrossX, SchoofProjective.crossX, fieldSpecializeHom,
    evaluate_qsub hom psi x y root,
    evaluate_qmul hom psi f x y root curveEquation]
  ring

omit [DecidableEq F] in
theorem evaluate_qcrossY (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : RawPoint (K := F)) :
    evaluateAtHom hom x y (qcrossY psi f left right) =
      SchoofProjective.crossY (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) := by
  simp only [qcrossY, SchoofProjective.crossY, fieldSpecializeHom,
    evaluate_qsub hom psi x y root,
    evaluate_qmul hom psi f x y root curveEquation]
  ring

omit [DecidableEq F] in
theorem fieldSpecializeHom_qaddDistinct (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : RawPoint (K := F)) :
    fieldSpecializeHom hom x y (qaddDistinct psi f left right) =
      SchoofProjective.addDistinct (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) := by
  apply Point.ext
  · simp only [qaddDistinct, fieldSpecializeHom, SchoofProjective.addDistinct,
      evaluate_qcrossX hom psi f x y root curveEquation,
      evaluate_qcrossY hom psi f x y root curveEquation,
      evaluate_qsub hom psi x y root,
      evaluate_qmul hom psi f x y root curveEquation,
      evaluate_qscale hom psi f x y root curveEquation]
    ring
  · simp only [qaddDistinct, fieldSpecializeHom, SchoofProjective.addDistinct,
      evaluate_qcrossX hom psi f x y root curveEquation,
      evaluate_qcrossY hom psi f x y root curveEquation,
      evaluate_qsub hom psi x y root,
      evaluate_qmul hom psi f x y root curveEquation,
      evaluate_qscale hom psi f x y root curveEquation]
    ring
  · simp only [qaddDistinct, fieldSpecializeHom, SchoofProjective.addDistinct,
      evaluate_qcrossX hom psi f x y root curveEquation,
      evaluate_qmul hom psi f x y root curveEquation]

omit [DecidableEq F] in
theorem fieldSpecializeHom_qaddHost [DecidableEq E]
    (hom : F →+* E) (psi f : F[X]) (a : F)
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : RawPoint (K := F)) (checked : CheckedAdd psi f left right) :
    fieldSpecializeHom hom x y (qaddHost psi f a left right) =
      SchoofProjective.addHost (hom a)
        (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) := by
  classical
  have leftZ : left.z = zero ↔
      (fieldSpecializeHom hom x y left).z = 0 := by
    simpa [fieldSpecializeHom] using
      (checked_value_evaluate_zero_iff hom psi f x y root
        curveEquation left.z checked.1).symm
  have rightZ : right.z = zero ↔
      (fieldSpecializeHom hom x y right).z = 0 := by
    simpa [fieldSpecializeHom] using
      (checked_value_evaluate_zero_iff hom psi f x y root
        curveEquation right.z checked.2.1).symm
  have leftY : left.y = zero ↔
      (fieldSpecializeHom hom x y left).y = 0 := by
    simpa [fieldSpecializeHom] using
      (checked_value_evaluate_zero_iff hom psi f x y root
        curveEquation left.y checked.2.2.1).symm
  have crossX : qcrossX psi f left right = zero ↔
      SchoofProjective.crossX (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) = 0 := by
    rw [← evaluate_qcrossX hom psi f x y root curveEquation]
    exact (checked_value_evaluate_zero_iff hom psi f x y root
      curveEquation (qcrossX psi f left right) checked.2.2.2.1).symm
  have crossY : qcrossY psi f left right = zero ↔
      SchoofProjective.crossY (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) = 0 := by
    rw [← evaluate_qcrossY hom psi f x y root curveEquation]
    exact (checked_value_evaluate_zero_iff hom psi f x y root
      curveEquation (qcrossY psi f left right) checked.2.2.2.2).symm
  by_cases lz : left.z = zero
  · have target := leftZ.mp lz
    simp [qaddHost, SchoofProjective.addHost, lz, target]
  · have targetL := mt leftZ.mpr lz
    by_cases rz : right.z = zero
    · have targetR := rightZ.mp rz
      simp [qaddHost, SchoofProjective.addHost, lz, rz,
        targetL, targetR]
    · have targetR := mt rightZ.mpr rz
      by_cases hx : qcrossX psi f left right = zero
      · have targetX := crossX.mp hx
        by_cases hy : qcrossY psi f left right = zero
        · have targetY := crossY.mp hy
          simp [qaddHost, SchoofProjective.addHost, lz, rz, hx, hy,
            targetL, targetR, targetX, targetY,
            fieldSpecializeHom_qdoubleHost hom psi f a x y root
              curveEquation left ⟨checked.1, checked.2.2.1⟩]
        · have targetY := mt crossY.mpr hy
          simp [qaddHost, SchoofProjective.addHost, lz, rz, hx, hy,
            targetL, targetR, targetX, targetY,
            fieldSpecializeHom_qinfinity]
      · have targetX := mt crossX.mpr hx
        simp [qaddHost, SchoofProjective.addHost, lz, rz, hx,
          targetL, targetR, targetX,
          fieldSpecializeHom_qaddDistinct hom psi f x y root curveEquation]

omit [DecidableEq F] in
theorem fieldSpecializeHom_qdoubleHost_visited [DecidableEq E]
    (hom : F →+* E) (psi f : F[X]) (a : F) (x y : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (point : RawPoint (K := F)) (visited : VisitedDouble psi f point) :
    fieldSpecializeHom hom x y (qdoubleHost psi f a point) =
      doubleHost (hom a) (fieldSpecializeHom hom x y point) := by
  classical
  have zStable : point.z = zero ↔
      (fieldSpecializeHom hom x y point).z = 0 := by
    simpa [fieldSpecializeHom] using
      (checked_value_evaluate_zero_iff hom psi f x y root
        curveEquation point.z visited.1).symm
  by_cases hz : point.z = zero
  · have target := zStable.mp hz
    simp [qdoubleHost, hz, doubleHost, target,
      fieldSpecializeHom_qinfinity]
  · have targetZ := mt zStable.mpr hz
    have yStable : point.y = zero ↔
        (fieldSpecializeHom hom x y point).y = 0 := by
      simpa [fieldSpecializeHom] using
        (checked_value_evaluate_zero_iff hom psi f x y root
          curveEquation point.y (visited.2 hz)).symm
    by_cases hy : point.y = zero
    · have targetY := yStable.mp hy
      simp [qdoubleHost, hz, hy, doubleHost, targetY,
        fieldSpecializeHom_qinfinity]
    · have targetY := mt yStable.mpr hy
      simp [qdoubleHost, hz, hy, doubleHost, targetZ, targetY,
        fieldSpecializeHom_qdouble hom psi f a x y root curveEquation]

omit [DecidableEq F] in
theorem fieldSpecializeHom_qaddHost_visited [DecidableEq E]
    (hom : F →+* E) (psi f : F[X]) (a : F)
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : RawPoint (K := F))
    (visited : VisitedAdd psi f left right) :
    fieldSpecializeHom hom x y (qaddHost psi f a left right) =
      SchoofProjective.addHost (hom a)
        (fieldSpecializeHom hom x y left)
        (fieldSpecializeHom hom x y right) := by
  classical
  have leftZ : left.z = zero ↔
      (fieldSpecializeHom hom x y left).z = 0 := by
    simpa [fieldSpecializeHom] using
      (checked_value_evaluate_zero_iff hom psi f x y root
        curveEquation left.z visited.1).symm
  by_cases lz : left.z = zero
  · have target := leftZ.mp lz
    simp [qaddHost, SchoofProjective.addHost, lz, target]
  · have targetL := mt leftZ.mpr lz
    have rightZ : right.z = zero ↔
        (fieldSpecializeHom hom x y right).z = 0 := by
      simpa [fieldSpecializeHom] using
        (checked_value_evaluate_zero_iff hom psi f x y root
          curveEquation right.z (visited.2.1 lz)).symm
    by_cases rz : right.z = zero
    · have targetR := rightZ.mp rz
      simp [qaddHost, SchoofProjective.addHost, lz, rz,
        targetL, targetR]
    · have targetR := mt rightZ.mpr rz
      have crossX : qcrossX psi f left right = zero ↔
          SchoofProjective.crossX (fieldSpecializeHom hom x y left)
            (fieldSpecializeHom hom x y right) = 0 := by
        rw [← evaluate_qcrossX hom psi f x y root curveEquation]
        exact (checked_value_evaluate_zero_iff hom psi f x y root
          curveEquation (qcrossX psi f left right)
          (visited.2.2.1 lz rz)).symm
      by_cases hx : qcrossX psi f left right = zero
      · have targetX := crossX.mp hx
        have crossY : qcrossY psi f left right = zero ↔
            SchoofProjective.crossY (fieldSpecializeHom hom x y left)
              (fieldSpecializeHom hom x y right) = 0 := by
          rw [← evaluate_qcrossY hom psi f x y root curveEquation]
          exact (checked_value_evaluate_zero_iff hom psi f x y root
            curveEquation (qcrossY psi f left right)
            (visited.2.2.2.1 lz rz hx)).symm
        by_cases hy : qcrossY psi f left right = zero
        · have targetY := crossY.mp hy
          have doubled : VisitedDouble psi f left :=
            ⟨visited.1, fun _ => visited.2.2.2.2 lz rz hx hy⟩
          simp [qaddHost, SchoofProjective.addHost, lz, rz, hx, hy,
            targetL, targetR, targetX, targetY,
            fieldSpecializeHom_qdoubleHost_visited hom psi f a x y root
              curveEquation left doubled]
        · have targetY := mt crossY.mpr hy
          simp [qaddHost, SchoofProjective.addHost, lz, rz, hx, hy,
            targetL, targetR, targetX, targetY,
            fieldSpecializeHom_qinfinity]
      · have targetX := mt crossX.mpr hx
        simp [qaddHost, SchoofProjective.addHost, lz, rz, hx,
          targetL, targetR, targetX,
          fieldSpecializeHom_qaddDistinct hom psi f x y root curveEquation]

omit [DecidableEq F] in
theorem fieldSpecializeHom_qscaleLoop [DecidableEq E]
    (hom : F →+* E) (psi f : F[X]) (a : F) (x y : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (scalar : Nat) (acc base : RawPoint (K := F))
    (checked : RunCertificates psi f a scalar acc base) :
    fieldSpecializeHom hom x y (qscaleLoop psi f a scalar acc base) =
      fieldScaleLoop (hom a) scalar
        (fieldSpecializeHom hom x y acc)
        (fieldSpecializeHom hom x y base) := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
      classical
      by_cases empty : scalar = 0
      · subst scalar
        simp [qscaleLoop, fieldScaleLoop]
      · have smaller : scalar / 2 < scalar := by omega
        have steps :
            (if scalar % 2 = 1 then CheckedAdd psi f acc base else True) ∧
            CheckedDouble psi f base ∧
            RunCertificates psi f a (scalar / 2)
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc)
              (qdoubleHost psi f a base) := by
          rw [RunCertificates, dite_eq_right empty] at checked
          exact checked
        have nextBase :
            fieldSpecializeHom hom x y (qdoubleHost psi f a base) =
              doubleHost (hom a) (fieldSpecializeHom hom x y base) :=
          fieldSpecializeHom_qdoubleHost hom psi f a x y root
            curveEquation base steps.2.1
        have nextAcc :
            fieldSpecializeHom hom x y
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc) =
              (if scalar % 2 = 1 then
                SchoofProjective.addHost (hom a)
                  (fieldSpecializeHom hom x y acc)
                  (fieldSpecializeHom hom x y base)
                else fieldSpecializeHom hom x y acc) := by
          by_cases bit : scalar % 2 = 1
          · have tests : CheckedAdd psi f acc base := by
              simpa only [bit, ite_true] using steps.1
            simp only [bit, ite_true]
            exact fieldSpecializeHom_qaddHost hom psi f a x y root
              curveEquation acc base tests
          · simp [bit]
        rw [qscaleLoop, dite_eq_right empty,
          fieldScaleLoop, dite_eq_right empty]
        rw [ih (scalar / 2) smaller _ _ steps.2.2,
          nextAcc, nextBase]

omit [DecidableEq F] in
theorem fieldSpecializeHom_qscalePoint [DecidableEq E]
    (hom : F →+* E) (psi f : F[X]) (a : F) (x y : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (scalar : Nat) (base : RawPoint (K := F))
    (checked : RunCertificates psi f a scalar qinfinity base) :
    fieldSpecializeHom hom x y (qscalePoint psi f a scalar base) =
      fieldScaleLoop (hom a) scalar (infinity : Point E)
        (fieldSpecializeHom hom x y base) := by
  rw [qscalePoint,
    fieldSpecializeHom_qscaleLoop hom psi f a x y root curveEquation
      scalar qinfinity base checked,
    fieldSpecializeHom_qinfinity]

/- The base-field scalar run only needs certificates for tests reached by
    its actual short-circuit branches. -/
omit [DecidableEq F] in
theorem fieldSpecializeHom_qscaleLoop_visited [DecidableEq E]
    (hom : F →+* E) (psi f : F[X]) (a : F) (x y : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (scalar : Nat) (acc base : RawPoint (K := F))
    (visited : VisitedRun psi f a scalar acc base) :
    fieldSpecializeHom hom x y (qscaleLoop psi f a scalar acc base) =
      fieldScaleLoop (hom a) scalar
        (fieldSpecializeHom hom x y acc)
        (fieldSpecializeHom hom x y base) := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
      classical
      by_cases empty : scalar = 0
      · subst scalar
        simp [qscaleLoop, fieldScaleLoop]
      · have smaller : scalar / 2 < scalar := by omega
        have steps :
            (if scalar % 2 = 1 then VisitedAdd psi f acc base else True) ∧
            VisitedDouble psi f base ∧
            VisitedRun psi f a (scalar / 2)
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc)
              (qdoubleHost psi f a base) := by
          rw [VisitedRun, dite_eq_right empty] at visited
          exact visited
        have nextBase :
            fieldSpecializeHom hom x y (qdoubleHost psi f a base) =
              doubleHost (hom a) (fieldSpecializeHom hom x y base) :=
          fieldSpecializeHom_qdoubleHost_visited hom psi f a x y root
            curveEquation base steps.2.1
        have nextAcc :
            fieldSpecializeHom hom x y
              (if scalar % 2 = 1 then qaddHost psi f a acc base else acc) =
              (if scalar % 2 = 1 then
                SchoofProjective.addHost (hom a)
                  (fieldSpecializeHom hom x y acc)
                  (fieldSpecializeHom hom x y base)
                else fieldSpecializeHom hom x y acc) := by
          by_cases bit : scalar % 2 = 1
          · have tests : VisitedAdd psi f acc base := by
              simpa only [bit, ite_true] using steps.1
            simp only [bit, ite_true]
            exact fieldSpecializeHom_qaddHost_visited hom psi f a x y root
              curveEquation acc base tests
          · simp [bit]
        rw [qscaleLoop, dite_eq_right empty,
          fieldScaleLoop, dite_eq_right empty]
        rw [ih (scalar / 2) smaller _ _ steps.2.2,
          nextAcc, nextBase]

omit [DecidableEq F] in
theorem fieldSpecializeHom_qscalePoint_visited [DecidableEq E]
    (hom : F →+* E) (psi f : F[X]) (a : F) (x y : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (scalar : Nat) (base : RawPoint (K := F))
    (visited : VisitedRun psi f a scalar qinfinity base) :
    fieldSpecializeHom hom x y (qscalePoint psi f a scalar base) =
      fieldScaleLoop (hom a) scalar (infinity : Point E)
        (fieldSpecializeHom hom x y base) := by
  rw [qscalePoint,
    fieldSpecializeHom_qscaleLoop_visited hom psi f a x y root curveEquation
      scalar qinfinity base visited,
    fieldSpecializeHom_qinfinity]

omit [DecidableEq F] in
theorem fieldSpecializeHom_qscalePoint_visited_eq_certified_raw
    [DecidableEq E] (hom : F →+* E) (psi f : F[X])
    (a b : F) (x y : E)
    [(Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (scalar : Nat) (base : RawPoint (K := F))
    (certifiedBase :
      Cryptopals.SchoofProjectiveScale.Certified (hom a) (hom b))
    (baseMeaning : fieldSpecializeHom hom x y base = certifiedBase.raw)
    (visited : VisitedRun psi f a scalar qinfinity base) :
    fieldSpecializeHom hom x y (qscalePoint psi f a scalar base) =
      (Cryptopals.SchoofProjectiveScale.scale twoNonzero
        scalar certifiedBase).raw := by
  rw [fieldSpecializeHom_qscalePoint_visited hom psi f a x y root
    curveEquation scalar base visited, baseMeaning]
  simpa [Cryptopals.SchoofProjectiveScale.scale,
    Cryptopals.SchoofProjectiveScale.zero] using
    fieldScaleLoop_eq_certified_raw (hom a) (hom b) twoNonzero scalar
      (Cryptopals.SchoofProjectiveScale.zero (hom a) (hom b))
      certifiedBase

omit [DecidableEq F] in
theorem fieldSpecializeHom_qaffineBase (hom : F →+* E) (x y : E) :
    fieldSpecializeHom hom x y (qaffineBase (K := F)) = ⟨x, y, 1⟩ := by
  apply Point.ext <;>
    simp [fieldSpecializeHom, qaffineBase, evaluateAtHom,
      SchoofTorsionRing.constant, SchoofTorsionRing.ySymbol,
      SchoofTorsionRing.one]

omit [DecidableEq F] in
theorem fieldSpecializeHom_qaffine_scalar_eq_certified_raw
    [DecidableEq E] (hom : F →+* E) (psi : F[X])
    (a b : F) (x y : E)
    [(Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = (SchoofTorsionRing.cubic a b).eval₂ hom x)
    (onCurve :
      (Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).Nonsingular x y)
    (scalar : Nat)
    (checked : RunCertificates psi (SchoofTorsionRing.cubic a b) a
      scalar qinfinity qaffineBase) :
    fieldSpecializeHom hom x y
        (qscalePoint psi (SchoofTorsionRing.cubic a b) a scalar qaffineBase) =
      (Cryptopals.SchoofProjectiveScale.scale twoNonzero scalar
        (Cryptopals.SchoofProjectiveScale.affineCertified
          (hom a) (hom b) x y onCurve)).raw := by
  rw [fieldSpecializeHom_qscalePoint hom psi (SchoofTorsionRing.cubic a b)
    a x y root curveEquation scalar qaffineBase checked]
  have baseMeaning :
      fieldSpecializeHom hom x y (qaffineBase (K := F)) =
        (Cryptopals.SchoofProjectiveScale.affineCertified
          (hom a) (hom b) x y onCurve).raw := by
    simp [fieldSpecializeHom_qaffineBase,
      Cryptopals.SchoofProjectiveScale.affineCertified]
  rw [baseMeaning]
  simpa [Cryptopals.SchoofProjectiveScale.scale,
    Cryptopals.SchoofProjectiveScale.zero] using
    (fieldScaleLoop_eq_certified_raw (hom a) (hom b)
      twoNonzero scalar
      (Cryptopals.SchoofProjectiveScale.zero (hom a) (hom b))
      (Cryptopals.SchoofProjectiveScale.affineCertified
        (hom a) (hom b) x y onCurve))

omit [DecidableEq F] in
theorem decoded_fieldSpecializeHom_qaffine_scalar
    [DecidableEq E] (hom : F →+* E) (psi : F[X])
    (a b : F) (x y : E)
    [(Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = (SchoofTorsionRing.cubic a b).eval₂ hom x)
    (onCurve :
      (Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).Nonsingular x y)
    (scalar : Nat)
    (checked : RunCertificates psi (SchoofTorsionRing.cubic a b) a
      scalar qinfinity qaffineBase) :
    ∃ outputOnCurve : ∀ _h :
        (fieldSpecializeHom hom x y
          (qscalePoint psi (SchoofTorsionRing.cubic a b) a
            scalar qaffineBase)).z ≠ 0,
        (Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).Nonsingular
          ((fieldSpecializeHom hom x y
            (qscalePoint psi (SchoofTorsionRing.cubic a b) a
              scalar qaffineBase)).x /
            (fieldSpecializeHom hom x y
              (qscalePoint psi (SchoofTorsionRing.cubic a b) a
                scalar qaffineBase)).z ^ 2)
          ((fieldSpecializeHom hom x y
            (qscalePoint psi (SchoofTorsionRing.cubic a b) a
              scalar qaffineBase)).y /
            (fieldSpecializeHom hom x y
              (qscalePoint psi (SchoofTorsionRing.cubic a b) a
                scalar qaffineBase)).z ^ 3),
      Cryptopals.SchoofProjectiveGroup.decode (hom a) (hom b)
        (fieldSpecializeHom hom x y
          (qscalePoint psi (SchoofTorsionRing.cubic a b) a
            scalar qaffineBase)) outputOnCurve =
        scalar • WeierstrassCurve.Affine.Point.some x y onCurve := by
  let base := Cryptopals.SchoofProjectiveScale.affineCertified
    (hom a) (hom b) x y onCurve
  let result := Cryptopals.SchoofProjectiveScale.scale twoNonzero scalar base
  have rawEq : fieldSpecializeHom hom x y
      (qscalePoint psi (SchoofTorsionRing.cubic a b) a
        scalar qaffineBase) = result.raw :=
    fieldSpecializeHom_qaffine_scalar_eq_certified_raw hom psi a b x y
      twoNonzero root curveEquation onCurve scalar checked
  have outputOnCurve : ∀ _h :
      (fieldSpecializeHom hom x y
        (qscalePoint psi (SchoofTorsionRing.cubic a b) a
          scalar qaffineBase)).z ≠ 0,
      (Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).Nonsingular
        ((fieldSpecializeHom hom x y
          (qscalePoint psi (SchoofTorsionRing.cubic a b) a
            scalar qaffineBase)).x /
          (fieldSpecializeHom hom x y
            (qscalePoint psi (SchoofTorsionRing.cubic a b) a
              scalar qaffineBase)).z ^ 2)
        ((fieldSpecializeHom hom x y
          (qscalePoint psi (SchoofTorsionRing.cubic a b) a
            scalar qaffineBase)).y /
          (fieldSpecializeHom hom x y
            (qscalePoint psi (SchoofTorsionRing.cubic a b) a
              scalar qaffineBase)).z ^ 3) := by
    rw [rawEq]
    exact result.onCurve
  refine ⟨outputOnCurve, ?_⟩
  have hdecoded : Cryptopals.SchoofProjectiveScale.decoded result =
      scalar • WeierstrassCurve.Affine.Point.some x y onCurve := by
    simpa [result, base,
      Cryptopals.SchoofProjectiveScale.decoded_affineCertified] using
      (Cryptopals.SchoofProjectiveScale.decoded_scale
        twoNonzero scalar base)
  simpa only [rawEq, Cryptopals.SchoofProjectiveScale.decoded] using hdecoded

omit [DecidableEq F] in
theorem fieldSpecializeHom_qaffine_scalar_visited_eq_certified_raw
    [DecidableEq E] (hom : F →+* E) (psi : F[X])
    (a b : F) (x y : E)
    [(Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = (SchoofTorsionRing.cubic a b).eval₂ hom x)
    (onCurve :
      (Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).Nonsingular x y)
    (scalar : Nat)
    (visited : VisitedRun psi (SchoofTorsionRing.cubic a b) a
      scalar qinfinity qaffineBase) :
    fieldSpecializeHom hom x y
        (qscalePoint psi (SchoofTorsionRing.cubic a b) a scalar qaffineBase) =
      (Cryptopals.SchoofProjectiveScale.scale twoNonzero scalar
        (Cryptopals.SchoofProjectiveScale.affineCertified
          (hom a) (hom b) x y onCurve)).raw := by
  rw [fieldSpecializeHom_qscalePoint_visited hom psi
    (SchoofTorsionRing.cubic a b) a x y root curveEquation
    scalar qaffineBase visited]
  have baseMeaning :
      fieldSpecializeHom hom x y (qaffineBase (K := F)) =
        (Cryptopals.SchoofProjectiveScale.affineCertified
          (hom a) (hom b) x y onCurve).raw := by
    simp [fieldSpecializeHom_qaffineBase,
      Cryptopals.SchoofProjectiveScale.affineCertified]
  rw [baseMeaning]
  simpa [Cryptopals.SchoofProjectiveScale.scale,
    Cryptopals.SchoofProjectiveScale.zero] using
    (fieldScaleLoop_eq_certified_raw (hom a) (hom b)
      twoNonzero scalar
      (Cryptopals.SchoofProjectiveScale.zero (hom a) (hom b))
      (Cryptopals.SchoofProjectiveScale.affineCertified
        (hom a) (hom b) x y onCurve))

omit [DecidableEq F] in
theorem decoded_fieldSpecializeHom_qaffine_scalar_visited
    [DecidableEq E] (hom : F →+* E) (psi : F[X])
    (a b : F) (x y : E)
    [(Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = (SchoofTorsionRing.cubic a b).eval₂ hom x)
    (onCurve :
      (Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).Nonsingular x y)
    (scalar : Nat)
    (visited : VisitedRun psi (SchoofTorsionRing.cubic a b) a
      scalar qinfinity qaffineBase) :
    ∃ outputOnCurve : ∀ _h :
        (fieldSpecializeHom hom x y
          (qscalePoint psi (SchoofTorsionRing.cubic a b) a
            scalar qaffineBase)).z ≠ 0,
        (Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).Nonsingular
          ((fieldSpecializeHom hom x y
            (qscalePoint psi (SchoofTorsionRing.cubic a b) a
              scalar qaffineBase)).x /
            (fieldSpecializeHom hom x y
              (qscalePoint psi (SchoofTorsionRing.cubic a b) a
                scalar qaffineBase)).z ^ 2)
          ((fieldSpecializeHom hom x y
            (qscalePoint psi (SchoofTorsionRing.cubic a b) a
              scalar qaffineBase)).y /
            (fieldSpecializeHom hom x y
              (qscalePoint psi (SchoofTorsionRing.cubic a b) a
                scalar qaffineBase)).z ^ 3),
      Cryptopals.SchoofProjectiveGroup.decode (hom a) (hom b)
        (fieldSpecializeHom hom x y
          (qscalePoint psi (SchoofTorsionRing.cubic a b) a
            scalar qaffineBase)) outputOnCurve =
        scalar • WeierstrassCurve.Affine.Point.some x y onCurve := by
  let base := Cryptopals.SchoofProjectiveScale.affineCertified
    (hom a) (hom b) x y onCurve
  let result := Cryptopals.SchoofProjectiveScale.scale twoNonzero scalar base
  have rawEq : fieldSpecializeHom hom x y
      (qscalePoint psi (SchoofTorsionRing.cubic a b) a
        scalar qaffineBase) = result.raw :=
    fieldSpecializeHom_qaffine_scalar_visited_eq_certified_raw
      hom psi a b x y twoNonzero root curveEquation onCurve scalar visited
  have outputOnCurve : ∀ _h :
      (fieldSpecializeHom hom x y
        (qscalePoint psi (SchoofTorsionRing.cubic a b) a
          scalar qaffineBase)).z ≠ 0,
      (Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).Nonsingular
        ((fieldSpecializeHom hom x y
          (qscalePoint psi (SchoofTorsionRing.cubic a b) a
            scalar qaffineBase)).x /
          (fieldSpecializeHom hom x y
            (qscalePoint psi (SchoofTorsionRing.cubic a b) a
              scalar qaffineBase)).z ^ 2)
        ((fieldSpecializeHom hom x y
          (qscalePoint psi (SchoofTorsionRing.cubic a b) a
            scalar qaffineBase)).y /
          (fieldSpecializeHom hom x y
            (qscalePoint psi (SchoofTorsionRing.cubic a b) a
              scalar qaffineBase)).z ^ 3) := by
    rw [rawEq]
    exact result.onCurve
  refine ⟨outputOnCurve, ?_⟩
  have hdecoded : Cryptopals.SchoofProjectiveScale.decoded result =
      scalar • WeierstrassCurve.Affine.Point.some x y onCurve := by
    simpa [result, base,
      Cryptopals.SchoofProjectiveScale.decoded_affineCertified] using
      (Cryptopals.SchoofProjectiveScale.decoded_scale
        twoNonzero scalar base)
  simpa only [rawEq, Cryptopals.SchoofProjectiveScale.decoded] using hdecoded

end Cryptopals.SEAElkiesProjectiveBaseChange
