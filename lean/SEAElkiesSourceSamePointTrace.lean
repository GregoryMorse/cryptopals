import SEAElkiesSourceBranchTrace
import SEAElkiesEigenvalue

set_option autoImplicit false

/-! The six exits of Python/C# `same_point`/`SamePoint`. Both infinity
coordinates are checked before the first branch, followed by the exact
reversed x and y differences computed by the host. -/
namespace Cryptopals.SEAElkiesSourceSamePointTrace

open Polynomial SchoofPairProjective
open SchoofTorsionRing (zero)
open SEAElkiesSourceBranchTrace

inductive SameTrace
    {F : Type*} [Field F]
    (psi f : F[X]) (left right : RawPoint (K := F)) : Bool → Prop where
  | bothInfinity
      (leftZ : ValueDecision psi f left.z true)
      (rightZ : ValueDecision psi f right.z true) :
      SameTrace psi f left right true
  | leftInfinity
      (leftZ : ValueDecision psi f left.z true)
      (rightZ : ValueDecision psi f right.z false) :
      SameTrace psi f left right false
  | rightInfinity
      (leftZ : ValueDecision psi f left.z false)
      (rightZ : ValueDecision psi f right.z true) :
      SameTrace psi f left right false
  | differentX
      (leftZ : ValueDecision psi f left.z false)
      (rightZ : ValueDecision psi f right.z false)
      (crossX : ValueDecision psi f
        (qsameCrossX psi f left right) false) :
      SameTrace psi f left right false
  | differentY
      (leftZ : ValueDecision psi f left.z false)
      (rightZ : ValueDecision psi f right.z false)
      (crossX : ValueDecision psi f
        (qsameCrossX psi f left right) true)
      (crossY : ValueDecision psi f
        (qsameCrossY psi f left right) false) :
      SameTrace psi f left right false
  | equal
      (leftZ : ValueDecision psi f left.z false)
      (rightZ : ValueDecision psi f right.z false)
      (crossX : ValueDecision psi f
        (qsameCrossX psi f left right) true)
      (crossY : ValueDecision psi f
        (qsameCrossY psi f left right) true) :
      SameTrace psi f left right true

theorem SameTrace.visited
    {F : Type*} [Field F]
    {psi f : F[X]} {left right : RawPoint (K := F)}
    {result : Bool} (trace : SameTrace psi f left right result) :
    VisitedSameSource psi f left right := by
  cases trace with
  | bothInfinity leftZ rightZ =>
      refine ⟨leftZ.checked, rightZ.checked, ?_, ?_⟩
      · intro nonzero _
        exact (nonzero leftZ.true_eq).elim
      · intro nonzero _ _
        exact (nonzero leftZ.true_eq).elim
  | leftInfinity leftZ rightZ =>
      refine ⟨leftZ.checked, rightZ.checked, ?_, ?_⟩
      · intro nonzero _
        exact (nonzero leftZ.true_eq).elim
      · intro nonzero _ _
        exact (nonzero leftZ.true_eq).elim
  | rightInfinity leftZ rightZ =>
      refine ⟨leftZ.checked, rightZ.checked, ?_, ?_⟩
      · intro _ nonzero
        exact (nonzero rightZ.true_eq).elim
      · intro _ nonzero _
        exact (nonzero rightZ.true_eq).elim
  | differentX leftZ rightZ crossX =>
      refine ⟨leftZ.checked, rightZ.checked,
        (fun _ _ => crossX.checked), ?_⟩
      intro _ _ equal
      exact (crossX.false_ne equal).elim
  | differentY leftZ rightZ crossX crossY =>
      exact ⟨leftZ.checked, rightZ.checked,
        (fun _ _ => crossX.checked),
        (fun _ _ _ => crossY.checked)⟩
  | equal leftZ rightZ crossX crossY =>
      exact ⟨leftZ.checked, rightZ.checked,
        (fun _ _ => crossX.checked),
        (fun _ _ _ => crossY.checked)⟩

theorem SameTrace.result_iff
    {F : Type*} [Field F]
    {psi f : F[X]} {left right : RawPoint (K := F)}
    {result : Bool} (trace : SameTrace psi f left right result) :
    qsamePointSource psi f left right ↔ result = true := by
  cases trace with
  | bothInfinity leftZ rightZ =>
      simp [qsamePointSource, leftZ.true_eq, rightZ.true_eq]
  | leftInfinity leftZ rightZ =>
      simp [qsamePointSource, leftZ.true_eq, rightZ.false_ne]
  | rightInfinity leftZ rightZ =>
      simp [qsamePointSource, leftZ.false_ne, rightZ.true_eq]
  | differentX leftZ rightZ crossX =>
      simp [qsamePointSource, leftZ.false_ne, rightZ.false_ne,
        crossX.false_ne]
  | differentY leftZ rightZ crossX crossY =>
      simp [qsamePointSource, leftZ.false_ne, rightZ.false_ne,
        crossX.true_eq, crossY.false_ne]
  | equal leftZ rightZ crossX crossY =>
      simp [qsamePointSource, leftZ.false_ne, rightZ.false_ne,
        crossX.true_eq, crossY.true_eq]

theorem SameTrace.fieldSpecialize_iff
    {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (x y : F)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := F)) (result : Bool)
    (trace : SameTrace psi f left right result) :
    result = true ↔
      Cryptopals.SchoofProjective.samePoint
        (fieldSpecialize x y left) (fieldSpecialize x y right) := by
  rw [← qsamePointSource_iff_fieldSpecialize psi f x y root
    curveEquation left right trace.visited]
  exact trace.result_iff.symm

/-- A returned comparison bit is equality of the actual certified curve
points after specializing at a torsion root. This is the sign-sensitive
observation used by the Elkies eigenvalue scan. -/
theorem SameTrace.decoded_iff
    {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (a b x y : F)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := F))
    (certifiedLeft certifiedRight :
      Cryptopals.SchoofProjectiveScale.Certified a b)
    (leftMeaning : fieldSpecialize x y left = certifiedLeft.raw)
    (rightMeaning : fieldSpecialize x y right = certifiedRight.raw)
    (result : Bool) (trace : SameTrace psi f left right result) :
    result = true ↔
      Cryptopals.SchoofProjectiveScale.decoded certifiedLeft =
        Cryptopals.SchoofProjectiveScale.decoded certifiedRight := by
  rw [trace.fieldSpecialize_iff psi f x y root curveEquation
    left right result]
  rw [leftMeaning, rightMeaning]
  exact Cryptopals.SchoofProjectiveGroup.samePoint_iff_decode_eq
    a b certifiedLeft.raw certifiedRight.raw
    certifiedLeft.onCurve certifiedRight.onCurve

/-- The positive result of one source-shaped, sign-sensitive comparison
gives the actual elliptic-curve trace residue, once the checked operands
denote Frobenius and the selected signed scalar multiple. -/
theorem source_signed_match_implies_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (a b : Int)
    {K : Type*} [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).IsElliptic]
    (point : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point)
    (eigenvalue : Int) (order : addOrderOf point = ell)
    (distinct : (p : ZMod ell) ≠ 0)
    (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := K))
    (certifiedLeft certifiedRight :
      Cryptopals.SchoofProjectiveScale.Certified (a : K) (b : K))
    (leftMeaning : fieldSpecialize x y left = certifiedLeft.raw)
    (rightMeaning : fieldSpecialize x y right = certifiedRight.raw)
    (frobeniusMeaning :
      Cryptopals.SchoofProjectiveScale.decoded certifiedLeft =
        SchoofFrobeniusPoint.shortCurveFrobenius a b p point)
    (scalarMeaning :
      Cryptopals.SchoofProjectiveScale.decoded certifiedRight =
        eigenvalue • point)
    (matched : SameTrace psi f left right true) :
    (SchoofGeneralFrobenius.actualTrace p a b : ZMod ell) =
      (eigenvalue : ZMod ell) +
        (p : ZMod ell) / (eigenvalue : ZMod ell) := by
  have equal := (matched.decoded_iff psi f (a : K) (b : K) x y
    root curveEquation left right certifiedLeft certifiedRight
    leftMeaning rightMeaning true).mp rfl
  have eigen : SchoofFrobeniusPoint.shortCurveFrobenius a b p point =
      eigenvalue • point := by
    rw [← frobeniusMeaning, ← scalarMeaning]
    exact equal
  exact SEAElkiesEigenvalue.short_curve_trace_from_signed_eigenvalue
    p ell a b point eigenvalue order eigen distinct

end Cryptopals.SEAElkiesSourceSamePointTrace
