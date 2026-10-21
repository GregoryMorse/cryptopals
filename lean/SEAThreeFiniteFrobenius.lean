import SEAThreeFrobeniusPoint
import Mathlib.FieldTheory.Finite.Basic
import Mathlib.FieldTheory.IsAlgClosed.AlgebraicClosure

set_option autoImplicit false

/-! The actual q-power Frobenius permutation of generic level-three
cyclic kernels over the algebraic closure of a finite base field, and
its corresponding action on eta coordinates. -/
namespace Cryptopals.SEAThreeFiniteFrobenius

open Cryptopals.SEAThreeGenericAutomorphism
open Cryptopals.SEAThreeOrderThreeLines
open Cryptopals.SEAThreeEtaLineBijection
open Cryptopals.SEAThreeFrobeniusPoint

abbrev Ω (K : Type*) [Field K] := AlgebraicClosure K

noncomputable def qFrobenius
    (K : Type*) [Field K] [Fintype K] : Ω K ≃+* Ω K :=
  (FiniteField.frobeniusAlgEquivOfAlgebraic K (Ω K)).toRingEquiv

theorem qFrobenius_fix
    (K : Type*) [Field K] [Fintype K] (c : K) :
    qFrobenius K (algebraMap K (Ω K) c) = algebraMap K (Ω K) c := by
  exact (FiniteField.frobeniusAlgEquivOfAlgebraic K (Ω K)).commutes c

theorem eta_line_q_frobenius
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728)
    (L : OrderThreeLines (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).toAffine.Point) :
    (etaOfLine (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
      two three notZero not1728
      (lineEquiv _ _ (qFrobenius K)
        (qFrobenius_fix K a) (qFrobenius_fix K b) L)).1 =
      (etaOfLine (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
        two three notZero not1728 L).1 ^ Fintype.card K := by
  have naturality := eta_line_field_automorphism
    (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
    two three notZero not1728 (qFrobenius K)
    (qFrobenius_fix K a) (qFrobenius_fix K b) L
  simpa [qFrobenius, FiniteField.coe_frobeniusAlgEquivOfAlgebraic] using naturality

theorem eta_root_q_frobenius
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728)
    (h : (Cryptopals.SEAThreeEtaParameter.relationFiber
      (shortModel (algebraMap K (Ω K) a)
        (algebraMap K (Ω K) b)).j).rootSet (Ω K)) :
    ((etaRootLineEquiv (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b) two three notZero not1728).symm
      (lineEquiv _ _ (qFrobenius K)
        (qFrobenius_fix K a) (qFrobenius_fix K b)
        (etaRootLineEquiv (algebraMap K (Ω K) a)
          (algebraMap K (Ω K) b) two three notZero not1728 h))).1 =
      h.1 ^ Fintype.card K := by
  have law := eta_line_q_frobenius a b two three notZero not1728
    (etaRootLineEquiv (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b) two three notZero not1728 h)
  simpa [etaOfLine] using law

/-- The finite-field Frobenius permutation of the four generic eta
roots, constructed from its actual action on cyclic source kernels. -/
noncomputable def etaRootFrobenius
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728) :
    (Cryptopals.SEAThreeEtaParameter.relationFiber
      (shortModel (algebraMap K (Ω K) a)
        (algebraMap K (Ω K) b)).j).rootSet (Ω K) ≃
    (Cryptopals.SEAThreeEtaParameter.relationFiber
      (shortModel (algebraMap K (Ω K) a)
        (algebraMap K (Ω K) b)).j).rootSet (Ω K) :=
  ((etaRootLineEquiv (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b) two three notZero not1728).trans
    (lineEquiv _ _ (qFrobenius K)
      (qFrobenius_fix K a) (qFrobenius_fix K b))).trans
    (etaRootLineEquiv (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b) two three notZero not1728).symm

theorem etaRootFrobenius_apply
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728)
    (h : (Cryptopals.SEAThreeEtaParameter.relationFiber
      (shortModel (algebraMap K (Ω K) a)
        (algebraMap K (Ω K) b)).j).rootSet (Ω K)) :
    (etaRootFrobenius a b two three notZero not1728 h).1 =
      h.1 ^ Fintype.card K := by
  exact eta_root_q_frobenius a b two three notZero not1728 h

end Cryptopals.SEAThreeFiniteFrobenius
