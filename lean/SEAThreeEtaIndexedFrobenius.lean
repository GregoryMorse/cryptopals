import SEAThreeEtaIndexedNorm

set_option autoImplicit false

/-! The generic level-three algebraic norm and one-step Frobenius
permutation in the Atkin host's `Option (ZMod 3)` index shape. Matching
this permutation with the matrix computed from a chosen torsion basis
is the remaining matrix bridge. -/
namespace Cryptopals.SEAThreeEtaIndexedFrobenius

open Polynomial
open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeGenericAutomorphism
open Cryptopals.SEAThreeOrderThreeLines
open Cryptopals.SEAThreeEtaLineBijection
open Cryptopals.SEAThreeFrobeniusPoint
open Cryptopals.SEAThreeFiniteFrobenius
open Cryptopals.SEAThreeEtaIndexedNorm

noncomputable def etaIndex
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728)
    (s : Option (ZMod 3)) : Ω K :=
  (etaOfLine (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
    two three notZero not1728
    (optionLineEquiv _ _ two three notZero not1728 s)).1

noncomputable def indexFrobenius
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728) :
    Option (ZMod 3) ≃ Option (ZMod 3) :=
  ((optionLineEquiv _ _ two three notZero not1728).trans
    (lineEquiv _ _ (qFrobenius K)
      (qFrobenius_fix K a) (qFrobenius_fix K b))).trans
    (optionLineEquiv _ _ two three notZero not1728).symm

theorem etaIndex_frobenius
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728)
    (s : Option (ZMod 3)) :
    etaIndex a b two three notZero not1728
      (indexFrobenius a b two three notZero not1728 s) =
        (etaIndex a b two three notZero not1728 s) ^ Fintype.card K := by
  have law := eta_line_q_frobenius a b two three notZero not1728
    (optionLineEquiv _ _ two three notZero not1728 s)
  simpa [etaIndex, indexFrobenius] using law

theorem etaIndex_norm
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [baseElliptic : (shortModel a b).IsElliptic]
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728) :
    (relationFiber (shortModel a b).j).map (algebraMap K (Ω K)) =
      ∏ s : Option (ZMod 3),
        (X - C (etaIndex a b two three notZero not1728 s)) := by
  exact base_field_indexed_eta_norm a b two three notZero not1728

end Cryptopals.SEAThreeEtaIndexedFrobenius
