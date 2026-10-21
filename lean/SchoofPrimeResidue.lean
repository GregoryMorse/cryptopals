import SchoofRawAttempt
import SchoofGeneralTorsion
import SchoofGeneralFrobenius

/-! Uniform per-prime source recovery from manually generated coefficients.
The program takes no trace, order, successful-scan certificate or geometry
callback; its theorem derives geometry from the actual curve cardinality. -/
namespace Cryptopals.SchoofPrimeResidue

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofSourceArrayEncoding
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofGeneralFrobenius
open Cryptopals.SchoofFrobeniusTransport

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

omit [DecidableEq K] [IsAlgClosed K] in
theorem short_curve_isElliptic (p : Nat) [Fact (Nat.Prime p)] [Algebra (ZMod p) K]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic] :
    (shortCurve (a : K) (b : K)).IsElliptic := by
  rw [← prime_curve_baseChange p a b]
  infer_instance

omit [DecidableEq K] [IsAlgClosed K] in
theorem two_nonzero (p : Nat) [Fact (Nat.Prime p)] [CharP K p]
    (largeField : 3 < p) : (2 : K) ≠ 0 := by
  intro zero
  have divides := (CharP.cast_eq_zero_iff K p 2).mp zero
  have bound := Nat.le_of_dvd (by decide : 0 < 2) divides
  omega

structure Auxiliary (p : Nat) [Fact (Nat.Prime p)] where
  m : Nat
  positive : 0 < m
  prime : Nat.Prime (2 * m + 1)
  primeToField : ((2 * m + 1 : Nat) : ZMod p) ≠ 0

def Auxiliary.ell {p : Nat} [Fact (Nat.Prime p)] (step : Auxiliary p) : Nat :=
  2 * step.m + 1

noncomputable def residue (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (step : Auxiliary p) : Option (Nat × Nat × Nat) :=
  letI := short_curve_isElliptic (K := K) p a b
  letI : (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic :=
    inferInstanceAs ((shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic)
  let squarefree := SchoofGeneralTorsion.division_polynomial_squarefree p a b
    step.ell step.primeToField
  let run := SchoofRawAttempt.oddAttempt backend p a b step.m
    (two_nonzero (K := K) p largeField) squarefree
  SchoofGeneratedRetry.execute backend p a b step.ell run

theorem residue_correct (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (step : Auxiliary p) :
    let degree := (step.ell ^ 2 - 1) / 2
    ∃ attempts tests,
      residue (K := K) backend p a b largeField step =
        some ((actualTrace p a b % (step.ell : Int)).toNat, attempts, tests) ∧
      attempts ≤ 4 * degree - 1 ∧
      tests ≤ (4 * degree - 1) * (8 * Nat.size (p % step.ell) + 10 * step.ell) := by
  have := short_curve_isElliptic (K := K) p a b
  have : (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic :=
    inferInstanceAs ((shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic)
  have odd : p % 2 = 1 := (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by omega)
  have ellPositive : 0 < step.ell := by simp [Auxiliary.ell]
  have actualBound : (actualTrace p a b % (step.ell : Int)).toNat < step.ell := by
    have bound := Int.emod_lt_of_pos (actualTrace p a b)
      (by exact_mod_cast ellPositive : (0 : Int) < step.ell)
    omega
  have squarefree := SchoofGeneralTorsion.division_polynomial_squarefree p a b
    step.ell step.primeToField
  have geometry := SchoofDivisionRoots.geometry_from_group_scan p (algebraMap (ZMod p) K)
    a b step.ell (actualTrace p a b % (step.ell : Int)).toNat step.prime (by simp [Auxiliary.ell])
    (actual_group_scan p a b step.ell ellPositive)
  exact SchoofRawAttempt.generated_odd_retry_with_budgets backend p a b step.m
    (actualTrace p a b % (step.ell : Int)).toNat largeField odd (two_nonzero (K := K) p largeField)
    actualBound squarefree geometry step.positive step.primeToField

end Cryptopals.SchoofPrimeResidue
