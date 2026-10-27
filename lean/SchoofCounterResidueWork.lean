import SchoofFreshResidueCollection
import SchoofTwoResidueWork

set_option autoImplicit false

/-! One answer-free residue interface for both actual counter branches.
Two-torsion and fresh odd-prime recovery retain their different programs
and costs. Proof-level conversion of certified primes is not a second
primality test or an assumed successful residue call. -/
namespace Cryptopals.SchoofCounterResidueWork

open SchoofFreshResidueCollection SchoofGeneralFrobenius SchoofPrimeResidue
open SchoofPartialRetryWork SchoofGeneratedRetryWork

inductive Step (p : Nat) [Fact (Nat.Prime p)] where
  | two
  | odd (step : Auxiliary p)

variable {p height : Nat} [Fact (Nat.Prime p)]

def ell : Step p → Nat
  | .two => 2
  | .odd step => step.ell

theorem ell_prime (step : Step p) : Nat.Prime (ell step) := by
  cases step with
  | two => exact Nat.prime_two
  | odd step => exact step.prime

theorem ell_positive (step : Step p) : 0<ell step := (ell_prime step).pos

theorem ell_not_field (step : Step p) (large : 3<p) : ell step≠p := by
  cases step with
  | two => change 2≠p; omega
  | odd step =>
      intro same
      have nonzero := step.primeToField
      change (ell (.odd step) : ZMod p)≠0 at nonzero
      rw [same] at nonzero
      exact nonzero (ZMod.natCast_self p)

def fromPrime (q : Nat) (prime : Nat.Prime q) (different : q≠p) : Step p :=
  if two : q=2 then .two else
    let large : 2<q := by have := prime.two_le; omega
    let odd : q%2=1 := prime.eq_two_or_odd.resolve_left two
    let index : 2*((q-1)/2)+1=q := by omega
    .odd {
      m := (q-1)/2
      positive := by omega
      prime := by rw [index]; exact prime
      primeToField := by
        rw [index]
        exact SchoofOddDegree.auxiliary_prime_nonzero p q prime different
    }

theorem from_prime_ell (q : Nat) (prime : Nat.Prime q) (different : q≠p) :
    ell (fromPrime q prime different)=q := by
  unfold fromPrime
  split
  · rename_i two; exact two.symm
  · rename_i notTwo
    have odd := prime.eq_two_or_odd.resolve_left notTwo
    change 2*((q-1)/2)+1=q
    omega

structure Report where
  result : Option Nat
  work : Nat
  retained : Nat

variable (curve : Curve p height)
variable [(QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic]

noncomputable def compute : Step p → Report
  | .two =>
      let result := SchoofTwoResidueWork.compute curve.csharp p curve.a curve.b
      ⟨some result.value,result.work,0⟩
  | .odd step =>
      let args := parameters curve step
      let result := SchoofFreshOddResidueWork.execute args
      ⟨result.answer,SchoofFreshOddResidueWork.cost args,retained nodePotential result.tree⟩

noncomputable def budget : Step p → Nat
  | .two => SchoofTwoResidueWork.budget height height
  | .odd step => SchoofFreshOddResidueWork.budget (parameters curve step)

theorem complete_cost (step : Step p) : (compute curve step).work+(compute curve step).retained≤budget curve step := by
  cases step with
  | two =>
      simpa only [compute,budget,Nat.add_zero] using SchoofTwoResidueWork.complete_cost curve.csharp p height height
        curve.within curve.a curve.b curve.aBound curve.bBound
  | odd step => exact SchoofFreshOddResidueWork.complete_cost (parameters curve step)

theorem exact_residue (step : Step p) :
    (compute curve step).result=some ((actualTrace p curve.a curve.b%(ell step : Int)).toNat) := by
  cases step with
  | two =>
      have exactValue := SchoofTwoResidueWork.exact_residue curve.csharp p curve.large curve.a curve.b
      exact congrArg some exactValue
  | odd step => exact SchoofFreshOddResidueWork.exact_residue (parameters curve step)

omit [(QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic] in
theorem residue_range (step : Step p) : (actualTrace p curve.a curve.b%(ell step : Int)).toNat<ell step := by
  have positive : (0 : Int)<ell step := by exact_mod_cast ell_positive step
  have bound := Int.emod_lt_of_pos (actualTrace p curve.a curve.b) positive
  omega

noncomputable def expected (step : Step p) : SchoofSourceCRT.Residue :=
  ⟨ell step,(actualTrace p curve.a curve.b%(ell step : Int)).toNat⟩

def CoprimePrefix : List (Step p) → Nat → Prop
  | [],_ => True
  | step::rest,modulus => modulus.Coprime (ell step) ∧ CoprimePrefix rest (modulus*ell step)

omit [(QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic] in
theorem valid_residues (steps : List (Step p)) (modulus : Nat) (valid : CoprimePrefix steps modulus) :
    SchoofSourceCRT.ValidResidues (actualTrace p curve.a curve.b) (steps.map (expected curve)) modulus := by
  induction steps generalizing modulus with
  | nil => trivial
  | cons step rest ih =>
      have positive : (0 : Int)<ell step := by exact_mod_cast ell_positive step
      have nonnegative := Int.emod_nonneg (actualTrace p curve.a curve.b) (ne_of_gt positive)
      exact ⟨ell_prime step,valid.1,residue_range curve step,(Int.toNat_of_nonneg nonnegative).symm,
        ih (modulus*ell step) valid.2⟩

theorem coprime_prefix_of_nodup (steps : List (Step p)) (modulus : Nat)
    (distinct : (steps.map ell).Nodup) (initial : ∀ step∈steps, modulus.Coprime (ell step)) :
    CoprimePrefix steps modulus := by
  induction steps generalizing modulus with
  | nil => trivial
  | cons step rest ih =>
      have separated := List.nodup_cons.mp distinct
      refine ⟨initial step List.mem_cons_self,ih (modulus*ell step) separated.2 ?_⟩
      intro other member
      have different : ell step≠ell other := by
        intro same
        apply separated.1
        rw [same]
        exact List.mem_map_of_mem member
      have primePair : (ell step).Coprime (ell other) :=
        (ell_prime step).coprime_iff_not_dvd.mpr (by
          intro divides
          exact different ((Nat.prime_dvd_prime_iff_eq (ell_prime step) (ell_prime other)).mp divides))
      exact Nat.coprime_mul_iff_left.mpr ⟨initial other (List.mem_cons_of_mem step member),primePair⟩

end Cryptopals.SchoofCounterResidueWork
