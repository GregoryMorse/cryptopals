import SchoofPrimeResidue
import SchoofSourceCRT

/-! Collect source-computed residues and reconstruct actual cardinality
using manual CRT. Input supplies a sufficiently wide pairwise-coprime
auxiliary-prime prefix; automatic prefix selection is a separate gate. -/
namespace Cryptopals.SchoofGeneralSource

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofGeneralFrobenius
open Cryptopals.SchoofPrimeResidue

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

noncomputable def collect (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) : List (Auxiliary p) → Option (List SchoofSourceCRT.Residue)
  | [] => some []
  | step :: rest => do
      let (value, _, _) ← residue (K := K) backend p a b largeField step
      let tail ← collect backend p a b largeField rest
      some (⟨step.ell, value⟩ :: tail)

def CoprimePrefix {p : Nat} [Fact (Nat.Prime p)] : List (Auxiliary p) → Nat → Prop
  | [], _ => True
  | step :: rest, modulus => modulus.Coprime step.ell ∧ CoprimePrefix rest (modulus * step.ell)

theorem collect_correct (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (steps : List (Auxiliary p)) (modulus : Nat)
    (coprime : CoprimePrefix steps modulus) :
    ∃ output, collect (K := K) backend p a b largeField steps = some output ∧
      SchoofSourceCRT.ValidResidues (actualTrace p a b) output modulus ∧
      output.map SchoofSourceCRT.Residue.ell = steps.map Auxiliary.ell := by
  induction steps generalizing modulus with
  | nil => exact ⟨[], rfl, trivial, rfl⟩
  | cons step rest ih =>
    obtain ⟨primeCoprime, restCoprime⟩ := coprime
    obtain ⟨attempts, tests, returned, _, _⟩ := residue_correct (K := K) backend p a b largeField step
    obtain ⟨tail, tailReturned, tailValid, tailModuli⟩ := ih (modulus * step.ell) restCoprime
    have ellPositive : 0 < step.ell := by simp [Auxiliary.ell]
    have ellIntPositive : (0 : Int) < step.ell := by exact_mod_cast ellPositive
    have nonnegative : 0 ≤ actualTrace p a b % (step.ell : Int) :=
      Int.emod_nonneg _ (ne_of_gt ellIntPositive)
    have bounded : (actualTrace p a b % (step.ell : Int)).toNat < step.ell := by
      have bound := Int.emod_lt_of_pos (actualTrace p a b) ellIntPositive
      omega
    refine ⟨⟨step.ell, (actualTrace p a b % (step.ell : Int)).toNat⟩ :: tail, ?_, ?_, ?_⟩
    · rw [collect, returned]
      simp only [tailReturned]
      rfl
    · exact ⟨step.prime, primeCoprime, bounded, (Int.toNat_of_nonneg nonnegative).symm, tailValid⟩
    · simpa only [List.map_cons] using congrArg (step.ell :: ·) tailModuli

noncomputable def recoverOrder (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (steps : List (Auxiliary p)) : Option Int := do
  let residues ← collect (K := K) backend p a b largeField steps
  let trace ← SchoofSourceCRT.recover residues (2 * p.sqrt + 2) (2 * p.sqrt + 1)
  some ((p : Int) + 1 - trace)

theorem recover_order_correct (backend : Backend) (p : Nat) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) K] [CharP K p] (a b : Int)
    [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (steps : List (Auxiliary p))
    (coprime : CoprimePrefix steps 1)
    (wide : 2 * (2 * p.sqrt + 2) < (steps.map Auxiliary.ell).prod) :
    recoverOrder (K := K) backend p a b largeField steps =
      some (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) := by
  obtain ⟨output, returned, valid, moduli⟩ := collect_correct (K := K) backend p a b largeField steps 1 coprime
  have hasse := actual_trace_hasse p a b
  have interval := SchoofTraceReduction.hasse_stopping_interval p (actualTrace p a b) hasse
  have accepted := SchoofTraceReduction.hasse_integer_sqrt_bound p (actualTrace p a b) hasse
  have recovered := SchoofSourceCRT.recover_bounded_trace (actualTrace p a b) output
    (2 * p.sqrt + 2) (2 * p.sqrt + 1) valid (by simpa only [moduli] using wide)
    (by simpa using interval.1) (by simpa using interval.2) accepted
  rw [recoverOrder, returned]
  change (do
    let trace ← SchoofSourceCRT.recover output (2 * p.sqrt + 2) (2 * p.sqrt + 1)
    some ((p : Int) + 1 - trace)) =
      some (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int)
  rw [recovered]
  change some ((p : Int) + 1 - actualTrace p a b) =
    some (Nat.card (shortCurve (a : ZMod p) (b : ZMod p)).Point : Int)
  congr 1
  simp only [actualTrace]
  omega

end Cryptopals.SchoofGeneralSource
