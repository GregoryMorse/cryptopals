import SEAControllerCertifiedObservations
import SchoofAuxiliaryPrefix

set_option autoImplicit false

/-! The certified SEA controller's independent residue is the existing
general, source-shaped Schoof computation. The exact-prime selector proves
that every observed modulus is a supported odd auxiliary prime. This is a
mathematical/source-model bridge; literal Python/C# execution refinement
remains separate. -/
namespace Cryptopals.SEACertifiedSchoofBridge

open SchoofPrimeSearch SchoofPrimeResidue SchoofAuxiliaryPrefix
open SchoofGeneralFrobenius SchoofPreparedHost
open SEAControllerCertifiedObservations SEAControllerExactCompletion
open SEAControllerFallback SchoofSourceCRT QuadraticTwistCount

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

noncomputable def sourceResidue (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (q : Nat) : Nat :=
  match toAuxiliary p q with
  | none => 0
  | some step =>
      match SchoofPrimeResidue.residue (K := K) backend p a b largeField step with
      | none => 0
      | some (value, _, _) => value

noncomputable def sourceResidueInt (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (ell : Int) : Int :=
  sourceResidue (K := K) backend p a b largeField ell.toNat

theorem source_residue_exact (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (q : Nat)
    (prime : Nat.Prime q) (large : 2 < q) (distinct : q ≠ p) :
    (sourceResidue (K := K) backend p a b largeField q : Int) =
      actualTrace p a b % q := by
  obtain ⟨step, converted, index⟩ := to_auxiliary_correct p q prime large distinct
  obtain ⟨attempts, tests, returned, _, _⟩ :=
    SchoofPrimeResidue.residue_correct (K := K) backend p a b largeField step
  have value : sourceResidue (K := K) backend p a b largeField q =
      (actualTrace p a b % (step.ell : Int)).toNat := by
    simp [sourceResidue, converted, returned]
  have nonnegative : 0 ≤ actualTrace p a b % (q : Int) :=
    Int.emod_nonneg _ (by omega)
  rw [value, index, Int.toNat_of_nonneg nonnegative]

theorem valid_prefix_member (p previous modulus : Nat) (values : List Nat)
    (large : 2 ≤ previous)
    (valid : ValidPrefix p previous modulus values)
    (q : Nat) (member : q ∈ values) :
    Nat.Prime q ∧ 2 < q ∧ q ≠ p := by
  induction values generalizing previous modulus with
  | nil => simp at member
  | cons head tail ih =>
      rcases valid with ⟨prime, larger, _, distinct, _, restValid⟩
      rcases List.mem_cons.mp member with equal | inTail
      · subst q
        exact ⟨prime, by omega, distinct⟩
      · exact ih head (modulus * head) (by omega) restValid inTail

/-- For the source-shaped Python or C# Schoof model, every checked SEA
observation on the bounded selected prime prefix is exact. Consequently the
certified SEA fallback reconstructs the actual trace without an independent
Schoof-residue or SEA-geometry hypothesis. -/
theorem certified_source_recovers_actual (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p)
    (observations : List Observation) (selectedPrimes : List Nat) (final : Nat)
    (selected : selectPrefix p (2 * p.sqrt + 2)
      (Nat.size (2 * (2 * p.sqrt + 2))) 2 1 = some (selectedPrimes, final))
    (samePrefix : observations.map (fun o => o.ell.toNat) = selectedPrimes) :
    recover
      (SEAControllerExactCompletion.sourceResidues
        (sourceResidueInt (K := K) backend p a b largeField)
        (certifyAll (sourceResidueInt (K := K) backend p a b largeField)
          observations))
      (2 * p.sqrt + 2) (2 * p.sqrt + 2) =
        some (actualTrace p a b) := by
  obtain ⟨found, finish, returned, valid, _, _, _⟩ :=
    default_prefix_exists p (2 * p.sqrt + 2)
  have pairEq : (found, finish) = (selectedPrimes, final) :=
    Option.some.inj (returned.symm.trans selected)
  have foundEq : found = selectedPrimes := congrArg Prod.fst pairEq
  have validSelected : ValidPrefix p 2 1 selectedPrimes := by
    simpa [← foundEq] using valid
  have positive : ∀ o ∈ observations, 0 < o.ell := by
    intro o member
    have memberQ : o.ell.toNat ∈ selectedPrimes := by
      rw [← samePrefix]
      exact List.mem_map.mpr ⟨o, member, rfl⟩
    have large :=
      (valid_prefix_member p 2 1 selectedPrimes (by decide) validSelected
        o.ell.toNat memberQ).2.1
    omega
  have exact : ∀ o ∈ observations,
      actualTrace p a b % o.ell =
        sourceResidueInt (K := K) backend p a b largeField o.ell % o.ell := by
    intro o member
    have memberQ : o.ell.toNat ∈ selectedPrimes := by
      rw [← samePrefix]
      exact List.mem_map.mpr ⟨o, member, rfl⟩
    obtain ⟨prime, large, distinct⟩ :=
      valid_prefix_member p 2 1 selectedPrimes (by decide) validSelected
        o.ell.toNat memberQ
    have castQ : (o.ell.toNat : Int) = o.ell :=
      Int.toNat_of_nonneg (le_of_lt (positive o member))
    have computed := source_residue_exact (K := K) backend p a b largeField
      o.ell.toNat prime large distinct
    have sourceEq : sourceResidueInt (K := K) backend p a b largeField o.ell =
        actualTrace p a b % o.ell := by
      simpa only [sourceResidueInt, castQ] using computed
    rw [sourceEq]
    simp
  have hasse := actual_trace_hasse p a b
  have interval := SchoofTraceReduction.hasse_stopping_interval p
    (actualTrace p a b) hasse
  have accepted := SchoofTraceReduction.hasse_integer_sqrt_bound p
    (actualTrace p a b) hasse
  exact selected_prefix_certified_recovers_actual
    (actualTrace p a b) (sourceResidueInt (K := K) backend p a b largeField)
    p (2 * p.sqrt + 2) observations selectedPrimes final selected
    samePrefix positive exact (by simpa using interval.1)
    (by simpa using interval.2) (by omega)

end Cryptopals.SEACertifiedSchoofBridge
