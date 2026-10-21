import SEACertifiedSourceCandidates

set_option autoImplicit false

/-! The certified controller's literal finish guard checks direct membership
of the canonical trace residue in every stored candidate list. The modeled
source Schoof calculation supplies canonical values at selected primes. -/
namespace Cryptopals.SEACertifiedHostFinish

open SchoofPrimeSearch SchoofPrimeResidue
open SchoofGeneralFrobenius SchoofPreparedHost
open SEAControllerCertifiedObservations SEAControllerExactCompletion
open SEAControllerFallback SchoofSourceCRT QuadraticTwistCount
open SEACertifiedSchoofBridge

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

theorem selected_source_finish_guard (backend : Backend) (p : Nat)
    [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (candidates : Nat → List Int)
    (selectedPrimes : List Nat) (final : Nat)
    (selected : selectPrefix p (2 * p.sqrt + 2)
      (Nat.size (2 * (2 * p.sqrt + 2))) 2 1 = some (selectedPrimes, final)) :
    ∀ o ∈ refineAll (sourceResidueInt (K := K) backend p a b largeField)
        (certifyAll (sourceResidueInt (K := K) backend p a b largeField)
          (observationsFromPrimes candidates selectedPrimes)),
      actualTrace p a b % o.ell ∈ o.candidates := by
  obtain ⟨found, finish, returned, valid, _, _, _⟩ :=
    default_prefix_exists p (2 * p.sqrt + 2)
  have pairEq : (found, finish) = (selectedPrimes, final) :=
    Option.some.inj (returned.symm.trans selected)
  have foundEq : found = selectedPrimes := congrArg Prod.fst pairEq
  have validSelected : ValidPrefix p 2 1 selectedPrimes := by
    simpa [← foundEq] using valid
  apply certified_refined_finish_guard (actualTrace p a b)
    (sourceResidueInt (K := K) backend p a b largeField)
    (observationsFromPrimes candidates selectedPrimes)
  intro o member
  obtain ⟨q, memberQ, rfl⟩ := List.mem_map.mp member
  obtain ⟨prime, large, distinct⟩ :=
    valid_prefix_member p 2 1 selectedPrimes (by decide) validSelected q memberQ
  have computed := source_residue_exact (K := K) backend p a b largeField
    q prime large distinct
  simpa [sourceResidueInt] using computed.symm

end Cryptopals.SEACertifiedHostFinish
