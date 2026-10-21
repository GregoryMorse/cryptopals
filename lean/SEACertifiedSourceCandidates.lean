import SEACertifiedSchoofBridge

set_option autoImplicit false

/-! The certified source-shaped route succeeds for any candidate lists,
including ones supplied by an incorrect or incomplete SEA branch. -/
namespace Cryptopals.SEACertifiedSchoofBridge

open SchoofPrimeSearch SchoofPrimeResidue
open SchoofGeneralFrobenius SchoofPreparedHost
open SEAControllerCertifiedObservations SEAControllerExactCompletion
open SEAControllerFallback SchoofSourceCRT QuadraticTwistCount

variable {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]

def observationsFromPrimes (candidates : Nat → List Int)
    (selectedPrimes : List Nat) : List Observation :=
  selectedPrimes.map (fun (q : Nat) => ⟨(q : Int), candidates q⟩)

theorem certified_arbitrary_candidates_recover_actual (backend : Backend)
    (p : Nat) [Fact (Nat.Prime p)] [Algebra (ZMod p) K] [CharP K p]
    (a b : Int) [(shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (candidates : Nat → List Int)
    (selectedPrimes : List Nat) (final : Nat)
    (selected : selectPrefix p (2 * p.sqrt + 2)
      (Nat.size (2 * (2 * p.sqrt + 2))) 2 1 = some (selectedPrimes, final)) :
    recover
      (SEAControllerExactCompletion.sourceResidues
        (sourceResidueInt (K := K) backend p a b largeField)
        (certifyAll (sourceResidueInt (K := K) backend p a b largeField)
          (observationsFromPrimes candidates selectedPrimes)))
      (2 * p.sqrt + 2) (2 * p.sqrt + 2) =
        some (actualTrace p a b) := by
  apply certified_source_recovers_actual (K := K) backend p a b largeField
    (observationsFromPrimes candidates selectedPrimes) selectedPrimes final selected
  simp [observationsFromPrimes, List.map_map, Function.comp_def]

end Cryptopals.SEACertifiedSchoofBridge
