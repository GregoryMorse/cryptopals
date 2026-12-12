import PaddingOracleTrace48
import PaddingPublicIntervalReadout47
import PaddingOracleRsa48

set_option autoImplicit false

namespace Cryptopals.PaddingOracleEarlyFixture48

open PaddingOracleTrace48 PaddingOracleSourceTrace CompletePaddingOracle
open PaddingPublicCandidateReadout47 PaddingPublicIntervalReadout47
open ModularArithmetic RSABroadcast

private theorem valid_prefix (message modulus b : Int) (final state : State)
    (trace : List Step) (count : Nat)
    (valid : TraceValid message modulus b final state trace) :
    TraceValid message modulus b
      ((trace.take count).foldl nextState state) state (trace.take count) := by
  induction count generalizing state trace with
  | zero => simp [TraceValid]
  | succ count ih =>
      cases trace with
      | nil => simp [TraceValid]
      | cons step rest =>
          change StepValid message modulus b state step ∧
            TraceValid message modulus b
              ((rest.take count).foldl nextState (nextState state step))
              (nextState state step) (rest.take count)
          exact ⟨valid.1, ih (nextState state step) rest valid.2⟩

/-- The source certificate's prefix before the final, now unnecessary query band. -/
def earlySteps : List Step := steps.take 735

def earlyState : State := earlySteps.foldl nextState initial

theorem early_trace_valid :
    TraceValid concreteConforming concreteN concreteB earlyState initial earlySteps :=
  valid_prefix concreteConforming concreteN concreteB final initial steps 735
    certificate_valid

set_option maxRecDepth 100000 in
theorem early_queries : earlyState.queries = 124069 := by
  decide +kernel

set_option maxRecDepth 100000 in
theorem early_intervals :
    earlyState.intervals =
      [((concreteConforming : Int), (concreteConforming : Int) + 2)] := by
  decide +kernel

theorem early_three_candidates : intervalTotal earlyState.intervals = 3 := by
  rw [early_intervals]
  decide +kernel

set_option maxRecDepth 100000 in
theorem early_public_readout :
    (checkedReadout concreteN 3
      (powMod concreteConforming 3 concreteN)
      (intervalCandidateList concreteN earlyState.intervals)).1.map Fin.val =
        some concreteConforming ∧
    (checkedReadout concreteN 3
      (powMod concreteConforming 3 concreteN)
      (intervalCandidateList concreteN earlyState.intervals)).2 = 1 := by
  rw [early_intervals]
  decide +kernel

theorem blinded_ciphertext_eq :
    concreteCiphertext * powMod 3 3 concreteN % concreteN =
      powMod concreteConforming 3 concreteN := by
  decide +kernel

theorem early_public_readout_source_ciphertext :
    (checkedReadout concreteN 3
      (concreteCiphertext * powMod 3 3 concreteN % concreteN)
      (intervalCandidateList concreteN earlyState.intervals)).1.map Fin.val =
        some concreteConforming ∧
    (checkedReadout concreteN 3
      (concreteCiphertext * powMod 3 3 concreteN % concreteN)
      (intervalCandidateList concreteN earlyState.intervals)).2 = 1 := by
  rw [blinded_ciphertext_eq]
  exact early_public_readout

theorem early_unblinds_to_plaintext :
    concreteConforming * inverseNat 3 concreteN % concreteN =
      concretePlaintext :=
  PaddingOracleRsa48.fixture_unblinds

end Cryptopals.PaddingOracleEarlyFixture48
