import Rsa39ReportedFaultUnion
import Rsa39MillerRabinHost

/-!
A successfully sampled recheck cannot reject a genuine prime. A recheck
abort after `some` is thus evidence of an earlier accepted composite factor,
distinct from the sampler-`none` fault already budgeted separately.
-/

namespace Cryptopals.Rsa39RecheckComposite

open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39MillerRabinHost
open Cryptopals.Rsa39SourceCursor

theorem recheckFirst_some_abort_implies_composite
    (round firstWord secondWord used value : Nat)
    (hRange : value < candidateWord firstWord - 3)
    (hAbort : keyPhaseStep witnessPass
      (.recheckFirst round firstWord secondWord used)
      (some value) = .aborted) :
    ¬Nat.Prime (candidateWord firstWord) := by
  intro hPrime
  have hPass := prime_sample_always_accepted firstWord
    ⟨value, hRange⟩ hPrime
  simp only [witnessAccepted] at hPass
  simp [keyPhaseStep, hPass] at hAbort
  split_ifs at hAbort

theorem recheckSecond_some_abort_implies_composite
    (round firstWord secondWord used value : Nat)
    (hRange : value < candidateWord secondWord - 3)
    (hAbort : keyPhaseStep witnessPass
      (.recheckSecond round firstWord secondWord used)
      (some value) = .aborted) :
    ¬Nat.Prime (candidateWord secondWord) := by
  intro hPrime
  have hPass := prime_sample_always_accepted secondWord
    ⟨value, hRange⟩ hPrime
  simp only [witnessAccepted] at hPass
  simp [keyPhaseStep, hPass] at hAbort
  split_ifs at hAbort

end Cryptopals.Rsa39RecheckComposite
