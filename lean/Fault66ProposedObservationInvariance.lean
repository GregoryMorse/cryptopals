import Fault66ProposedHistoryPairs
import Fault66DirectConstructedTrace

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Equality of shared six-bit outputs on a candidate's conservative
proposed-input set preserves the candidate's actual classifier and victim
observation. This is the deterministic observation side of the reached-history
output fiber, independent of any statistical source law. -/
namespace Cryptopals.Fault66ProposedObservationInvariance

open Cryptopals.FaultOracle
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ProposedHistoryPairs
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.Fault66IdealOutcomeCount

private abbrev order := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample

theorem fault_eq_of_proposed_pair
    (frame : SourceFrame) (key : Fin (order - 1))
    (first second : World)
    (agree : ∀ input ∈ proposedInputs frame key,
      first input = second input)
    (pair : Nat × Nat)
    (listed : pair ∈ proposedPairs frame.known (fullBits frame)) :
    faultOf first (pair.1 • scalarPoint key) (pair.2 • scalarPoint key) =
      faultOf second (pair.1 • scalarPoint key) (pair.2 • scalarPoint key) := by
  have member : inputPair pair key ∈ proposedInputs frame key := by
    unfold proposedInputs
    exact Finset.mem_image.mpr ⟨pair, by simpa using listed, rfl⟩
  change decide (first (inputPair pair key) = 0) =
    decide (second (inputPair pair key) = 0)
  rw [agree (inputPair pair key) member]

theorem no_fault_on_trace_eq_of_agreement
    (first second : Nat → Nat → Bool)
    (operations : List (Nat × Nat))
    (agree : ∀ pair ∈ operations,
      first pair.1 pair.2 = second pair.1 pair.2) :
    noFaultOnTrace first operations =
      noFaultOnTrace second operations := by
  induction operations with
  | nil => rfl
  | cons pair rest ih =>
      have head : first pair.1 pair.2 = second pair.1 pair.2 :=
        agree pair (by simp)
      have tail : ∀ item ∈ rest,
          first item.1 item.2 = second item.1 item.2 := by
        intro item member
        exact agree item (by simp [member])
      calc
        noFaultOnTrace first (pair :: rest) =
            ((!(first pair.1 pair.2)) && noFaultOnTrace first rest) := rfl
        _ = ((!(second pair.1 pair.2)) && noFaultOnTrace second rest) := by
          rw [head, ih tail]
        _ = noFaultOnTrace second (pair :: rest) := rfl

theorem oracle_eq_of_proposed_agreement
    (frame : SourceFrame) (key : Fin (order - 1))
    (first second : World)
    (agree : ∀ input ∈ proposedInputs frame key,
      first input = second input)
    (bits : List Bool)
    (traceSubset : ∀ pair ∈ operationTrace 1 bits,
      pair ∈ proposedPairs frame.known (fullBits frame)) :
    oracle (faultOf first) (scalarPoint key) (scalarPoint key) bits =
      oracle (faultOf second) (scalarPoint key) (scalarPoint key) bits := by
  let base := scalarPoint key
  calc
    oracle (faultOf first) base base bits =
        noFaultOnTrace (faultOnCoefficients (faultOf first) base)
          (operationTrace 1 bits) := by
      simpa only [one_nsmul] using
        groupOracle_eq_trace (faultOf first) base 1 bits
    _ = noFaultOnTrace (faultOnCoefficients (faultOf second) base)
          (operationTrace 1 bits) := by
      apply no_fault_on_trace_eq_of_agreement
      intro pair member
      exact fault_eq_of_proposed_pair frame key first second agree pair
        (traceSubset pair member)
    _ = oracle (faultOf second) base base bits := by
      symm
      simpa only [one_nsmul] using
        groupOracle_eq_trace (faultOf second) base 1 bits

theorem victim_observation_eq_of_proposed_agreement
    (frame : SourceFrame) (key : Fin (order - 1))
    (first second : World)
    (agree : ∀ input ∈ proposedInputs frame key,
      first input = second input) :
    oracle (faultOf first) (scalarPoint key) (scalarPoint key)
        (fullBits frame) =
      oracle (faultOf second) (scalarPoint key) (scalarPoint key)
        (fullBits frame) := by
  apply oracle_eq_of_proposed_agreement frame key first second agree
  intro pair member
  simp [proposedPairs, member]

theorem prefix_observation_eq_of_proposed_agreement
    (frame : SourceFrame) (key : Fin (order - 1))
    (first second : World)
    (agree : ∀ input ∈ proposedInputs frame key,
      first input = second input) :
    oracle (faultOf first) (scalarPoint key) (scalarPoint key)
        frame.known =
      oracle (faultOf second) (scalarPoint key) (scalarPoint key)
        frame.known := by
  apply oracle_eq_of_proposed_agreement frame key first second agree
  intro pair member
  simp [proposedPairs, classifierPairs, member]

theorem classify_eq_of_fault_agreement
    {G : Type} [AddCommGroup G]
    (first second : G → G → Bool) (base : G)
    (known : List Bool)
    (prefixAgreement : oracle first base base known =
      oracle second base base known)
    (current : first (afterPrefix base base known)
      (afterPrefix base base known) =
        second (afterPrefix base base known)
          (afterPrefix base base known))
    (addition : first
      (afterPrefix base base known + afterPrefix base base known) base =
        second
          (afterPrefix base base known + afterPrefix base base known) base)
    (zero : first
      (advance base (afterPrefix base base known) false)
      (advance base (afterPrefix base base known) false) =
        second
          (advance base (afterPrefix base base known) false)
          (advance base (afterPrefix base base known) false))
    (one : first
      (advance base (afterPrefix base base known) true)
      (advance base (afterPrefix base base known) true) =
        second
          (advance base (afterPrefix base base known) true)
          (advance base (afterPrefix base base known) true)) :
    classify first base known = classify second base known := by
  simp only [classify, prefixAgreement, current, addition, zero, one]

theorem classifier_observation_eq_of_proposed_agreement
    (frame : SourceFrame) (key : Fin (order - 1))
    (first second : World)
    (agree : ∀ input ∈ proposedInputs frame key,
      first input = second input) :
    classify (faultOf first) (scalarPoint key) frame.known =
      classify (faultOf second) (scalarPoint key) frame.known := by
  let base := scalarPoint key
  let value := coefficient 1 frame.known
  have state : afterPrefix base base frame.known = value • base := by
    simpa only [one_nsmul] using afterPrefix_nsmul base 1 frame.known
  have doubled : (value • base) + (value • base) =
      (2 * value) • base := by
    rw [← add_nsmul]
    congr 1
    omega
  have currentPair := fault_eq_of_proposed_pair frame key first second
    agree (value, value) (by simp [proposedPairs, classifierPairs, value])
  have additionPair := fault_eq_of_proposed_pair frame key first second
    agree (2 * value, 1) (by simp [proposedPairs, classifierPairs, value])
  have zeroPair := fault_eq_of_proposed_pair frame key first second
    agree (2 * value, 2 * value)
      (by simp [proposedPairs, classifierPairs, value])
  have onePair := fault_eq_of_proposed_pair frame key first second
    agree (2 * value + 1, 2 * value + 1)
      (by simp [proposedPairs, classifierPairs, value])
  apply classify_eq_of_fault_agreement (faultOf first) (faultOf second)
    base frame.known
  · exact prefix_observation_eq_of_proposed_agreement
      frame key first second agree
  · simpa only [state, base, value] using currentPair
  · simpa only [state, doubled, one_nsmul, base, value] using
      additionPair
  · simpa [state, advance_nsmul, base, value] using zeroPair
  · simpa [state, advance_nsmul, base, value] using onePair

end Cryptopals.Fault66ProposedObservationInvariance
