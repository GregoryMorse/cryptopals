import PolynomialEDFScanCount63
import Mathlib.Tactic.Linarith

set_option autoImplicit false

namespace Cryptopals.PolynomialEDFTreeCost63

open GF128WordEDF GF128WordPolynomial GF128WordDivision
open PolynomialEDFScanCount63

/-- Number of calls to the deterministic first-match split scan. -/
def scanCalls : Nat → EDFBucket → Nat
  | 0, _ => 0
  | fuel + 1, state =>
      match found : firstProperTraceSplit state.value state.nonempty state.degree with
      | none => 1
      | some (power, bit) =>
          let proper := (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
          let children := state.traceChildren power bit proper
          1 + scanCalls fuel children.1 + scanCalls fuel children.2

/-- Predicate evaluations in the same recursive branches as `edfRun`.
    `scanWithCount_result` identifies each counted scan with the executable
    `List.find?` result; the counter therefore follows the actual decisions. -/
def testedCandidates : Nat → EDFBucket → Nat
  | 0, _ => 0
  | fuel + 1, state =>
      match found : firstProperTraceSplit state.value state.nonempty state.degree with
      | none => (scanWithCount state).2
      | some (power, bit) =>
          let proper := (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
          let children := state.traceChildren power bit proper
          (scanWithCount state).2 + testedCandidates fuel children.1 +
            testedCandidates fuel children.2

theorem scanCalls_le_degree (fuel : Nat) (state : EDFBucket) :
    scanCalls fuel state + 1 ≤ 2 * (denote state.value).natDegree := by
  induction fuel generalizing state with
  | zero =>
      simp [scanCalls]
      have positive := state.positiveDegree
      omega
  | succ fuel inductionHypothesis =>
      unfold scanCalls
      split
      · simp
        have positive := state.positiveDegree
        omega
      · rename_i power bit found
        let children := state.traceChildren power bit
          (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
        have valid := state.traceChildren_spec power bit
          (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
        have leftNonzero : denote children.1.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.1.nonempty
        have rightNonzero : denote children.2.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.2.nonempty
        have degreeSum : (denote state.value).natDegree =
            (denote children.1.value).natDegree +
              (denote children.2.value).natDegree := by
          rw [← valid.2.1]
          exact Polynomial.natDegree_mul leftNonzero rightNonzero
        have left := inductionHypothesis children.1
        have right := inductionHypothesis children.2
        change 1 + scanCalls fuel children.1 + scanCalls fuel children.2 + 1 ≤
          2 * (denote state.value).natDegree
        omega

/-- A quadratic degree bound for all predicate evaluations in the finite
    deterministic EDF recursion. The count follows the same first-match
    branch choices as `edfRun`; no expected-time assumption is used. -/
theorem testedCandidates_le_degree_square (fuel : Nat) (state : EDFBucket) :
    testedCandidates fuel state + 128 * (denote state.value).natDegree ≤
      128 * (denote state.value).natDegree *
        (2 * (denote state.value).natDegree) := by
  induction fuel generalizing state with
  | zero =>
      simp [testedCandidates]
      have positive := state.positiveDegree
      nlinarith
  | succ fuel inductionHypothesis =>
      unfold testedCandidates
      split
      · have perScan := scanWithCount_work state
        have positive := state.positiveDegree
        nlinarith
      · rename_i power bit found
        let children := state.traceChildren power bit
          (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
        have valid := state.traceChildren_spec power bit
          (firstProperTraceSplit_sound state.value state.nonempty
            state.degree power bit found).2
        have leftNonzero : denote children.1.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.1.nonempty
        have rightNonzero : denote children.2.value ≠ 0 :=
          denote_nonzero_of_trim_nonempty _ children.2.nonempty
        let a := (denote children.1.value).natDegree
        let b := (denote children.2.value).natDegree
        let D := (denote state.value).natDegree
        have degreeSum : D = a + b := by
          dsimp [D, a, b]
          rw [← valid.2.1]
          exact Polynomial.natDegree_mul leftNonzero rightNonzero
        have aPositive : 0 < a := children.1.positiveDegree
        have bPositive : 0 < b := children.2.positiveDegree
        have aLeProduct : a ≤ a * b := by
          simpa using Nat.mul_le_mul_left a (show 1 ≤ b by omega)
        have bLeProduct : b ≤ a * b := by
          simpa using Nat.mul_le_mul_right b (show 1 ≤ a by omega)
        have left := inductionHypothesis children.1
        have right := inductionHypothesis children.2
        have perScan := scanWithCount_work state
        change (scanWithCount state).2 + testedCandidates fuel children.1 +
            testedCandidates fuel children.2 + 128 * D ≤ 128 * D * (2 * D)
        nlinarith

end Cryptopals.PolynomialEDFTreeCost63
