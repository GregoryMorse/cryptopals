import SEAAtkinDegreeInput
import SEAAtkinFrobeniusScanWork

set_option autoImplicit false
set_option Elab.async false

/-! Canonical Frobenius output domains needed by the independently
executed fixed-point gcds. No gcd acceptance is a domain premise. -/
namespace Cryptopals.SEAAtkinDegreeCacheDomain

open SchoofIntBridge SchoofCanonicalCoefficients SchoofPolynomialArrayBounds
open SEAAtkinFrobeniusSeedWork SEAAtkinFrobeniusStepWork SEAAtkinFrobeniusScanWork

theorem x_canonical (p : Nat) [Fact (Nat.Prime p)] : Canonical p x := by
  intro value member
  simp only [x,List.mem_cons,List.not_mem_nil,or_false] at member
  have lower : 2≤p := (Fact.out : Nat.Prime p).two_le
  rcases member with zero | one
  · subst value; exact ⟨by omega,by exact_mod_cast (Fact.out : Nat.Prime p).pos⟩
  · subst value; exact ⟨by omega,by exact_mod_cast (by omega : 1<p)⟩

theorem x_normalized (p : Nat) [Fact (Nat.Prime p)] : normalizeFieldArray p x=x := by
  unfold normalizeFieldArray
  rw [SEAElkiesFixedInput.reduce_fixed p x (x_canonical p)]
  exact SchoofTrimWork.trim_append_nonzero [0] 1 (by decide)

theorem step_normalized (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinFrobeniusSeedWork.Input p)
    (bit : Nat) (selected : Bool) (accumulator : List Int) (state : Runtime)
    (normalized : normalizeFieldArray p accumulator=accumulator) :
    normalizeFieldArray p (step host p input bit selected accumulator state).value=
      (step host p input bit selected accumulator state).value := by
  cases selected with
  | false => exact normalized
  | true => exact SEAAtkinComposeWork.value_normalized host p input.initial _ _ _

theorem scan_normalized (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinFrobeniusSeedWork.Input p)
    (bit iterations : Nat) (accumulator : List Int) (state : Runtime)
    (normalized : normalizeFieldArray p accumulator=accumulator) :
    normalizeFieldArray p (scan host p input bit iterations accumulator state).value=
      (scan host p input bit iterations accumulator state).value := by
  induction iterations using Nat.strong_induction_on generalizing bit accumulator state with
  | h iterations ih =>
      by_cases zero : iterations=0
      · subst iterations; simpa only [zero_exact] using normalized
      · let current := step host p input bit (decide (iterations%2=1)) accumulator state
        have currentNormalized : normalizeFieldArray p current.value=current.value :=
          step_normalized host p input bit _ accumulator state normalized
        have later := ih (iterations/2) (by omega) (bit+1) current.value current.state currentNormalized
        rw [scan,ite_eq_right zero]
        exact later

theorem call_normalized (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinFrobeniusSeedWork.Input p)
    (iterations : Nat) (state : Runtime) :
    normalizeFieldArray p (scan host p input 0 iterations x state).value=(scan host p input 0 iterations x state).value :=
  scan_normalized host p input 0 iterations x state (x_normalized p)

theorem call_canonical (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinFrobeniusSeedWork.Input p)
    (iterations : Nat) (state : Runtime) : Canonical p (scan host p input 0 iterations x state).value :=
  canonical_cells p (Fact.out : Nat.Prime p).pos _ (call_normalized host p input iterations state)

end Cryptopals.SEAAtkinDegreeCacheDomain
