import PaddingFastSourceSingle47
import PaddingSourceController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingFastSourceChoice47

open Cryptopals.PaddingIntervals
open Cryptopals.PaddingOracleSourceTrace
open Cryptopals.PaddingSourceController
open Cryptopals.PaddingFastSourceSingle47

/-- Source choice with the compact Euclidean search in the single-interval
    branch. The other branches keep their original consecutive scan. -/
def compactChoose (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat) : Compact :=
  match state.previous with
  | none =>
      let result := linear oracle (ceilDiv modulus (3 * b)) fuel
      ⟨result.answer, result.calls, 0⟩
  | some previous =>
      match state.intervals with
      | [interval] =>
          compactSearch oracle interval.1.toNat interval.2.toNat modulus.toNat b.toNat
            (ceilDiv (2 * (interval.2 * previous - 2 * b)) modulus).toNat fuel
      | _ =>
          if 1 < state.intervals.length then
            let result := linear oracle (previous + 1) fuel
            ⟨result.answer, result.calls, 0⟩
          else ⟨none, 0, 0⟩

/-- The source controller's branch selection preserves the answer and
    oracle-call count when the empty-window list is omitted. -/
theorem compact_choose_answer_calls (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : StateDomain b state) :
    (compactChoose oracle modulus b state fuel).answer =
      (choose oracle modulus b state fuel).answer ∧
    (compactChoose oracle modulus b state fuel).calls =
      (choose oracle modulus b state fuel).calls := by
  cases previous : state.previous with
  | none =>
    simp only [compactChoose, choose, previous]
    exact ⟨True.intro, True.intro⟩
  | some value =>
    cases intervals : state.intervals with
    | nil =>
      simp [compactChoose, choose, previous, intervals]
    | cons interval rest =>
      cases rest with
      | nil =>
        have inside := domain.1 interval (by simp [intervals])
        have nonnegative := initial_quotient_nonnegative interval value modulus b
          positiveModulus positiveB (domain.2 value previous) inside
        have naturalB : 0 < b.toNat := by omega
        have naturalModulus : 0 < modulus.toNat := by omega
        have naturalDomain :
            2 * b.toNat ≤ interval.1.toNat ∧
              interval.1.toNat ≤ interval.2.toNat ∧
              interval.2.toNat < 3 * b.toNat := by omega
        have result := compact_answer_calls_eq_source oracle
          interval.1.toNat interval.2.toNat modulus.toNat b.toNat
          (ceilDiv (2 * (interval.2 * value - 2 * b)) modulus).toNat fuel
          naturalB naturalModulus naturalDomain
        have castLower : ((interval.1.toNat : Nat) : Int) = interval.1 := by omega
        have castUpper : ((interval.2.toNat : Nat) : Int) = interval.2 := by omega
        have castModulus : ((modulus.toNat : Nat) : Int) = modulus := by omega
        have castB : ((b.toNat : Nat) : Int) = b := by omega
        have castFirst :
            (((ceilDiv (2 * (interval.2 * value - 2 * b)) modulus).toNat : Nat) : Int) =
              ceilDiv (2 * (interval.2 * value - 2 * b)) modulus := by omega
        simp only [castLower, castUpper, castModulus, castB, castFirst] at result
        simpa only [compactChoose, choose, previous, intervals] using result
      | cons second tail =>
        simp only [compactChoose, choose, previous, intervals, List.length_cons]
        have many : 1 < tail.length + 1 + 1 := by omega
        simp only [ite_eq_left many]
        exact ⟨True.intro, True.intro⟩

/-- The single-interval branch has a logarithmic quotient-count charge per
    allowed oracle call; consecutive-scan branches have zero such charge. -/
theorem compact_choose_range_counts (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : StateDomain b state) :
    (compactChoose oracle modulus b state fuel).rangeCounts ≤
      fuel * ((3 * b.toNat).size + 1) := by
  cases previous : state.previous with
  | none => simp [compactChoose, previous]
  | some value =>
    cases intervals : state.intervals with
    | nil => simp [compactChoose, previous, intervals]
    | cons interval rest =>
      cases rest with
      | nil =>
        have inside := domain.1 interval (by simp [intervals])
        have naturalB : 0 < b.toNat := by omega
        have naturalModulus : 0 < modulus.toNat := by omega
        have naturalDomain :
            2 * b.toNat ≤ interval.1.toNat ∧
              interval.1.toNat ≤ interval.2.toNat ∧
              interval.2.toNat < 3 * b.toNat := by omega
        simpa only [compactChoose, previous, intervals] using
          compact_range_counts_le oracle interval.1.toNat interval.2.toNat
            modulus.toNat b.toNat
            (ceilDiv (2 * (interval.2 * value - 2 * b)) modulus).toNat fuel
            naturalB naturalModulus naturalDomain
      | cons second tail =>
        simp [compactChoose, previous, intervals]

/-- Every branch charges quotient arithmetic to the calls it actually makes. -/
theorem compact_choose_range_counts_le_calls (oracle : Int → Bool)
    (modulus b : Int) (state : State) (fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : StateDomain b state) :
    (compactChoose oracle modulus b state fuel).rangeCounts ≤
      (compactChoose oracle modulus b state fuel).calls *
        ((3 * b.toNat).size + 1) := by
  cases previous : state.previous with
  | none => simp [compactChoose, previous]
  | some value =>
    cases intervals : state.intervals with
    | nil => simp [compactChoose, previous, intervals]
    | cons interval rest =>
      cases rest with
      | nil =>
        have inside := domain.1 interval (by simp [intervals])
        have naturalB : 0 < b.toNat := by omega
        have naturalModulus : 0 < modulus.toNat := by omega
        have naturalDomain :
            2 * b.toNat ≤ interval.1.toNat ∧
              interval.1.toNat ≤ interval.2.toNat ∧
              interval.2.toNat < 3 * b.toNat := by omega
        simpa only [compactChoose, previous, intervals] using
          compact_range_counts_le_calls oracle interval.1.toNat interval.2.toNat
            modulus.toNat b.toNat
            (ceilDiv (2 * (interval.2 * value - 2 * b)) modulus).toNat fuel
            naturalB naturalModulus naturalDomain
      | cons second tail =>
        simp [compactChoose, previous, intervals]

end Cryptopals.PaddingFastSourceChoice47
