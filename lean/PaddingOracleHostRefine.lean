import PaddingOracleHistory

/-!
Executable manual interval-refinement loops: inclusive integer enumeration,
nonnegative quotient clamp, removal of empty proposals and flat concatenation.
The result is exactly the mathematical CandidateAfter set, for every integer
message. No concrete RSA transcript or sorting-library premise is assumed.
-/

namespace Cryptopals.PaddingOracleHostRefine

open Cryptopals.PaddingIntervals
open Cryptopals.PaddingOracleHistory

def intRange (lower upper : Int) : List Int :=
  (List.range (upper - lower + 1).toNat).map (fun index : Nat => lower + (index : Int))

theorem intRange_mem (lower upper value : Int) :
    value ∈ intRange lower upper ↔ lower ≤ value ∧ value ≤ upper := by
  simp only [intRange, List.mem_map, List.mem_range]
  constructor
  · rintro ⟨index, hIndex, hEqual⟩
    omega
  · rintro ⟨hLower, hUpper⟩
    exact ⟨(value - lower).toNat, by omega, by omega⟩

def retainProposal (interval : Interval) (multiplier quotient modulus b : Int) : Option Interval :=
  let proposal := refineRange interval multiplier quotient modulus b
  if proposal.1 ≤ proposal.2 then some proposal else none

def refineOne (interval : Interval) (multiplier modulus b : Int) : List Interval :=
  let first := max 0 (ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus)
  let last := (interval.2 * multiplier - 2 * b) / modulus
  (intRange first last).filterMap (fun quotient => retainProposal interval multiplier quotient modulus b)

def rawRefine (intervals : List Interval) (multiplier modulus b : Int) : List Interval :=
  intervals.flatMap (fun interval => refineOne interval multiplier modulus b)

private theorem int_max_le (first second upper : Int) :
    max first second ≤ upper ↔ first ≤ upper ∧ second ≤ upper := by
  simp only [Int.max_def]
  split <;> omega

theorem rawRefine_exact (intervals : List Interval) (multiplier modulus b message : Int) :
    ContainsAny (rawRefine intervals multiplier modulus b) message ↔
      CandidateAfter intervals multiplier modulus b message := by
  constructor
  · rintro ⟨proposal, hMember, hInside⟩
    obtain ⟨interval, hInterval, hLocal⟩ := List.mem_flatMap.mp hMember
    obtain ⟨quotient, hQuotient, hProposal⟩ := List.mem_filterMap.mp hLocal
    have hRange := (intRange_mem _ _ quotient).mp hQuotient
    simp only [int_max_le] at hRange
    by_cases hValid : (refineRange interval multiplier quotient modulus b).1 ≤
        (refineRange interval multiplier quotient modulus b).2
    · have hEqual : refineRange interval multiplier quotient modulus b = proposal := by
        simpa only [retainProposal, hValid, ite_true, Option.some.injEq] using hProposal
      exact ⟨interval, hInterval, quotient, hRange.1.1, hRange.1.2, hRange.2, hEqual.symm ▸ hInside⟩
    · simp only [retainProposal, hValid, ite_false, reduceCtorEq] at hProposal
  · rintro ⟨interval, hInterval, quotient, hNonnegative, hFirst, hLast, hInside⟩
    have hValid : (refineRange interval multiplier quotient modulus b).1 ≤
        (refineRange interval multiplier quotient modulus b).2 := by
      unfold Contains at hInside
      omega
    refine ⟨refineRange interval multiplier quotient modulus b, ?_, hInside⟩
    apply List.mem_flatMap.mpr
    refine ⟨interval, hInterval, ?_⟩
    apply List.mem_filterMap.mpr
    refine ⟨quotient, ?_, ?_⟩
    · exact (intRange_mem _ _ quotient).mpr ⟨(int_max_le _ _ _).mpr ⟨hNonnegative, hFirst⟩, hLast⟩
    · simp only [retainProposal, hValid, ite_true]

theorem rawRefine_keeps_plaintext (intervals : List Interval) (multiplier modulus b message : Int)
    (hMultiplier : 0 < multiplier) (hModulus : 0 < modulus)
    (hMessage : 0 ≤ message) (hB : 0 < b) (hWidth : 3 * b ≤ modulus)
    (hInside : ContainsAny intervals message)
    (hAccepted : PrefixAccepted (message * multiplier) modulus b) :
    ContainsAny (rawRefine intervals multiplier modulus b) message :=
  (rawRefine_exact intervals multiplier modulus b message).mpr
    ((candidate_after_iff intervals multiplier modulus b message hMultiplier hModulus hMessage hB hWidth).mpr
      ⟨hInside, hAccepted⟩)

end Cryptopals.PaddingOracleHostRefine
