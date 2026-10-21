import Solution6_47

namespace Cryptopals.PaddingOracleHistory
open Cryptopals.PaddingIntervals

/-- The mathematical set represented by the interval refinement loop. -/
def CandidateAfter (intervals : List Interval) (multiplier modulus b message : Int) : Prop :=
  ∃ interval ∈ intervals, ∃ quotient,
    0 ≤ quotient ∧
    ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus ≤ quotient ∧
    quotient ≤ (interval.2 * multiplier - 2 * b) / modulus ∧
    Contains (refineRange interval multiplier quotient modulus b) message

def ContainsAny (intervals : List Interval) (message : Int) : Prop :=
  ∃ interval ∈ intervals, Contains interval message

/-- This is Step 3 of Bleichenbacher '98 as a set equality, rather than only
    a soundness invariant. The finite enumeration in Python/C# implements the
    two inclusive quotient bounds appearing in CandidateAfter. -/
theorem candidate_after_iff (intervals : List Interval) (multiplier modulus b message : Int)
    (positiveMultiplier : 0 < multiplier) (positiveModulus : 0 < modulus)
    (nonnegativeMessage : 0 ≤ message) (_positiveB : 0 < b) (threeB : 3 * b ≤ modulus) :
    CandidateAfter intervals multiplier modulus b message ↔
      ContainsAny intervals message ∧ PrefixAccepted (message * multiplier) modulus b := by
  constructor
  · rintro ⟨interval, member, quotient, _, _, _, refined⟩
    have detail := (refinement_exact interval multiplier quotient modulus b message
      positiveMultiplier).mp refined
    rcases detail with ⟨inside, lower, upper⟩
    have quotientExact : (message * multiplier) / modulus = quotient := by
      rw [Int.ediv_eq_iff_of_pos positiveModulus]
      omega
    have decomposition := Int.mul_ediv_add_emod (message * multiplier) modulus
    rw [quotientExact] at decomposition
    have accepted : PrefixAccepted (message * multiplier) modulus b := by
      unfold PrefixAccepted
      rw [Int.mul_comm modulus quotient] at decomposition
      omega
    exact ⟨⟨interval, member, inside⟩, accepted⟩
  · rintro ⟨⟨interval, member, inside⟩, accepted⟩
    let quotient := (message * multiplier) / modulus
    have residual := euclidean_quotient_witness message multiplier modulus b accepted
    have bounds := quotient_bounds interval multiplier quotient modulus b message
      positiveMultiplier positiveModulus inside residual
    have refined := refinement_preserves interval multiplier quotient modulus b message
      positiveMultiplier inside residual
    have productNonnegative : 0 ≤ message * multiplier :=
      Int.mul_nonneg nonnegativeMessage (by omega)
    have quotientNonnegative : 0 ≤ quotient := by
      dsimp [quotient]
      exact Int.ediv_nonneg productNonnegative (by omega)
    exact ⟨interval, member, quotient, quotientNonnegative, bounds.1, bounds.2, refined⟩

def Matches (multipliers : List Int) (message modulus b : Int) : Prop :=
  ∀ multiplier ∈ multipliers, PrefixAccepted (message * multiplier) modulus b

def Represents (intervals : List Interval) (multipliers : List Int) (modulus b : Int) : Prop :=
  ∀ message, 0 ≤ message ∧ message < modulus →
    (ContainsAny intervals message ↔
      PrefixAccepted message modulus b ∧ Matches multipliers message modulus b)

theorem initial_represents (modulus b : Int) :
    Represents [(2 * b, 3 * b - 1)] [] modulus b := by
  intro message range
  simp only [ContainsAny, List.mem_singleton, Matches, List.not_mem_nil, false_implies,
    forall_const, and_true]
  simpa [eq_comm] using (prefix_interval message modulus b range).symm

/-- One exact interval refinement adds precisely one successful oracle condition
    to the candidate history. Repeated application covers any finite run. -/
theorem advance_represents (oldIntervals newIntervals : List Interval)
    (multipliers : List Int) (multiplier modulus b : Int)
    (positiveMultiplier : 0 < multiplier) (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (old : Represents oldIntervals multipliers modulus b)
    (exactRefinement : ∀ message, ContainsAny newIntervals message ↔
      CandidateAfter oldIntervals multiplier modulus b message) :
    Represents newIntervals (multiplier :: multipliers) modulus b := by
  intro message range
  rw [exactRefinement, candidate_after_iff _ _ _ _ _ positiveMultiplier
    positiveModulus range.1 positiveB threeB, old message range]
  simp only [Matches, List.mem_cons]
  constructor
  · rintro ⟨⟨initial, previous⟩, current⟩
    exact ⟨initial, by
      intro value member
      rcases member with equal | tail
      · simpa [equal] using current
      · exact previous value tail⟩
  · rintro ⟨initial, all⟩
    exact ⟨⟨initial, fun value member => all value (Or.inr member)⟩,
      all multiplier (Or.inl rfl)⟩

theorem singleton_representation_recovers (value message modulus b : Int)
    (multipliers : List Int) (range : 0 ≤ message ∧ message < modulus)
    (represented : Represents [(value, value)] multipliers modulus b)
    (accepted : PrefixAccepted message modulus b)
    (history : Matches multipliers message modulus b) : message = value := by
  have member : ContainsAny [(value, value)] message :=
    (represented message range).mpr ⟨accepted, history⟩
  rcases member with ⟨interval, contained, inside⟩
  have equal : interval = (value, value) := by simpa using contained
  subst interval
  exact singleton_recovers value message inside

end Cryptopals.PaddingOracleHistory
