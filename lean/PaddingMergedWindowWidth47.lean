import PaddingMergedSignedReadout47

set_option autoImplicit false

namespace Cryptopals.PaddingMergedWindowWidth47

open PaddingIntervals PaddingOracleHistory PaddingWindowRefine47
open PaddingMergedWindowDomain47 PaddingSignedMultiReadout47

/-- Every value represented by a refined interval was in the input union. -/
theorem window_refine_subsets_original (intervals : List Interval)
    (multiplier modulus lower upper message : Int)
    (refined : ContainsAny (windowRefine intervals multiplier modulus lower upper)
      message) :
    ContainsAny intervals message := by
  obtain ⟨source, sourceMember, quotient, _, _, _, inside⟩ :=
    (windowRefine_exact intervals multiplier modulus lower upper message).mp refined
  have lowerBound : source.1 ≤
      (windowRange source multiplier quotient modulus lower upper).1 := by
    dsimp [windowRange]
    simp only [Int.max_def]
    split <;> omega
  have upperBound :
      (windowRange source multiplier quotient modulus lower upper).2 ≤
        source.2 := by
    dsimp [windowRange]
    simp only [Int.min_def]
    split <;> omega
  exact ⟨source, sourceMember, by
    rcases inside with ⟨first, last⟩
    exact ⟨by omega, by omega⟩⟩

theorem window_refine_upper_bound (intervals : List Interval)
    (multiplier modulus lower upper bound : Int)
    (domain : ValidIntervals intervals)
    (inputUpper : ∀ interval ∈ intervals, interval.2 < bound) :
    ∀ interval ∈ windowRefine intervals multiplier modulus lower upper,
      interval.2 < bound := by
  intro interval member
  have valid := window_refine_valid intervals multiplier modulus lower upper
    domain interval member
  have refined : ContainsAny (windowRefine intervals multiplier modulus lower upper)
      interval.2 := ⟨interval, member, ⟨valid.2, le_refl _⟩⟩
  obtain ⟨source, sourceMember, sourceContains⟩ :=
    window_refine_subsets_original intervals multiplier modulus lower upper
      interval.2 refined
  have upper := inputUpper source sourceMember
  rcases sourceContains with ⟨_, sourceEnd⟩
  omega

/-- If the input endpoints fit below `2^bits`, every half-open merged output
has width at most `2^bits`; this supplies the list-readout cost premise. -/
theorem window_refine_half_open_width (bits : Nat)
    (intervals : List Interval)
    (multiplier modulus lower upper : Int)
    (domain : ValidIntervals intervals)
    (inputUpper : ∀ interval ∈ intervals,
      interval.2 < ((2 ^ bits : Nat) : Int)) :
    ∀ interval ∈ windowRefine intervals multiplier modulus lower upper,
      (signedToHalfOpen interval).1 ≤ (signedToHalfOpen interval).2 ∧
      (signedToHalfOpen interval).2 - (signedToHalfOpen interval).1 ≤
        2 ^ bits := by
  intro interval member
  have valid := window_refine_valid intervals multiplier modulus lower upper
    domain interval member
  have upper := window_refine_upper_bound intervals multiplier modulus lower upper
    ((2 ^ bits : Nat) : Int) domain inputUpper interval member
  have firstCast : (interval.1.toNat : Int) = interval.1 :=
    Int.toNat_of_nonneg valid.1
  have stopCast : (((interval.2 + 1).toNat : Nat) : Int) = interval.2 + 1 :=
    Int.toNat_of_nonneg (by omega)
  dsimp [signedToHalfOpen]
  omega

end Cryptopals.PaddingMergedWindowWidth47
