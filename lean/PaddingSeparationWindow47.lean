import PaddingPeriodicSeparation47
import PaddingSourceSeek
import PaddingAcceptedMilestone
import Lean.Elab.Tactic.Omega
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.PaddingSeparationWindow47

open PaddingIntervals PaddingSourceSeek PaddingPeriodicSeparation47

/-- A separating multiplier can be chosen in a quotient window among the
first `3*b` windows searched from an arbitrary nonnegative quotient. This
places the periodic existence theorem in the actual single-interval search
geometry; it does not assert that the search reaches that multiplier before
returning another accepted hit. -/
theorem separating_query_in_initial_windows
    (interval : Interval) (message rival inverse modulus b first : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ modulus)
    (inside : Contains interval message)
    (domain : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus)
    (different : message ≠ rival)
    (inverseLaw : (message * inverse) % modulus = 1)
    (firstNonnegative : 0 ≤ first) :
    ∃ query quotient,
      first ≤ quotient ∧ quotient < first + 3 * b ∧
      (window interval modulus b quotient).first ≤ query ∧
      query ≤ (window interval modulus b quotient).last ∧
      PrefixAccepted (message * query) modulus b ∧
      ¬ PrefixAccepted (rival * query) modulus b := by
  have positiveModulus : 0 < modulus := by omega
  have positiveMessage : 0 < message := by
    dsimp only [Contains] at inside
    omega
  have positiveLower : 0 < interval.1 := by omega
  let numerator := 2 * b + first * modulus
  let start := ceilDiv numerator message
  have numeratorPositive : 0 < numerator := by
    have productNonnegative := Int.mul_nonneg firstNonnegative (by omega : 0 ≤ modulus)
    dsimp only [numerator]
    omega
  have startProductLower : numerator ≤ start * message :=
    (ceiling_division numerator message start positiveMessage).mp (le_refl _)
  have priorProductLower : (start - 1) * message < numerator := by
    by_contra notLower
    have bound : numerator ≤ (start - 1) * message := by omega
    have prior := (ceiling_division numerator message (start - 1) positiveMessage).mpr bound
    omega
  have startPositive : 0 < start := by
    by_contra notPositive
    have productNonpositive := Int.mul_nonpos_of_nonpos_of_nonneg
      (by omega : start ≤ 0) (by omega : 0 ≤ message)
    omega
  obtain ⟨query, queryLower, queryUpper, accepted, rejects⟩ :=
    separating_query_exists_in_every_period message rival inverse modulus b start
      largeB even wide canonicalMessage canonicalRival different inverseLaw
  have queryPositive : 0 < query := by omega
  have productLower : numerator ≤ message * query := by
    have monotone := Int.mul_le_mul_of_nonneg_right queryLower
      (by omega : 0 ≤ message)
    rw [Int.mul_comm query message] at monotone
    omega
  have startProductUpper : start * message < numerator + message := by
    have expand : (start - 1) * message = start * message - message := by ring
    rw [expand] at priorProductLower
    omega
  have productUpper : message * query < (first + 3 * b) * modulus := by
    have rangeProduct := Int.mul_lt_mul_of_pos_right queryUpper positiveMessage
    have messageBound : message ≤ 3 * b - 1 := by
      dsimp only [Contains] at inside
      omega
    have multiplierBound := Int.mul_le_mul_of_nonneg_right messageBound
      (by omega : 0 ≤ modulus)
    have expand : (start + modulus) * message =
        start * message + message * modulus := by ring
    rw [expand] at rangeProduct
    rw [Int.mul_comm query message] at rangeProduct
    have expandTarget : (first + 3 * b) * modulus =
        first * modulus + (3 * b - 1) * modulus + modulus := by ring
    rw [expandTarget]
    dsimp only [numerator] at startProductUpper
    omega
  let quotient := (message * query) / modulus
  have quotientLower : first ≤ quotient := by
    change first ≤ (message * query) / modulus
    apply (Int.le_ediv_iff_mul_le positiveModulus).mpr
    dsimp only [numerator] at productLower
    omega
  have quotientUpper : quotient < first + 3 * b := by
    by_contra notUpper
    have atLeast : first + 3 * b ≤ quotient := by omega
    have lowerProduct := (Int.le_ediv_iff_mul_le positiveModulus).mp atLeast
    omega
  have residual := euclidean_quotient_witness message query modulus b accepted
  have located := bounded_multiplier_search interval query quotient modulus b message
    queryPositive positiveLower inside residual
  exact ⟨query, quotient, quotientLower, quotientUpper, located.1,
    located.2, accepted, rejects⟩

/-- The executable empty-window scan reaches a nonempty window no later than
the separating witness's window. This is a bounded geometric statement, not
a claim about the later oracle scan or repeated controller transitions. -/
theorem seek_reaches_window_before_separation
    (interval : Interval) (message rival inverse modulus b first : Int)
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ modulus)
    (inside : Contains interval message)
    (domain : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧
      interval.2 < 3 * b)
    (canonicalMessage : 0 ≤ message ∧ message < modulus)
    (canonicalRival : 0 ≤ rival ∧ rival < modulus)
    (different : message ≠ rival)
    (inverseLaw : (message * inverse) % modulus = 1)
    (firstNonnegative : 0 ≤ first) :
    ∃ query quotient next,
      first ≤ quotient ∧ quotient < first + 3 * b ∧
      (window interval modulus b quotient).first ≤ query ∧
      query ≤ (window interval modulus b quotient).last ∧
      PrefixAccepted (message * query) modulus b ∧
      ¬ PrefixAccepted (rival * query) modulus b ∧
      (seek interval modulus b first (3 * b).toNat).answer = some next ∧
      first ≤ next ∧ next ≤ quotient := by
  obtain ⟨query, quotient, quotientLower, quotientUpper, windowLower,
      windowUpper, accepted, rejects⟩ :=
    separating_query_in_initial_windows interval message rival inverse modulus
      b first largeB even wide inside domain canonicalMessage canonicalRival
      different inverseLaw firstNonnegative
  have fuelCast : (((3 * b).toNat : Nat) : Int) = 3 * b := by omega
  have range : first ≤ quotient ∧
      quotient < first + (((3 * b).toNat : Nat) : Int) := by
    rw [fuelCast]
    exact ⟨quotientLower, quotientUpper⟩
  obtain ⟨next, found, nextLower, nextUpper⟩ :=
    PaddingAcceptedMilestone.seek_before_target interval modulus b first
      quotient (3 * b).toNat range (by omega)
  exact ⟨query, quotient, next, quotientLower, quotientUpper, windowLower,
    windowUpper, accepted, rejects, found, nextLower, nextUpper⟩

end Cryptopals.PaddingSeparationWindow47
