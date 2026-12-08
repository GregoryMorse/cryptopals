import PaddingFastQuotientWindow47
import PaddingSourceSeek
import PaddingAcceptedMilestone
import Mathlib.Algebra.Order.Floor.Div

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingFastQuotientSigned47

open Cryptopals.PaddingIntervals
open Cryptopals.PaddingSourceSeek
open Cryptopals.PaddingFastQuotientWindow47

theorem signed_ceil_nat_formula (numerator denominator : Nat)
    (positive : 0 < denominator) :
    ceilDiv (numerator : Int) (denominator : Int) =
      (((numerator + denominator - 1) / denominator : Nat) : Int) := by
  let c : Nat := numerator ⌈/⌉ denominator
  have positiveInt : (0 : Int) < denominator := by exact_mod_cast positive
  have natBound : numerator ≤ denominator * c :=
    (ceilDiv_le_iff_le_mul positive).mp (Nat.le_refl c)
  have upper : ceilDiv (numerator : Int) (denominator : Int) ≤ (c : Int) :=
    (ceiling_division _ _ _ positiveInt).mpr (by
      have commuted : numerator ≤ c * denominator := by
        simpa only [Nat.mul_comm] using natBound
      exact_mod_cast commuted)
  have lowerNonnegative : 0 ≤ ceilDiv (numerator : Int) (denominator : Int) := by
    by_contra negative
    have below : ceilDiv (numerator : Int) (denominator : Int) ≤ -1 := by omega
    have impossible := (ceiling_division _ _ (-1) positiveInt).mp below
    omega
  have lowerBound : (numerator : Int) ≤
      ceilDiv (numerator : Int) (denominator : Int) * (denominator : Int) :=
    (ceiling_division _ _ _ positiveInt).mp (Int.le_refl _)
  have lowerNat : numerator ≤ denominator *
      (ceilDiv (numerator : Int) (denominator : Int)).toNat := by
    have castBound : (numerator : Int) ≤
        ((denominator * (ceilDiv (numerator : Int) (denominator : Int)).toNat : Nat) : Int) := by
      simpa only [Nat.cast_mul, Int.toNat_of_nonneg lowerNonnegative,
        Int.mul_comm] using lowerBound
    exact_mod_cast castBound
  have lower : (c : Int) ≤ ceilDiv (numerator : Int) (denominator : Int) := by
    have h := (ceilDiv_le_iff_le_mul positive).mpr lowerNat
    have castH : (c : Int) ≤
        ((ceilDiv (numerator : Int) (denominator : Int)).toNat : Int) := by
      exact_mod_cast h
    simpa only [Int.toNat_of_nonneg lowerNonnegative] using castH
  have equality := le_antisymm upper lower
  simpa only [c, Nat.ceilDiv_eq_add_pred_div] using equality

theorem signed_window_endpoints (lower upper modulus b quotient : Nat)
    (positiveB : 0 < b)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    (window ((lower : Int), (upper : Int)) (modulus : Int)
      (b : Int) (quotient : Int)).first =
        (quotientLow upper modulus b quotient : Int) ∧
    (window ((lower : Int), (upper : Int)) (modulus : Int)
      (b : Int) (quotient : Int)).last =
        (quotientHigh lower modulus b quotient : Int) := by
  have upperPositive : 0 < upper := by omega
  have lowerPositive : 0 < lower := by omega
  have threeBound : 1 ≤ 3 * b := by omega
  have lowCast : ((2 * b + modulus * quotient : Nat) : Int) =
      2 * (b : Int) + (quotient : Int) * (modulus : Int) := by
    simp only [Nat.cast_add, Nat.cast_mul, Nat.cast_ofNat]
    ac_rfl
  have highCast : ((modulus * quotient + (3 * b - 1) : Nat) : Int) =
      3 * (b : Int) - 1 + (quotient : Int) * (modulus : Int) := by
    simp only [Nat.cast_add, Nat.cast_mul, Nat.cast_sub threeBound,
      Nat.cast_ofNat]
    omega
  constructor
  · change ceilDiv (2 * (b : Int) + (quotient : Int) * (modulus : Int))
      (upper : Int) = (quotientLow upper modulus b quotient : Int)
    rw [← lowCast, signed_ceil_nat_formula _ upper upperPositive]
    congr 1
    unfold quotientLow
    congr 1
    omega
  · change (3 * (b : Int) - 1 + (quotient : Int) * (modulus : Int)) /
      (lower : Int) = (quotientHigh lower modulus b quotient : Int)
    rw [← highCast, ← Int.natCast_div]
    congr 1

theorem signed_window_nonempty_iff (lower upper modulus b quotient : Nat)
    (positiveB : 0 < b)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    (window ((lower : Int), (upper : Int)) (modulus : Int)
      (b : Int) (quotient : Int)).first ≤
        (window ((lower : Int), (upper : Int)) (modulus : Int)
          (b : Int) (quotient : Int)).last ↔
      quotientLow upper modulus b quotient ≤
        quotientHigh lower modulus b quotient := by
  obtain ⟨low, high⟩ := signed_window_endpoints lower upper modulus b quotient
    positiveB domain
  rw [low, high]
  constructor <;> intro comparison <;> omega

theorem fast_first_eq_source_seek (lower upper modulus b first stop : Nat)
    (positiveB : 0 < b)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (ordered : first ≤ stop)
    (positive : 0 < fastPairCountBetween lower upper modulus b first stop) :
    (seek ((lower : Int), (upper : Int)) (modulus : Int) (b : Int)
      (first : Int) (stop - first)).answer =
        some ((findFirstNonempty lower upper modulus b first stop : Nat) : Int) := by
  let result := findFirstNonempty lower upper modulus b first stop
  have found := find_first_nonempty_spec lower upper modulus b first stop
    positiveB domain ordered positive
  have targetHit :
      (window ((lower : Int), (upper : Int)) (modulus : Int) (b : Int)
        (result : Int)).first ≤
      (window ((lower : Int), (upper : Int)) (modulus : Int) (b : Int)
        (result : Int)).last :=
    (signed_window_nonempty_iff lower upper modulus b result
      positiveB domain).mpr found.2.2.1
  have range : (first : Int) ≤ (result : Int) ∧
      (result : Int) < (first : Int) + ((stop - first : Nat) : Int) := by
    have castSub : ((stop - first : Nat) : Int) =
        (stop : Int) - (first : Int) := by omega
    omega
  obtain ⟨next, sourceFound, afterStart, beforeTarget⟩ :=
    Cryptopals.PaddingAcceptedMilestone.seek_before_target
      ((lower : Int), (upper : Int)) (modulus : Int) (b : Int)
      (first : Int) (result : Int) (stop - first) range targetHit
  have sourceHit := (found_shape ((lower : Int), (upper : Int))
    (modulus : Int) (b : Int) (first : Int) next (stop - first) sourceFound).2.1
  have nextNonnegative : 0 ≤ next := by omega
  let q := next.toNat
  have qCast : (q : Int) = next := Int.toNat_of_nonneg nextNonnegative
  have qBounds : first ≤ q ∧ q ≤ result := by
    dsimp [q]
    omega
  have qHit : quotientLow upper modulus b q ≤
      quotientHigh lower modulus b q := by
    have endpoints := signed_window_endpoints lower upper modulus b q
      positiveB domain
    rw [qCast] at endpoints
    rw [endpoints.1, endpoints.2] at sourceHit
    exact_mod_cast sourceHit
  have resultLe : result ≤ q := by
    by_contra less
    have strictlyEarlier : q < result := by omega
    have empty := find_first_nonempty_minimal lower upper modulus b first stop
      positiveB domain ordered positive q qBounds.1 strictlyEarlier
    omega
  have equal : next = (result : Int) := by omega
  rw [equal] at sourceFound
  exact sourceFound

theorem three_b_range_has_positive_count (lower upper modulus b first : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    0 < fastPairCountBetween lower upper modulus b first (first + 3 * b) := by
  have signedDomain : 2 * (b : Int) ≤ (lower : Int) ∧
      (lower : Int) ≤ (upper : Int) ∧ (upper : Int) < 3 * (b : Int) := by
    omega
  have complete := bounded_seek_complete ((lower : Int), (upper : Int))
    (modulus : Int) (b : Int) (first : Int)
    (by omega) (by omega) (by omega) signedDomain
  cases found : (seek ((lower : Int), (upper : Int)) (modulus : Int)
    (b : Int) (first : Int) (3 * (b : Int)).toNat).answer with
  | none => exact False.elim (complete found)
  | some quotient =>
    have shape := found_shape ((lower : Int), (upper : Int))
      (modulus : Int) (b : Int) (first : Int) quotient
      (3 * (b : Int)).toNat found
    have displacement := chain_length ((lower : Int), (upper : Int))
      (modulus : Int) (b : Int) (first : Int) quotient _ shape.1
    have visitBound := windows_le ((lower : Int), (upper : Int))
      (modulus : Int) (b : Int) (first : Int) (3 * (b : Int)).toNat
    have quotientNonnegative : 0 ≤ quotient := by omega
    let q := quotient.toNat
    have qCast : (q : Int) = quotient := Int.toNat_of_nonneg quotientNonnegative
    have qBounds : first ≤ q ∧ q < first + 3 * b := by
      dsimp [q]
      omega
    have hit : quotientLow upper modulus b q ≤
        quotientHigh lower modulus b q := by
      have equivalence := signed_window_nonempty_iff lower upper modulus b q
        positiveB domain
      rw [qCast] at equivalence
      exact equivalence.mp shape.2.1
    exact (positive_count_iff_nonempty_window lower upper modulus b first
      (first + 3 * b) positiveB domain (by omega)).mpr
        ⟨q, qBounds.1, qBounds.2, hit⟩

theorem fast_first_eq_three_b_seek (lower upper modulus b first : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    (seek ((lower : Int), (upper : Int)) (modulus : Int)
      (b : Int) (first : Int) (3 * (b : Int)).toNat).answer =
        some ((findFirstNonempty lower upper modulus b first
          (first + 3 * b) : Nat) : Int) := by
  have positive := three_b_range_has_positive_count lower upper modulus b first
    positiveB positiveModulus domain
  have exactResult := fast_first_eq_source_seek lower upper modulus b first
    (first + 3 * b) positiveB domain (by omega) positive
  have fuelEq : (3 * (b : Int)).toNat = 3 * b := by omega
  rw [fuelEq]
  simpa only [Nat.add_sub_cancel_left] using exactResult

end Cryptopals.PaddingFastQuotientSigned47
