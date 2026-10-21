import SEAEtaPowerStreams
import Mathlib.Combinatorics.Enumerative.Pentagonal.PowerSeries

open scoped PowerSeries.WithPiTopology

/-! The handwritten eta-unit coefficient route: enumerate the positive and
negative generalized pentagonal indices below the allocated precision.
Euler's formal product theorem supplies the independently proved target. -/

namespace Cryptopals.SEAEtaEuler

def etaIndexWindow (precision : Nat) : Finset Int :=
  (Finset.range precision).image (fun k : Nat => (k : Int)) ∪
    (Finset.range precision).image (fun k : Nat => -(k : Int))

def manualEtaCoefficient {R : Type*} [Ring R]
    (precision n : Nat) : R :=
  ∑ k ∈ etaIndexWindow precision,
    if pentagonal k = n then (Int.negOnePow k : R) else 0

/-- These are exactly the two integer exponents computed by `_eta_unit` in
Python and `EtaUnit` in C#, with integer division by two. -/
theorem positive_pentagonal_formula (k : Nat) :
    pentagonal (k : Int) = k*(3*k-1)/2 := by
  grind [pentagonal_def]

theorem negative_pentagonal_formula (k : Nat) :
    pentagonal (-(k : Int)) = k*(3*k+1)/2 := by
  grind [pentagonal_neg]

theorem source_pentagonal_sign {R : Type*} [Ring R] (k : Nat) :
    ((Int.negOnePow (k : Int) : ℤˣ) : R) = (-1 : R)^k := by
  simp

theorem pentagonal_index_bounded (k : Int) (n precision : Nat)
    (coefficient : pentagonal k = n) (inside : n < precision) :
    k.natAbs < precision := by
  by_cases nonnegative : 0 ≤ k
  · by_cases zero : k = 0
    · subst k
      simpa using (lt_of_le_of_lt (Nat.zero_le n) inside)
    · have positive : 1 ≤ k := by omega
      have identity := two_mul_natCast_pentagonal k
      rw [coefficient] at identity
      have product : 0 ≤ k * (k - 1) := mul_nonneg (by omega) (by omega)
      have bound : k ≤ (n : Int) := by nlinarith
      omega
  · let q : Int := -k
    have positive : 1 ≤ q := by dsimp [q]; omega
    have identity := two_mul_natCast_pentagonal_neg q
    have opposite : -q = k := by dsimp [q]; omega
    rw [opposite, coefficient] at identity
    have product : 0 ≤ q * (q - 1) := mul_nonneg (by omega) (by omega)
    have bound : q ≤ (n : Int) := by nlinarith
    dsimp [q] at bound
    omega

theorem pentagonal_index_in_window (k : Int) (n precision : Nat)
    (coefficient : pentagonal k = n) (inside : n < precision) :
    k ∈ etaIndexWindow precision := by
  have bounded := pentagonal_index_bounded k n precision coefficient inside
  unfold etaIndexWindow
  by_cases nonnegative : 0 ≤ k
  · apply Finset.mem_union_left
    apply Finset.mem_image.mpr
    refine ⟨k.natAbs, Finset.mem_range.mpr bounded, ?_⟩
    omega
  · apply Finset.mem_union_right
    apply Finset.mem_image.mpr
    refine ⟨k.natAbs, Finset.mem_range.mpr bounded, ?_⟩
    omega

/-- Every retained handwritten pentagonal coefficient equals the proved
Euler-product coefficient in the formal power-series ring. -/
theorem manual_eta_coefficient_correct {R : Type*} [CommRing R]
    (precision n : Nat) (inside : n < precision) :
    manualEtaCoefficient (R := R) precision n =
      PowerSeries.coeff n (PowerSeries.pentagonalSeries R) := by
  classical
  by_cases present : ∃ k : Int, pentagonal k = n
  · obtain ⟨k, equals⟩ := present
    have member := pentagonal_index_in_window k n precision equals inside
    have unique (j : Int) : (pentagonal j = n) ↔ j = k := by
      rw [← equals, pentagonal_inj]
    calc
      manualEtaCoefficient (R := R) precision n =
          (Int.negOnePow k : R) := by
        simp only [manualEtaCoefficient, unique,
          Finset.sum_ite_eq', member, ↓reduceIte]
      _ = PowerSeries.coeff n (PowerSeries.pentagonalSeries R) := by
        rw [← equals, PowerSeries.coeff_pentagonalSeries_pentagonal]
  · have absent : n ∉ Set.range pentagonal := by
      simpa only [Set.mem_range] using present
    have noIndex (k : Int) : ¬ pentagonal k = n := by
      intro equals
      exact present ⟨k, equals⟩
    simp [manualEtaCoefficient, noIndex,
      PowerSeries.coeff_pentagonalSeries_eq_zero R absent]

/-- Euler's proved pentagonal theorem turns the source-shaped coefficient
certificate into the genuine formal infinite product. -/
theorem manual_eta_matches_euler_product {R : Type*} [CommRing R]
    [TopologicalSpace R] [T2Space R]
    (precision n : Nat) (inside : n < precision) :
    manualEtaCoefficient (R := R) precision n =
      PowerSeries.coeff n
        (∏' k : Nat, (1 - PowerSeries.X ^ (k+1) : PowerSeries R)) := by
  rw [PowerSeries.WithPiTopology.tprod_one_sub_X_pow]
  exact manual_eta_coefficient_correct precision n inside
end Cryptopals.SEAEtaEuler
