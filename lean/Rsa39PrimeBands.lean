import Rsa39PrimeBudget
import Mathlib.Analysis.Complex.ExponentialBounds

/-!
The rational part of the Challenge 39 prime-counting bridge.  The published
explicit theta estimate is deliberately a theorem *parameter*, not an axiom.
This file separates its analytic consequences from the finite retry budget.
-/

namespace Cryptopals.Rsa39PrimeBands

open Cryptopals.Rsa39PrimeBudget

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

abbrev Core := Fin (2^1022)

def quarterCut : Nat := 3 * 2^1022

def thirdCut : Nat := (2 * 2^1024 + 2) / 3

def upperQuarter : Finset Core :=
  primeCores.filter (fun core => quarterCut ≤ candidate core)

def upperThird : Finset Core :=
  primeCores.filter (fun core => thirdCut ≤ candidate core)

theorem cut_ranges :
    2^1023 ≤ quarterCut ∧ quarterCut ≤ 2^1024 ∧
    2^1023 ≤ thirdCut ∧ thirdCut ≤ 2^1024 := by
  unfold quarterCut thirdCut
  decide

theorem quarterCut_forces_width (p : Nat) (h : quarterCut ≤ p) :
    3 * 2^1024 ≤ 4 * p := by
  have hPower : 3 * 2^1024 = 4 * quarterCut := by
    unfold quarterCut
    decide
  omega

theorem thirdCut_forces_width (p : Nat) (h : thirdCut ≤ p) :
    2 * 2^1024 ≤ 3 * p := by
  unfold thirdCut at h
  omega

def intervalPrimes : Finset Nat :=
  (Finset.Ico (2^1023) (2^1024)).filter
    (fun p => Nat.Prime p ∧ p % 3 = 2)

def residuePrimes (lo hi : Nat) : Finset Nat :=
  (Finset.Ico lo hi).filter (fun p => Nat.Prime p ∧ p % 3 = 2)

noncomputable def thetaBelow (hi : Nat) : ℝ :=
  (residuePrimes 0 hi).sum (fun p => Real.log (p : ℝ))

theorem residuePrimes_partition (lo hi : Nat) (h : lo ≤ hi) :
    residuePrimes 0 hi = residuePrimes 0 lo ∪ residuePrimes lo hi := by
  unfold residuePrimes
  rw [← Finset.filter_union, Finset.Ico_union_Ico_eq_Ico (Nat.zero_le lo) h]

theorem residuePrimes_disjoint (lo hi : Nat) :
    Disjoint (residuePrimes 0 lo) (residuePrimes lo hi) := by
  apply Finset.disjoint_left.mpr
  intro p hpLow hpHigh
  have hLow := (Finset.mem_Ico.mp (Finset.mem_filter.mp hpLow).1).2
  have hHigh := (Finset.mem_Ico.mp (Finset.mem_filter.mp hpHigh).1).1
  omega

theorem theta_interval (lo hi : Nat) (h : lo ≤ hi) :
    thetaBelow hi - thetaBelow lo =
      (residuePrimes lo hi).sum (fun p => Real.log (p : ℝ)) := by
  have hPartition := residuePrimes_partition lo hi h
  have hDisjoint := residuePrimes_disjoint lo hi
  unfold thetaBelow
  rw [hPartition, Finset.sum_union hDisjoint]
  exact add_sub_cancel_left _ _

theorem candidate_prime_image : primeCores.image candidate = intervalPrimes := by
  ext p
  constructor
  · intro hp
    obtain ⟨core, hCore, hValue⟩ := Finset.mem_image.mp hp
    obtain ⟨hLower, hUpper⟩ := candidate_in_range core
    have hPrime := (Finset.mem_filter.mp hCore).2
    simp only [intervalPrimes, Finset.mem_filter, Finset.mem_Ico]
    constructor
    · exact ⟨by simpa [hValue] using hLower,
        by simpa [hValue] using hUpper⟩
    · simpa [hValue] using hPrime
  · intro hp
    have hInfo := (Finset.mem_filter.mp hp).2
    have hRange := (Finset.mem_Ico.mp (Finset.mem_filter.mp hp).1)
    have hNeTwo : p ≠ 2 := by omega
    obtain ⟨k, hk⟩ := hInfo.1.odd_of_ne_two hNeTwo
    have hOdd : p % 2 = 1 := by omega
    obtain ⟨core, hValue⟩ := candidate_surjective_on_odd p hRange.1 hRange.2 hOdd
    apply Finset.mem_image.mpr
    refine ⟨core, ?_, hValue⟩
    exact Finset.mem_filter.mpr ⟨Finset.mem_univ _, by simpa [hValue] using hInfo⟩

theorem candidate_band_image (cut : Nat)
    (hCutLow : 2^1023 ≤ cut) (hCutHigh : cut ≤ 2^1024) :
    (primeCores.filter (fun core => cut ≤ candidate core)).image candidate =
      residuePrimes cut (2^1024) := by
  ext p
  constructor
  · intro hp
    obtain ⟨core, hCore, hValue⟩ := Finset.mem_image.mp hp
    have hCut := (Finset.mem_filter.mp hCore).2
    have hPrime := (Finset.mem_filter.mp (Finset.mem_filter.mp hCore).1).2
    have hUpper := (candidate_in_range core).2
    exact Finset.mem_filter.mpr
      ⟨Finset.mem_Ico.mpr ⟨by simpa [hValue] using hCut,
        by simpa [hValue] using hUpper⟩, by simpa [hValue] using hPrime⟩
  · intro hp
    have hRange := Finset.mem_Ico.mp (Finset.mem_filter.mp hp).1
    have hPrime := (Finset.mem_filter.mp hp).2
    have hNeTwo : p ≠ 2 := by omega
    obtain ⟨k, hk⟩ := hPrime.1.odd_of_ne_two hNeTwo
    have hOdd : p % 2 = 1 := by omega
    obtain ⟨core, hValue⟩ := candidate_surjective_on_odd p
      (by omega) hRange.2 hOdd
    apply Finset.mem_image.mpr
    refine ⟨core, ?_, hValue⟩
    apply Finset.mem_filter.mpr
    constructor
    · exact Finset.mem_filter.mpr
        ⟨Finset.mem_univ _, by simpa [hValue] using hPrime⟩
    · simpa [hValue] using hRange.1

noncomputable def thetaMass (s : Finset Core) : ℝ :=
  s.sum (fun core => Real.log (candidate core : ℝ))

theorem thetaMass_eq_interval_sum :
    thetaMass primeCores =
      intervalPrimes.sum (fun p => Real.log (p : ℝ)) := by
  rw [← candidate_prime_image]
  unfold thetaMass
  symm
  apply Finset.sum_image
  intro a _ b _ equality
  exact candidate_injective equality

theorem thetaMass_eq_endpoint_difference :
    thetaMass primeCores = thetaBelow (2^1024) - thetaBelow (2^1023) := by
  rw [theta_interval (2^1023) (2^1024) (by decide)]
  exact thetaMass_eq_interval_sum.trans (by rfl)

theorem thetaMass_band_eq_endpoint_difference (cut : Nat)
    (hCutLow : 2^1023 ≤ cut) (hCutHigh : cut ≤ 2^1024) :
    thetaMass (primeCores.filter (fun core => cut ≤ candidate core)) =
      thetaBelow (2^1024) - thetaBelow cut := by
  rw [theta_interval cut (2^1024) hCutHigh]
  rw [← candidate_band_image cut hCutLow hCutHigh]
  unfold thetaMass
  symm
  apply Finset.sum_image
  intro a _ b _ equality
  exact candidate_injective equality

theorem quarter_mass_eq_endpoint_difference :
    thetaMass upperQuarter = thetaBelow (2^1024) - thetaBelow quarterCut := by
  exact thetaMass_band_eq_endpoint_difference quarterCut cut_ranges.1 cut_ranges.2.1

theorem third_mass_eq_endpoint_difference :
    thetaMass upperThird = thetaBelow (2^1024) - thetaBelow thirdCut := by
  exact thetaMass_band_eq_endpoint_difference thirdCut cut_ranges.2.2.1 cut_ranges.2.2.2

/-- The logarithms of the two power-of-two endpoints fit the rational
enclosure used to convert the published theta estimate to a prime count. -/
theorem log_power_endpoints :
    (709 : ℝ) < Real.log ((2 : ℝ)^1023) ∧
    Real.log ((2 : ℝ)^1024) < 710 := by
  rw [Real.log_pow, Real.log_pow]
  constructor
  · calc
      (709 : ℝ) < 1023 * (0.6931471803 : ℝ) := by norm_num
      _ < 1023 * Real.log 2 := by
        exact mul_lt_mul_of_pos_left Real.log_two_gt_d9 (by norm_num)
  · calc
      1024 * Real.log 2 < 1024 * (0.6931471808 : ℝ) := by
        exact mul_lt_mul_of_pos_left Real.log_two_lt_d9 (by norm_num)
      _ < 710 := by norm_num

/-- Bennett--Martin--O'Bryant--Rechnitzer's explicit theta estimate,
specialized to integer endpoints and the residue class 2 modulo 3. Since
`thetaBelow (x+1)` counts exactly the primes `p ≤ x`, this is the published
mathematical statement used as an explicit theorem hypothesis. -/
def PublishedThetaBound : Prop :=
  ∀ x : Nat, 8 * 10^9 ≤ x →
    |thetaBelow (x + 1) - (x : ℝ)/2| ≤
      (x : ℝ) / (160 * Real.log (x : ℝ))

theorem log_large_endpoint (N : Nat) (hMin : 2^1022 ≤ N - 1) :
    (708 : ℝ) < Real.log ((N - 1 : Nat) : ℝ) := by
  have hBase : (708 : ℝ) < Real.log ((2 : ℝ)^1022) := by
    rw [Real.log_pow]
    calc
      (708 : ℝ) < 1022 * (0.6931471803 : ℝ) := by norm_num
      _ < 1022 * Real.log 2 := by
        exact mul_lt_mul_of_pos_left Real.log_two_gt_d9 (by norm_num)
  have hCast : (2 : ℝ)^1022 ≤ ((N - 1 : Nat) : ℝ) := by exact_mod_cast hMin
  exact lt_of_lt_of_le hBase (Real.log_le_log (by positivity) hCast)

theorem endpoint_estimate_from_published
    (N : Nat) (hMin : 2^1022 ≤ N - 1) (h : PublishedThetaBound) :
    ((N : ℝ) - 1)/2 - (N : ℝ)/(160*708) ≤ thetaBelow N ∧
    thetaBelow N ≤ ((N : ℝ) - 1)/2 + (N : ℝ)/(160*708) := by
  have hPaper :
      |thetaBelow N - ((N - 1 : Nat) : ℝ)/2| ≤
        ((N - 1 : Nat) : ℝ) /
          (160 * Real.log ((N - 1 : Nat) : ℝ)) := by
    have hRaw := h (N - 1) (by omega)
    have hN : N - 1 + 1 = N := by omega
    rw [hN] at hRaw
    exact hRaw
  have hLog := log_large_endpoint N hMin
  have hError :
      ((N - 1 : Nat) : ℝ) /
        (160 * Real.log ((N - 1 : Nat) : ℝ)) ≤
        (N : ℝ)/(160*708) := by
    calc
      ((N - 1 : Nat) : ℝ) /
          (160 * Real.log ((N - 1 : Nat) : ℝ)) ≤
          ((N - 1 : Nat) : ℝ)/(160*708) := by
            apply div_le_div_of_nonneg_left (by positivity) (by norm_num)
            nlinarith only [hLog]
      _ ≤ (N : ℝ)/(160*708) := by
        apply div_le_div_of_nonneg_right (by exact_mod_cast Nat.sub_le N 1)
        norm_num
  have hCastSub : ((N - 1 : Nat) : ℝ) = (N : ℝ) - 1 := by
    rw [Nat.cast_sub (by omega)]
    norm_num
  obtain ⟨hLow, hHigh⟩ := abs_le.mp hPaper
  rw [hCastSub] at hLow hHigh hError
  constructor <;> linarith only [hLow, hHigh, hError]

theorem candidate_log_bounds (core : Core) :
    (709 : ℝ) < Real.log (candidate core : ℝ) ∧
    Real.log (candidate core : ℝ) < 710 := by
  obtain ⟨hLower, hUpper⟩ := candidate_in_range core
  have hLowerR : (2 : ℝ)^1023 ≤ (candidate core : ℝ) := by exact_mod_cast hLower
  have hUpperR : (candidate core : ℝ) < (2 : ℝ)^1024 := by exact_mod_cast hUpper
  obtain ⟨hLogLower, hLogUpper⟩ := log_power_endpoints
  exact ⟨lt_of_lt_of_le hLogLower (Real.log_le_log (by positivity) hLowerR),
    lt_trans (Real.log_lt_log (by positivity) hUpperR) hLogUpper⟩

theorem thetaMass_card_bounds (s : Finset Core) :
    709 * (s.card : ℝ) ≤ thetaMass s ∧
    thetaMass s ≤ 710 * (s.card : ℝ) := by
  constructor
  · calc
      709 * (s.card : ℝ) = s.sum (fun _ => (709 : ℝ)) := by simp [mul_comm]
      _ ≤ thetaMass s := by
        unfold thetaMass
        apply Finset.sum_le_sum
        intro core _
        exact (candidate_log_bounds core).1.le
  · calc
      thetaMass s ≤ s.sum (fun _ => (710 : ℝ)) := by
        unfold thetaMass
        apply Finset.sum_le_sum
        intro core _
        exact (candidate_log_bounds core).2.le
      _ = 710 * (s.card : ℝ) := by simp [mul_comm]

/-- A purely rational conversion. `full` is the theta mass of eligible
primes in the high half of the 1024-bit range; `upperQuarter` and
`upperThird` are the masses above 3U/4 and 2U/3 respectively. The six
mass/cardinality inequalities are exactly the consequences needed from
the paper's theta bound and `log L ≤ log p ≤ log U`. -/
theorem band_counts_from_theta_masses
    (U full upperQuarter upperThird : ℝ) (n a b : ℕ)
    (hU : 320000 ≤ U)
    (hFullLower : U * (1/4 - 3/(320*708)) ≤ full)
    (hFullUpper : full ≤ U * (1/4 + 3/(320*708)))
    (hQuarterLower : U * (1/8 - 7/(640*708)) ≤ upperQuarter)
    (hThirdLower : U * (1/6 - 1/(80*708) - 1/1000) ≤ upperThird)
    (hFullByCount : full ≤ 710 * (n : ℝ))
    (hCountByFull : 709 * (n : ℝ) ≤ full)
    (hQuarterByCount : upperQuarter ≤ 710 * (a : ℝ))
    (hThirdByCount : upperThird ≤ 710 * (b : ℝ)) :
    U / 4 ≤ 800 * (n : ℝ) ∧
    100 ≤ n ∧
    49 * n ≤ 100 * a ∧
    65 * n ≤ 100 * b := by
  have hcount : U / 4 ≤ 800 * (n : ℝ) := by
    linarith only [hFullLower, hFullByCount]
  have hn : 100 ≤ n := by
    have hnReal : (100 : ℝ) ≤ n := by
      linarith only [hcount, hU]
    exact_mod_cast hnReal
  have haReal : (49 : ℝ) * n ≤ 100 * a := by
    linarith only [hQuarterLower, hQuarterByCount, hFullUpper, hCountByFull]
  have hbReal : (65 : ℝ) * n ≤ 100 * b := by
    linarith only [hThirdLower, hThirdByCount, hFullUpper, hCountByFull]
  exact ⟨hcount, hn, by exact_mod_cast haReal, by exact_mod_cast hbReal⟩

/-- The interval mass estimates are elementary consequences of endpoint
theta estimates with the published `x/(160 log x)` error, after bounding the
four logarithms below by 708. The third cut is rounded upward, so its
`1/2` endpoint loss is absorbed by the `U/1000` slack. -/
theorem masses_from_endpoint_estimates
    (U L Q T upper half quarter third : ℝ)
    (hU : 320000 ≤ U)
    (hUL : U = 2 * L)
    (hUQ : 4 * Q = 3 * U)
    (hUT : 3 * (T - 1) ≤ 2 * U)
    (hUpperLower : (U - 1)/2 - U/(160*708) ≤ upper)
    (hUpperUpper : upper ≤ (U - 1)/2 + U/(160*708))
    (hHalfLower : (L - 1)/2 - L/(160*708) ≤ half)
    (hHalfUpper : half ≤ (L - 1)/2 + L/(160*708))
    (hQuarterUpper : quarter ≤ (Q - 1)/2 + Q/(160*708))
    (hThirdUpper : third ≤ (T - 1)/2 + U/(160*708)) :
    U * (1/4 - 3/(320*708)) ≤ upper - half ∧
    upper - half ≤ U * (1/4 + 3/(320*708)) ∧
    U * (1/8 - 7/(640*708)) ≤ upper - quarter ∧
    U * (1/6 - 1/(80*708) - 1/1000) ≤ upper - third := by
  constructor
  · linarith only [hUL, hUpperLower, hHalfUpper]
  constructor
  · linarith only [hUL, hUpperUpper, hHalfLower]
  constructor
  · linarith only [hUQ, hUpperLower, hQuarterUpper]
  · linarith only [hU, hUT, hUpperLower, hThirdUpper]

private noncomputable def upperReal : ℝ := (2 : ℝ)^1024
private noncomputable def halfReal : ℝ := (2 : ℝ)^1023

/-- All remaining analytic input is exposed as mass bounds on the *actual*
filtered candidate sets. The finite-count and band-fraction consequences are
now Lean theorems, ready for the published endpoint theta inequalities. -/
theorem source_band_counts
    (hFullLower : (2 : ℝ)^1024 * (1/4 - 3/(320*708)) ≤ thetaMass primeCores)
    (hFullUpper : thetaMass primeCores ≤ (2 : ℝ)^1024 * (1/4 + 3/(320*708)))
    (hQuarterLower : (2 : ℝ)^1024 * (1/8 - 7/(640*708)) ≤ thetaMass upperQuarter)
    (hThirdLower : (2 : ℝ)^1024 * (1/6 - 1/(80*708) - 1/1000) ≤ thetaMass upperThird) :
    PrimePopulationLowerBound ∧
    100 ≤ primeCores.card ∧
    49 * primeCores.card ≤ 100 * upperQuarter.card ∧
    65 * primeCores.card ≤ 100 * upperThird.card := by
  have hU : (320000 : ℝ) ≤ (2 : ℝ)^1024 := by norm_num
  have hFull := thetaMass_card_bounds primeCores
  have hQuarter := thetaMass_card_bounds upperQuarter
  have hThird := thetaMass_card_bounds upperThird
  obtain ⟨hDensity, hN, hA, hB⟩ :=
    band_counts_from_theta_masses ((2 : ℝ)^1024)
      (thetaMass primeCores) (thetaMass upperQuarter) (thetaMass upperThird)
      primeCores.card upperQuarter.card upperThird.card hU
      hFullLower hFullUpper hQuarterLower hThirdLower
      hFull.2 hFull.1 hQuarter.2 hThird.2
  have hDensityNat : 2^1022 ≤ 800 * primeCores.card := by
    have hReal : ((2^1022 : Nat) : ℝ) ≤ 800 * (primeCores.card : ℝ) := by
      convert hDensity using 1
      norm_num [pow_succ, pow_mul]
    exact_mod_cast hReal
  have hPrime : PrimePopulationLowerBound := by
    unfold PrimePopulationLowerBound
    exact hDensityNat
  exact ⟨hPrime, hN, hA, hB⟩

/-- The exact six endpoint consequences needed from the published
arithmetic-progression theta estimate imply the prime population and both
key-pair band ratios for the real source candidate set. No giant interval is
enumerated. -/
theorem source_band_counts_from_endpoint_estimates
    (hUpperLower : (upperReal - 1)/2 - upperReal/(160*708) ≤ thetaBelow (2^1024))
    (hUpperUpper : thetaBelow (2^1024) ≤ (upperReal - 1)/2 + upperReal/(160*708))
    (hHalfLower : (halfReal - 1)/2 - halfReal/(160*708) ≤ thetaBelow (2^1023))
    (hHalfUpper : thetaBelow (2^1023) ≤ (halfReal - 1)/2 + halfReal/(160*708))
    (hQuarterUpper : thetaBelow quarterCut ≤ ((quarterCut : ℝ) - 1)/2 +
      (quarterCut : ℝ)/(160*708))
    (hThirdUpper : thetaBelow thirdCut ≤ ((thirdCut : ℝ) - 1)/2 +
      upperReal/(160*708)) :
    PrimePopulationLowerBound ∧
    100 ≤ primeCores.card ∧
    49 * primeCores.card ≤ 100 * upperQuarter.card ∧
    65 * primeCores.card ≤ 100 * upperThird.card := by
  have hU : (320000 : ℝ) ≤ upperReal := by norm_num [upperReal]
  have hUL : upperReal = 2 * halfReal := by
    have h : 2^1024 = 2 * 2^1023 := by decide
    change (2 : ℝ)^1024 = 2 * (2 : ℝ)^1023
    exact_mod_cast h
  have hUQ : 4 * (quarterCut : ℝ) = 3 * upperReal := by
    have h : 4 * quarterCut = 3 * 2^1024 := by unfold quarterCut; decide
    change 4 * (quarterCut : ℝ) = 3 * (2 : ℝ)^1024
    exact_mod_cast h
  have hUT : 3 * ((thirdCut : ℝ) - 1) ≤ 2 * upperReal := by
    have h : 3 * thirdCut ≤ 2 * 2^1024 + 3 := by unfold thirdCut; decide
    have hReal : 3 * (thirdCut : ℝ) ≤ 2 * upperReal + 3 := by
      change 3 * (thirdCut : ℝ) ≤ 2 * (2 : ℝ)^1024 + 3
      exact_mod_cast h
    linarith only [hReal]
  obtain ⟨hMassFullLow, hMassFullHigh, hMassQuarter, hMassThird⟩ :=
    masses_from_endpoint_estimates upperReal halfReal (quarterCut : ℝ)
      (thirdCut : ℝ) (thetaBelow (2^1024)) (thetaBelow (2^1023))
      (thetaBelow quarterCut) (thetaBelow thirdCut)
      hU hUL hUQ hUT hUpperLower hUpperUpper hHalfLower hHalfUpper
      hQuarterUpper hThirdUpper
  apply source_band_counts
  · simpa only [upperReal, thetaMass_eq_endpoint_difference] using hMassFullLow
  · simpa only [upperReal, thetaMass_eq_endpoint_difference] using hMassFullHigh
  · simpa only [upperReal, quarter_mass_eq_endpoint_difference] using hMassQuarter
  · simpa only [upperReal, third_mass_eq_endpoint_difference] using hMassThird

/-- The explicit published theta estimate alone implies the quantitative
finite prime counts needed by the source sampler at the default 1024-bit
factor size. It remains an explicit premise, never a local axiom. -/
theorem source_band_counts_from_published
    (h : PublishedThetaBound) :
    PrimePopulationLowerBound ∧
    100 ≤ primeCores.card ∧
    49 * primeCores.card ≤ 100 * upperQuarter.card ∧
    65 * primeCores.card ≤ 100 * upperThird.card := by
  have hUpper := endpoint_estimate_from_published (2^1024) (by decide) h
  have hHalf := endpoint_estimate_from_published (2^1023) (by decide) h
  have hQuarter := endpoint_estimate_from_published quarterCut
    (by unfold quarterCut; decide) h
  have hThird := endpoint_estimate_from_published thirdCut
    (by unfold thirdCut; decide) h
  apply source_band_counts_from_endpoint_estimates
  · simpa only [upperReal, Nat.cast_pow, Nat.cast_ofNat] using hUpper.1
  · simpa only [upperReal, Nat.cast_pow, Nat.cast_ofNat] using hUpper.2
  · simpa only [halfReal, Nat.cast_pow, Nat.cast_ofNat] using hHalf.1
  · simpa only [halfReal, Nat.cast_pow, Nat.cast_ofNat] using hHalf.2
  · exact hQuarter.2
  · have hCut : (thirdCut : ℝ) ≤ upperReal := by
      change (thirdCut : ℝ) ≤ (2 : ℝ)^1024
      exact_mod_cast cut_ranges.2.2.2
    have hThirdUpper : thetaBelow thirdCut ≤
        ((thirdCut : ℝ) - 1)/2 + upperReal/(160*708) := by
      have hT := hThird.2
      change thetaBelow thirdCut ≤
        ((thirdCut : ℝ) - 1)/2 + (thirdCut : ℝ)/(160*708) at hT
      linarith only [hT, hCut]
    exact hThirdUpper

end Cryptopals.Rsa39PrimeBands
