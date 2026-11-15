import CollisionSearchProbability

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionProbabilityBudget

/-- Ceiling division; positive good choices are required at its use site. -/
def blockTrials (population good : Nat) : Nat := (population + good - 1) / good

theorem block_covers_population (population good : Nat) (positive : 0 < good) :
    population ≤ blockTrials population good * good := by
  have remainder := Nat.mod_lt (population + good - 1) positive
  have decomposition := Nat.mod_add_div (population + good - 1) good
  rw [Nat.mul_comm good] at decomposition
  unfold blockTrials
  omega

theorem block_positive (population good : Nat) (positivePopulation : 0 < population) (positiveGood : 0 < good) :
    0 < blockTrials population good := by
  have covered := block_covers_population population good positiveGood
  by_contra absent
  have zero : blockTrials population good = 0 := by omega
  rw [zero, Nat.zero_mul] at covered
  omega

/-- Bernoulli gives a half-failure block for any fixed number of good
uniform choices, including a singleton target cache. -/
theorem good_choice_block_halves (population good trials : Nat)
    (within : good ≤ population) (positive : 0 < trials) (covered : population ≤ trials * good) :
    2 * (population - good) ^ trials ≤ population ^ trials := by
  have bernoulli : (population - good) ^ trials +
      trials * (population - good) ^ (trials - 1) * good ≤ population ^ trials := by
    simpa [Nat.sub_add_cancel within] using
      (pow_add_mul_le_add_pow (a := population - good) (b := good) (Nat.zero_le _) (by omega) trials)
  have tail : (population - good) ^ trials ≤ trials * (population - good) ^ (trials - 1) * good := by
    calc
      (population - good) ^ trials =
          (population - good) ^ (trials - 1 + 1) := by rw [Nat.sub_add_cancel (show 1 ≤ trials by omega)]
      _ = (population - good) * (population - good) ^ (trials - 1) := by rw [Nat.pow_succ']
      _ ≤ population * (population - good) ^ (trials - 1) := Nat.mul_le_mul_right _ (by omega)
      _ ≤ (trials * good) * (population - good) ^ (trials - 1) := Nat.mul_le_mul_right _ covered
      _ = trials * (population - good) ^ (trials - 1) * good := by ac_rfl
  omega

theorem ceiling_block_halves (population good : Nat) (positivePopulation : 0 < population)
    (positiveGood : 0 < good) (within : good ≤ population) :
    2 * (population - good) ^ blockTrials population good ≤ population ^ blockTrials population good :=
  good_choice_block_halves population good (blockTrials population good) within
    (block_positive population good positivePopulation positiveGood) (block_covers_population population good positiveGood)

/-- Ceiling log2 for an event allocation. It wastes no extra bit when the
number of events is a power of two. -/
def unionBits (events : Nat) : Nat := (events - 1).size

theorem event_allocation (events : Nat) : events ≤ 2 ^ unionBits events := by
  have larger := Nat.lt_size_self (events - 1)
  unfold unionBits
  omega

theorem block_union_budget (population good block events bits spare : Nat)
    (half : 2 * (population - good) ^ block ≤ population ^ block)
    (allocated : events ≤ 2 ^ spare) :
    events * (population - good) ^ (block * (bits + spare)) * 2 ^ bits ≤
      population ^ (block * (bits + spare)) := by
  have repeated := Nat.pow_le_pow_left half (bits + spare)
  have bound : 2 ^ (bits + spare) * (population - good) ^ (block * (bits + spare)) ≤
      population ^ (block * (bits + spare)) := by
    simpa only [Nat.mul_pow, Nat.pow_mul] using repeated
  have allowance : events * 2 ^ bits ≤ 2 ^ (bits + spare) := by
    rw [Nat.pow_add]
    simpa only [Nat.mul_comm] using Nat.mul_le_mul_right (2 ^ bits) allocated
  calc
    _ = (events * 2 ^ bits) * (population - good) ^ (block * (bits + spare)) := by ac_rfl
    _ ≤ 2 ^ (bits + spare) * (population - good) ^ (block * (bits + spare)) := Nat.mul_le_mul_right _ allowance
    _ ≤ _ := bound

def bridgeTrials (population good events bits : Nat) : Nat :=
  blockTrials population good * (bits + unionBits events)

theorem adaptive_bridge_union_budget (population good events bits : Nat)
    (positivePopulation : 0 < population) (positiveGood : 0 < good) (within : good ≤ population)
    (continues : List (Fin population) → Fin population → Bool)
    (hazard : ∀ history, ((Finset.univ : Finset (Fin population)).filter
      (fun choice => continues history choice = true)).card ≤ population - good) :
    events * CollisionSearchProbability.failureCount population continues (bridgeTrials population good events bits) [] *
      2 ^ bits ≤ population ^ bridgeTrials population good events bits := by
  have count := CollisionSearchProbability.adaptive_failure_count_bound population (population - good) continues hazard
    (bridgeTrials population good events bits) []
  have budget := block_union_budget population good (blockTrials population good) events bits (unionBits events)
    (ceiling_block_halves population good positivePopulation positiveGood within) (event_allocation events)
  exact (Nat.mul_le_mul_right (2 ^ bits) (Nat.mul_le_mul_left events count)).trans budget

/-- A per-attempt rate is a finite count inequality, not an independence
claim about a concrete compression function. -/
theorem power_rate_union_budget (population bad rate attempts events bits spare : Nat)
    (perAttempt : 2 ^ rate * bad ≤ population)
    (enough : bits + spare ≤ rate * attempts) (allocated : events ≤ 2 ^ spare) :
    events * bad ^ attempts * 2 ^ bits ≤ population ^ attempts := by
  have repeated := Nat.pow_le_pow_left perAttempt attempts
  have bound : 2 ^ (rate * attempts) * bad ^ attempts ≤ population ^ attempts := by
    simpa only [Nat.mul_pow, Nat.pow_mul] using repeated
  have allowance : events * 2 ^ bits ≤ 2 ^ (rate * attempts) := by
    calc
      events * 2 ^ bits ≤ 2 ^ spare * 2 ^ bits := Nat.mul_le_mul_right _ allocated
      _ = 2 ^ (bits + spare) := by rw [Nat.pow_add, Nat.mul_comm]
      _ ≤ _ := Nat.pow_le_pow_right (by decide) enough
  calc
    _ = (events * 2 ^ bits) * bad ^ attempts := by ac_rfl
    _ ≤ 2 ^ (rate * attempts) * bad ^ attempts := Nat.mul_le_mul_right _ allowance
    _ ≤ _ := bound

def retryTrials (rate events bits : Nat) : Nat := blockTrials (bits + unionBits events) rate

theorem adaptive_retry_union_budget (population bad rate events bits : Nat) (positiveRate : 0 < rate)
    (perAttempt : 2 ^ rate * bad ≤ population)
    (continues : List (Fin population) → Fin population → Bool)
    (hazard : ∀ history, ((Finset.univ : Finset (Fin population)).filter
      (fun choice => continues history choice = true)).card ≤ bad) :
    events * CollisionSearchProbability.failureCount population continues (retryTrials rate events bits) [] * 2 ^ bits ≤
      population ^ retryTrials rate events bits := by
  have count := CollisionSearchProbability.adaptive_failure_count_bound population bad continues hazard
    (retryTrials rate events bits) []
  have cover := block_covers_population (bits + unionBits events) rate positiveRate
  rw [Nat.mul_comm] at cover
  have budget := power_rate_union_budget population bad rate (retryTrials rate events bits) events bits
    (unionBits events) perAttempt cover (event_allocation events)
  exact (Nat.mul_le_mul_right (2 ^ bits) (Nat.mul_le_mul_left events count)).trans budget

theorem bridge_128_probability (population good events : Nat)
    (positivePopulation : 0 < population) (positiveGood : 0 < good) (within : good ≤ population)
    (continues : List (Fin population) → Fin population → Bool)
    (hazard : ∀ history, ((Finset.univ : Finset (Fin population)).filter
      (fun choice => continues history choice = true)).card ≤ population - good) :
    ((events * CollisionSearchProbability.failureCount population continues (bridgeTrials population good events 128) [] : Nat) : Rat) /
        ((population ^ bridgeTrials population good events 128 : Nat) : Rat) ≤
      (1 : Rat) / ((2 ^ 128 : Nat) : Rat) := by
  have denominator : (0 : Rat) < ((population ^ bridgeTrials population good events 128 : Nat) : Rat) := by
    exact_mod_cast Nat.pow_pos positivePopulation
  have security : (0 : Rat) < ((2 ^ 128 : Nat) : Rat) := by exact_mod_cast (Nat.pow_pos (by decide : 0 < 2) : 0 < 2 ^ 128)
  apply (div_le_div_iff₀ denominator security).mpr
  simp only [one_mul]
  exact_mod_cast adaptive_bridge_union_budget population good events 128 positivePopulation positiveGood within continues hazard

theorem source_16bit_retry_budget : retryTrials 6 1024 128 = 23 := by decide +kernel

end Cryptopals.CollisionProbabilityBudget
