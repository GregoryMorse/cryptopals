import Std

/-! Exact finite-outcome reliability contracts used by the executable solvers. -/
namespace Cryptopals.Reliability

def MeetsFailureBound (failure total attempts bits : Nat) : Prop :=
  failure ^ attempts * 2 ^ bits ≤ total ^ attempts

def MeetsUnionBound (events failure total attempts bits : Nat) : Prop :=
  events * failure ^ attempts * 2 ^ bits ≤ total ^ attempts

/-- A union bound for two distinct failure modes, such as an incorrect answer
    and a bounded search that returns no answer. -/
def MeetsCombinedBound
    (wrongNumerator wrongDenominator exhaustedNumerator exhaustedDenominator bits : Nat) : Prop :=
  (wrongNumerator * exhaustedDenominator +
    exhaustedNumerator * wrongDenominator) * 2 ^ bits ≤
      wrongDenominator * exhaustedDenominator

/-- A uniform per-challenge allowance sufficient for a portfolio-wide target. -/
def MeetsPortfolioBound (challenges perChallengeBits totalBits : Nat) : Prop :=
  challenges * 2 ^ totalBits ≤ 2 ^ perChallengeBits

theorem two_half_allocations_meet_128 :
    MeetsCombinedBound 1 (2^129) 1 (2^129) 128 := by
  unfold MeetsCombinedBound
  decide

theorem sixty_six_challenge_allocation : MeetsPortfolioBound 66 135 128 := by
  unfold MeetsPortfolioBound
  decide

theorem sixty_six_challenges_two_modes : 66 * 2 * 2^128 ≤ 2^136 := by decide

theorem twelve_miller_rabin_batches_meet_128 :
    MeetsUnionBound 12 1 4 80 128 := by
  unfold MeetsUnionBound
  decide

/-- For one SEA field check, eighty independent Miller–Rabin witnesses
    contribute at most `4^-80` false acceptance. At most eighty bounded
    rejection samplers contribute at most `80 * 2^-256` exhaustion under
    independent uniform bits. Their sum is below the engineering target.
    The uniformity and strong-liar bounds are external premises. -/
theorem sea_prime_validation_budget :
    MeetsCombinedBound 1 (4^80) 80 (2^256) 128 := by
  unfold MeetsCombinedBound
  decide

set_option maxRecDepth 10000
set_option exponentiation.threshold 100000

/-- Thirty fault-oracle bit stages, each allotted 68,096 coordinate trials.
If each fresh coordinate has conditional success probability at least 1/512,
the union bound on search exhaustion is below 2^-128. The hazard premise is
separate: this theorem does not assert that deterministic SHA-256 has it. -/
theorem fault66_conditional_search_budget :
    MeetsUnionBound 30 511 512 (512 * 133) 128 := by
  unfold MeetsUnionBound
  have half : 2 * 511 ^ 512 <= 512 ^ 512 := by decide +kernel
  have repeated := Nat.pow_le_pow_left half 133
  have factors : 2 ^ 133 * 511 ^ (512 * 133) <=
      512 ^ (512 * 133) := by
    calc
      2 ^ 133 * 511 ^ (512 * 133) =
          (2 * 511 ^ 512) ^ 133 := by
            rw [Nat.mul_pow, Nat.pow_mul]
      _ <= (512 ^ 512) ^ 133 := repeated
      _ = 512 ^ (512 * 133) := by rw [Nat.pow_mul]
  have allocation : 30 * 2 ^ 128 <= 2 ^ 133 := by decide
  calc
    30 * 511 ^ (512 * 133) * 2 ^ 128 =
        (30 * 2 ^ 128) * 511 ^ (512 * 133) :=
      Nat.mul_right_comm _ _ _
    _ <= 2 ^ 133 * 511 ^ (512 * 133) :=
      Nat.mul_le_mul_right _ allocation
    _ <= 512 ^ (512 * 133) := factors

theorem fault66_coordinate_allocation :
    30 * (512 * 133) <= 2 ^ 21 - 1 := by decide

theorem verified_result_cannot_be_wrong {Result : Type} (Correct : Result → Prop) (verify : Result → Bool)
    (result : Result) (accepted : verify result = true)
    (sound : ∀ candidate, verify candidate = true → Correct candidate) : Correct result :=
  sound result accepted

theorem independent_failures_count (failure attempts : Nat) :
    (List.replicate attempts failure).prod = failure ^ attempts := by
  simp

theorem failure_bound_monotone (failure total attempts extra bits : Nat)
    (base : failure ≤ total) (bound : MeetsFailureBound failure total attempts bits) :
    MeetsFailureBound failure total (attempts + extra) bits := by
  unfold MeetsFailureBound at bound ⊢
  rw [Nat.pow_add, Nat.pow_add]
  calc
    failure ^ attempts * failure ^ extra * 2 ^ bits =
        (failure ^ attempts * 2 ^ bits) * failure ^ extra := by ac_rfl
    _ ≤ total ^ attempts * total ^ extra :=
      Nat.mul_le_mul bound (Nat.pow_le_pow_left base extra)

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem wang_4282_meets : MeetsFailureBound 1003 1024 4282 128 := by
  unfold MeetsFailureBound
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem wang_4281_misses : ¬ MeetsFailureBound 1003 1024 4281 128 := by
  unfold MeetsFailureBound
  decide +kernel

theorem corrected_309_meets : MeetsFailureBound 3 4 309 128 := by
  unfold MeetsFailureBound
  decide +kernel
theorem corrected_308_misses : ¬ MeetsFailureBound 3 4 308 128 := by
  unfold MeetsFailureBound
  decide +kernel

/-- Even 2^26 witness batches cover an entire capped RSA generation operation. -/
theorem miller_rabin_80_rsa_generation_union : MeetsUnionBound (2^26) 1 4 80 128 := by
  unfold MeetsUnionBound
  decide +kernel

/-- At most 255 requested nonzero bytes, each with 17 independent 1/256 rejection trials. -/
theorem nonzero_bytes_17_union : MeetsUnionBound 255 1 256 17 128 := by
  unfold MeetsUnionBound
  decide +kernel

def run : IO Unit :=
  IO.println "Reliability: exact 2^-128 retry and union bounds checked"
end Cryptopals.Reliability
