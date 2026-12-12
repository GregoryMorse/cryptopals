import PaddingSourceSingleWindowLower47
import PaddingPublicIntervalReadout47
import Mathlib.Tactic.Linarith

set_option autoImplicit false
set_option maxRecDepth 2048

/-! A four-value interval is above the adopted early public threshold of three.
    This is a local source-state obstruction, not a proof that a complete RSA
    execution reaches the interval. -/
namespace Cryptopals.PaddingFourCandidateGap47

open PaddingIntervals PaddingSourceSeek PaddingSeekGap48
open PaddingSourceSingle PaddingSourceSingleWindowLower47
open PaddingPublicIntervalReadout47

def familyB (scale : Nat) : Int := 1024 * (scale + 2)
def familyLower (scale : Nat) : Int := 3 * familyB scale - 4
def familyUpper (scale : Nat) : Int := 3 * familyB scale - 1
def familyModulus (scale : Nat) : Int := 255 * familyLower scale - 1
def familyFuel (scale : Nat) : Nat := 2 * scale + 2

theorem family_domain (scale : Nat) :
    0 < familyB scale ∧
      2 * familyB scale ≤ familyLower scale ∧
      familyLower scale ≤ familyUpper scale ∧
      familyUpper scale < 3 * familyB scale ∧
      256 * familyB scale ≤ familyModulus scale ∧
      familyModulus scale < 65536 * familyB scale := by
  simp only [familyB, familyLower, familyUpper, familyModulus]
  omega

theorem family_population_four (scale : Nat) :
    intervalTotal [(familyLower scale, familyUpper scale)] = 4 := by
  have domain := family_domain scale
  have lowerNonnegative : 0 ≤ familyLower scale := by omega
  have upperNonnegative : 0 ≤ familyUpper scale := by omega
  have delta : familyUpper scale = familyLower scale + 3 := by
    unfold familyUpper familyLower
    omega
  have natDelta : (familyUpper scale).toNat =
      (familyLower scale).toNat + 3 := by
    have castDelta : ((familyUpper scale).toNat : Int) =
        ((familyLower scale).toNat : Int) + 3 := by
      rw [Int.toNat_of_nonneg upperNonnegative,
        Int.toNat_of_nonneg lowerNonnegative]
      exact delta
    exact_mod_cast castDelta
  simp only [intervalTotal, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, Nat.add_zero, intervalCard]
  rw [natDelta]
  omega

theorem four_window_empty (b quotient : Int) (large : 4 ≤ b)
    (four : 4 ≤ quotient) (short : 766 * quotient < 2 * b) :
    (window (3 * b - 4, 3 * b - 1) (255 * (3 * b - 4) - 1) b quotient).last <
      (window (3 * b - 4, 3 * b - 1) (255 * (3 * b - 4) - 1) b quotient).first := by
  let lower := 3 * b - 4
  let upper := 3 * b - 1
  let modulus := 255 * lower - 1
  let numerator := 2 * b + quotient * modulus
  let endpoint := 3 * b - 1 + quotient * modulus
  have lowerPositive : 0 < lower := by dsimp [lower]; omega
  have upperPositive : 0 < upper := by dsimp [upper]; omega
  have leftAbove : 255 * quotient < ceilDiv numerator upper := by
    by_contra notAbove
    have tooLow : ceilDiv numerator upper ≤ 255 * quotient := by omega
    have bound := (ceiling_division numerator upper (255 * quotient) upperPositive).mp tooLow
    dsimp [numerator, modulus, lower, upper] at bound
    nlinarith
  have rightBelow : endpoint / lower < 255 * quotient + 1 := by
    apply (Int.ediv_lt_iff_lt_mul lowerPositive).mpr
    dsimp [endpoint, modulus, lower]
    nlinarith
  change endpoint / lower < ceilDiv numerator upper
  omega

theorem family_prefix_empty (scale offset : Nat)
    (within : offset < familyFuel scale) :
    (window (familyLower scale, familyUpper scale) (familyModulus scale)
      (familyB scale) (4 + (offset : Int))).last <
      (window (familyLower scale, familyUpper scale) (familyModulus scale)
        (familyB scale) (4 + (offset : Int))).first := by
  have short : 766 * (4 + (offset : Int)) < 2 * familyB scale := by
    unfold familyFuel at within
    unfold familyB
    omega
  simpa only [familyLower, familyUpper, familyModulus] using
    four_window_empty (familyB scale) (4 + (offset : Int))
      (by unfold familyB; omega) (by omega) short

theorem long_empty_prefix (oracle : Int → Bool) (scale : Nat) :
    familyFuel scale ≤
      (search oracle (familyLower scale, familyUpper scale)
        (familyModulus scale) (familyB scale) 4 1).windows := by
  have enough : familyFuel scale ≤ (3 * familyB scale).toNat := by
    unfold familyFuel familyB
    omega
  have seekBound := seek_windows_ge_empty_prefix
    (familyLower scale, familyUpper scale) (familyModulus scale)
    (familyB scale) 4 (3 * familyB scale).toNat (familyFuel scale)
    enough (fun offset within => family_prefix_empty scale offset within)
  exact seekBound.trans (one_query_windows_ge_seek oracle _ _ _ _)

theorem four_candidate_windows_unbounded (oracle : Int → Bool) (bound : Nat) :
    ∃ b lower upper modulus : Int,
      0 < b ∧ 2 * b ≤ lower ∧ upper - lower + 1 = 4 ∧
      upper < 3 * b ∧ 256 * b ≤ modulus ∧ modulus < 65536 * b ∧
      intervalTotal [(lower, upper)] = 4 ∧
      bound ≤ (search oracle (lower, upper) modulus b 4 1).windows := by
  refine ⟨familyB bound, familyLower bound, familyUpper bound,
    familyModulus bound, ?_⟩
  have domain := family_domain bound
  have population := family_population_four bound
  have windows := long_empty_prefix oracle bound
  have enough : bound ≤ familyFuel bound := by unfold familyFuel; omega
  refine ⟨domain.1, domain.2.1, ?_, domain.2.2.2.1,
    domain.2.2.2.2.1, domain.2.2.2.2.2,
    population, enough.trans windows⟩
  unfold familyUpper familyLower
  omega

def byteScale (index : Nat) : Nat := 64 * 256 ^ index - 2

theorem byte_scale_power (index : Nat) :
    familyB (byteScale index) = ((256 : Nat) ^ (index + 2) : Int) := by
  have positive : 0 < (256 : Nat) ^ index := pow_pos (by decide) _
  have cancel : byteScale index + 2 = 64 * 256 ^ index := by
    unfold byteScale
    omega
  have castCancel : (byteScale index : Int) + 2 =
      ((64 * 256 ^ index : Nat) : Int) := by exact_mod_cast cancel
  unfold familyB
  rw [castCancel]
  norm_num [pow_succ]
  ring

theorem byte_scale_fuel (index : Nat) :
    index ≤ familyFuel (byteScale index) := by
  have lower : index + 2 ≤ 64 * 256 ^ index := by
    induction index with
    | zero => norm_num
    | succ index ih =>
        rw [pow_succ]
        omega
  unfold familyFuel byteScale
  omega

theorem byte_scale_fuel_exact (index : Nat) :
    familyFuel (byteScale index) = 128 * 256 ^ index - 2 := by
  have positive : 0 < (256 : Nat) ^ index := pow_pos (by decide) _
  unfold familyFuel byteScale
  omega

/-- Exact byte-power widths still have four represented values and an
    arbitrarily long empty search prefix. This is a local interval state;
    the modulus is not asserted to be an RSA semiprime or reachable. -/
theorem byte_power_four_candidate_gap (oracle : Int → Bool) (bound : Nat) :
    let b : Int := ((256 : Nat) ^ (bound + 2) : Int)
    let lower := 3 * b - 4
    let upper := 3 * b - 1
    let modulus := 255 * lower - 1
    256 * b ≤ modulus ∧ modulus < 65536 * b ∧
      intervalTotal [(lower, upper)] = 4 ∧
      bound ≤ (search oracle (lower, upper) modulus b 4 1).windows ∧
      128 * 256 ^ bound - 2 ≤
        (search oracle (lower, upper) modulus b 4 1).windows := by
  have power := byte_scale_power bound
  have domain := family_domain (byteScale bound)
  have population := family_population_four (byteScale bound)
  have windows := long_empty_prefix oracle (byteScale bound)
  have enough := byte_scale_fuel bound
  have exactFuel := byte_scale_fuel_exact bound
  dsimp only [familyLower, familyUpper, familyModulus] at domain population windows
  rw [power] at domain population windows
  dsimp only
  exact ⟨domain.2.2.2.2.1, domain.2.2.2.2.2, population,
    enough.trans windows, exactFuel ▸ windows⟩

end Cryptopals.PaddingFourCandidateGap47
