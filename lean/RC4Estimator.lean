import RC4Total

/-! Executable fixed-margin histogram estimator for RC4. The first maximum
    wins ties, matching the Python and C# scans over bytes 0 through 255. -/
namespace Cryptopals.RC4Estimator

open MeasureTheory ProbabilityTheory

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat

def choose (counts : Histogram) (current next : Byte) : Byte :=
  if counts current < counts next then next else current

theorem choose_current_le (counts : Histogram) (current next : Byte) :
    counts current ≤ counts (choose counts current next) := by
  simp only [choose]
  split_ifs with h <;> omega

theorem choose_next_le (counts : Histogram) (current next : Byte) :
    counts next ≤ counts (choose counts current next) := by
  simp only [choose]
  split_ifs with h <;> omega

theorem choose_tie_keeps_first (counts : Histogram) (current next : Byte)
    (equal : counts current = counts next) :
    choose counts current next = current := by
  simp [choose, equal]

def winner (counts : Histogram) : Byte :=
  (List.finRange 256).foldl (choose counts) 0

theorem fold_current_le (counts : Histogram) (values : List Byte)
    (current : Byte) :
    counts current ≤ counts (values.foldl (choose counts) current) := by
  induction values generalizing current with
  | nil => simp
  | cons next rest ih =>
      simpa only [List.foldl_cons] using
        (choose_current_le counts current next).trans
          (ih (choose counts current next))

theorem fold_member_le (counts : Histogram) (values : List Byte)
    (current value : Byte) (member : value ∈ values) :
    counts value ≤ counts (values.foldl (choose counts) current) := by
  induction values generalizing current with
  | nil => simp at member
  | cons next rest ih =>
      simp only [List.mem_cons] at member
      rcases member with rfl | hrest
      · simpa only [List.foldl_cons] using
          (choose_next_le counts current value).trans
            (fold_current_le counts rest (choose counts current value))
      · simpa only [List.foldl_cons] using
          ih (choose counts current next) hrest

theorem winner_max (counts : Histogram) (value : Byte) :
    counts value ≤ counts (winner counts) := by
  have member : value ∈ List.finRange 256 := by simp
  exact fold_member_le counts (List.finRange 256) 0 value member

/-- A direct fixed-margin certificate across the 32 cookie/calibration
    histograms. The boolean implementation uses decidability of finite bytes. -/
def certificate (counts : Fin 32 → Histogram) (margin : Nat) : Prop :=
  ∀ h rival, rival ≠ winner (counts h) →
    counts h rival + margin ≤ counts h (winner (counts h))

def certificateBool (counts : Fin 32 → Histogram) (margin : Nat) : Bool := by
  letI : Decidable (certificate counts margin) := by
    unfold certificate
    exact Fintype.decidableForallFintype
  exact decide (certificate counts margin)

theorem certificateBool_eq_true_iff (counts : Fin 32 → Histogram)
    (margin : Nat) :
    certificateBool counts margin = true ↔ certificate counts margin := by
  unfold certificateBool
  simp only [decide_eq_true_eq]

theorem boolean_failure_eq_propositional_failure
    {Ω : Type*} (counts : Ω → Fin 32 → Histogram)
    (target : Fin 32 → Byte) (margin : Nat) :
    {ω | certificateBool (counts ω) margin = false ∨
      (certificateBool (counts ω) margin = true ∧
        ∃ h, winner (counts ω h) ≠ target h)} =
    {ω | ¬certificate (counts ω) margin ∨
      (certificate (counts ω) margin ∧
        ∃ h, winner (counts ω h) ≠ target h)} := by
  ext ω
  have hiff := certificateBool_eq_true_iff (counts ω) margin
  by_cases h : certificate (counts ω) margin
  · have hb := hiff.mpr h
    simp [hb, h]
  · have hb : certificateBool (counts ω) margin = false := by
      cases hvalue : certificateBool (counts ω) margin <;> simp_all
    simp [hb, h]

/-- The concrete finite-scan winner and fixed-margin certificate discharge
    the estimator premises of the conditional whole-cookie theorem. -/
theorem budgeted_estimator_total_failure
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (g d : ℕ) (g_pos : 0 < g) (d_pos : 0 < d)
    (sample : Fin 32 → ℕ → Ω → Byte)
    (counts : Ω → Fin 32 → Histogram) (target : Fin 32 → Byte)
    (counts_eq : ∀ ω h value, counts ω h value =
      RC4Concentration.byteCountRange (fun i => sample h i ω)
        (RC4Budget.sampleBudget g d 150) value)
    (independent : ∀ h, ProbabilityTheory.iIndepFun (sample h) μ)
    (measurable : ∀ h, ∀ i < RC4Budget.sampleBudget g d 150,
      Measurable (sample h i))
    (probability_gap : ∀ h, ∀ i < RC4Budget.sampleBudget g d 150,
      ∀ rival, rival ≠ target h →
        μ.real {ω | sample h i ω = rival} + (g : ℝ) / d ≤
          μ.real {ω | sample h i ω = target h}) :
    let threshold := RC4Budget.sampleBudget g d 150 * g / (2 * d)
    μ.real {ω | ¬certificate (counts ω) threshold ∨
      (certificate (counts ω) threshold ∧
        ∃ h, winner (counts ω h) ≠ target h)} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  intro threshold
  apply RC4Total.budgeted_conditional_total_failure μ g d g_pos d_pos
    sample counts (fun ω h => winner (counts ω h)) target
    (fun ω => certificate (counts ω) threshold) counts_eq
  · intro ω hcert h rival hne
    exact hcert h rival hne
  · intro ω h rival
    exact winner_max (counts ω h) rival
  · intro ω all_margins
    exact all_margins
  · exact independent
  · exact measurable
  · exact probability_gap

/-- The executable Boolean certificate obeys the same conditional 2^-128
    total-failure bound. No maximal-winner or certificate premise is left to
    supply; only the sampling law, histogram correspondence, and gap remain. -/
theorem budgeted_boolean_estimator_total_failure
    {Ω : Type*} [MeasurableSpace Ω] (μ : Measure Ω) [IsProbabilityMeasure μ]
    (g d : ℕ) (g_pos : 0 < g) (d_pos : 0 < d)
    (sample : Fin 32 → ℕ → Ω → Byte)
    (counts : Ω → Fin 32 → Histogram) (target : Fin 32 → Byte)
    (counts_eq : ∀ ω h value, counts ω h value =
      RC4Concentration.byteCountRange (fun i => sample h i ω)
        (RC4Budget.sampleBudget g d 150) value)
    (independent : ∀ h, iIndepFun (sample h) μ)
    (measurable : ∀ h, ∀ i < RC4Budget.sampleBudget g d 150,
      Measurable (sample h i))
    (probability_gap : ∀ h, ∀ i < RC4Budget.sampleBudget g d 150,
      ∀ rival, rival ≠ target h →
        μ.real {ω | sample h i ω = rival} + (g : ℝ) / d ≤
          μ.real {ω | sample h i ω = target h}) :
    let threshold := RC4Budget.sampleBudget g d 150 * g / (2 * d)
    μ.real {ω | certificateBool (counts ω) threshold = false ∨
      (certificateBool (counts ω) threshold = true ∧
        ∃ h, winner (counts ω h) ≠ target h)} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  intro threshold
  rw [boolean_failure_eq_propositional_failure counts target threshold]
  exact budgeted_estimator_total_failure μ g d g_pos d_pos sample counts
    target counts_eq independent measurable probability_gap

end Cryptopals.RC4Estimator
