import RC4Estimator

/-! The 30 cookie histograms and two independently sampled calibration
    histograms used by both host solvers. Indices 0–15 use z16, indices
    16–29 use z32, and indices 30–31 calibrate the two keystream modes. -/
namespace Cryptopals.RC4Alignment

abbrev Byte := Fin 256
abbrev Cookie := Fin 30 → Byte
abbrev Modes := Fin 32 → Byte

def targetModes (cookie : Cookie) (z16 z32 : Byte) : Modes := fun h =>
  if h16 : h.val < 16 then
    cookie ⟨h.val, by omega⟩ ^^^ z16
  else if h30 : h.val < 30 then
    cookie ⟨h.val, h30⟩ ^^^ z32
  else if h.val = 30 then z16 else z32

def recoverCookie (modes : Modes) : Cookie := fun i =>
  if i.val < 16 then modes ⟨i.val, by omega⟩ ^^^ modes ⟨30, by decide⟩
  else modes ⟨i.val, by omega⟩ ^^^ modes ⟨31, by decide⟩

theorem xor_cancel_right (a b : Byte) : (a ^^^ b) ^^^ b = a := by
  rw [Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self]
  simp

theorem recover_target (cookie : Cookie) (z16 z32 : Byte) :
    recoverCookie (targetModes cookie z16 z32) = cookie := by
  funext i
  by_cases h : i.val < 16
  · simp [recoverCookie, targetModes, h, xor_cancel_right]
  · simp [recoverCookie, targetModes, h, i.isLt, xor_cancel_right]

/-- The calibration bins contain the same modes XORed into every cookie bin. -/
theorem calibration_z16 (cookie : Cookie) (z16 z32 : Byte) :
    targetModes cookie z16 z32 ⟨30, by decide⟩ = z16 := by
  simp [targetModes]

theorem calibration_z32 (cookie : Cookie) (z16 z32 : Byte) :
    targetModes cookie z16 z32 ⟨31, by decide⟩ = z32 := by
  simp [targetModes]

/-- Every wrong recovered byte entails at least one wrong measured mode. -/
theorem wrong_cookie_has_wrong_mode (cookie : Cookie) (z16 z32 : Byte)
    (modes : Modes) (wrong : recoverCookie modes ≠ cookie) :
    ∃ h : Fin 32, modes h ≠ targetModes cookie z16 z32 h := by
  by_contra h
  push Not at h
  have heq : modes = targetModes cookie z16 z32 := funext h
  exact wrong (heq ▸ recover_target cookie z16 z32)

/-- One host-style 256-bin histogram increment. -/
def increment (counts : RC4Estimator.Histogram) (sample : Byte) :
    RC4Estimator.Histogram := fun value =>
  counts value + if sample = value then 1 else 0

/-- The counting loop processes exactly samples 0 through n-1. -/
def countLoop (samples : ℕ → Byte) : ℕ → RC4Estimator.Histogram
  | 0 => fun _ => 0
  | n + 1 => increment (countLoop samples n) (samples n)

theorem countLoop_eq_countRange (samples : ℕ → Byte) (n : ℕ)
    (value : Byte) :
    countLoop samples n value =
      RC4Concentration.byteCountRange samples n value := by
  induction n with
  | zero => simp [countLoop, RC4Concentration.byteCountRange]
  | succ n ih =>
      simp [countLoop, increment, RC4Concentration.byteCountRange,
        Finset.range_add_one, Finset.filter_insert, ih]
      split_ifs with h
      · have hn : n ∉ (Finset.range n |>.filter fun i => samples i = value) := by simp
        simp [hn]
      · simp

/-- The finite mode scan, both calibration bins, and bytewise XOR
    reconstruction inherit the conditional whole-cookie total-failure bound.
    The RC4 distributional gap and independent-key model remain premises. -/
theorem budgeted_cookie_total_failure
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : MeasureTheory.Measure Ω) [MeasureTheory.IsProbabilityMeasure μ]
    (g d : ℕ) (g_pos : 0 < g) (d_pos : 0 < d)
    (sample : Fin 32 → ℕ → Ω → Byte)
    (counts : Ω → Fin 32 → RC4Estimator.Histogram)
    (cookie : Cookie) (z16 z32 : Byte)
    (counts_eq : ∀ ω h value, counts ω h value =
      RC4Concentration.byteCountRange (fun i => sample h i ω)
        (RC4Budget.sampleBudget g d 150) value)
    (independent : ∀ h, ProbabilityTheory.iIndepFun (sample h) μ)
    (measurable : ∀ h, ∀ i < RC4Budget.sampleBudget g d 150,
      Measurable (sample h i))
    (probability_gap : ∀ h, ∀ i < RC4Budget.sampleBudget g d 150,
      ∀ rival, rival ≠ targetModes cookie z16 z32 h →
        μ.real {ω | sample h i ω = rival} + (g : ℝ) / d ≤
          μ.real {ω | sample h i ω = targetModes cookie z16 z32 h}) :
    let threshold := RC4Budget.sampleBudget g d 150 * g / (2 * d)
    μ.real {ω | RC4Estimator.certificateBool (counts ω) threshold = false ∨
      (RC4Estimator.certificateBool (counts ω) threshold = true ∧
        recoverCookie (fun h => RC4Estimator.winner (counts ω h)) ≠ cookie)} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  intro threshold
  have hsubset :
      {ω | RC4Estimator.certificateBool (counts ω) threshold = false ∨
        (RC4Estimator.certificateBool (counts ω) threshold = true ∧
          recoverCookie (fun h => RC4Estimator.winner (counts ω h)) ≠ cookie)} ⊆
      {ω | RC4Estimator.certificateBool (counts ω) threshold = false ∨
        (RC4Estimator.certificateBool (counts ω) threshold = true ∧
          ∃ h, RC4Estimator.winner (counts ω h) ≠
            targetModes cookie z16 z32 h)} := by
    intro ω hω
    rcases hω with hno | ⟨hyes, hwrong⟩
    · exact Or.inl hno
    · exact Or.inr ⟨hyes, wrong_cookie_has_wrong_mode cookie z16 z32
        (fun h => RC4Estimator.winner (counts ω h)) hwrong⟩
  exact (MeasureTheory.measureReal_mono hsubset).trans
    (RC4Estimator.budgeted_boolean_estimator_total_failure μ g d g_pos d_pos
      sample counts (targetModes cookie z16 z32) counts_eq independent
      measurable probability_gap)

/-- The same conditional guarantee with the histogram loop instantiated.
    No count-correctness premise is left to the caller. -/
theorem budgeted_count_loop_cookie_failure
    {Ω : Type*} [MeasurableSpace Ω]
    (μ : MeasureTheory.Measure Ω) [MeasureTheory.IsProbabilityMeasure μ]
    (g d : ℕ) (g_pos : 0 < g) (d_pos : 0 < d)
    (sample : Fin 32 → ℕ → Ω → Byte)
    (cookie : Cookie) (z16 z32 : Byte)
    (independent : ∀ h, ProbabilityTheory.iIndepFun (sample h) μ)
    (measurable : ∀ h, ∀ i < RC4Budget.sampleBudget g d 150,
      Measurable (sample h i))
    (probability_gap : ∀ h, ∀ i < RC4Budget.sampleBudget g d 150,
      ∀ rival, rival ≠ targetModes cookie z16 z32 h →
        μ.real {ω | sample h i ω = rival} + (g : ℝ) / d ≤
          μ.real {ω | sample h i ω = targetModes cookie z16 z32 h}) :
    let n := RC4Budget.sampleBudget g d 150
    let threshold := n * g / (2 * d)
    let counts : Ω → Fin 32 → RC4Estimator.Histogram :=
      fun ω h => countLoop (fun i => sample h i ω) n
    μ.real {ω | RC4Estimator.certificateBool (counts ω) threshold = false ∨
      (RC4Estimator.certificateBool (counts ω) threshold = true ∧
        recoverCookie (fun h => RC4Estimator.winner (counts ω h)) ≠ cookie)} ≤
      (2 : ℝ) ^ (-128 : ℤ) := by
  intro n threshold counts
  exact budgeted_cookie_total_failure μ g d g_pos d_pos sample counts cookie
    z16 z32 (by intro ω h value; exact countLoop_eq_countRange _ n value)
    independent measurable probability_gap

end Cryptopals.RC4Alignment
