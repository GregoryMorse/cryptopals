import Timing32WideWord
import Mathlib.Data.Fintype.EquivFin

/-! Full potential draw layout of the one-pass 1,025-round Challenge 32
statistical route. The host may stop early after exact verification; its
actual calls are then a prefix of this schedule. -/
namespace Cryptopals.NoisyTimingBudget

def pairOrdinal (position : Fin 20) (round : Fin 1025) (slot : Fin 256) : ℕ :=
  (position.val * 1025 + round.val) * 256 + slot.val

theorem pair_ordinal_lt (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) : pairOrdinal position round slot < 5248000 := by
  unfold pairOrdinal
  have hp := position.isLt
  have hr := round.isLt
  have hs := slot.isLt
  omega

theorem pair_ordinal_injective
    (p₁ p₂ : Fin 20) (r₁ r₂ : Fin 1025) (s₁ s₂ : Fin 256)
    (equal : pairOrdinal p₁ r₁ s₁ = pairOrdinal p₂ r₂ s₂) :
    p₁ = p₂ ∧ r₁ = r₂ ∧ s₁ = s₂ := by
  unfold pairOrdinal at equal
  have hp₁ := p₁.isLt
  have hp₂ := p₂.isLt
  have hr₁ := r₁.isLt
  have hr₂ := r₂.isLt
  have hs₁ := s₁.isLt
  have hs₂ := s₂.isLt
  have values : p₁.val = p₂.val ∧ r₁.val = r₂.val ∧ s₁.val = s₂.val := by
    omega
  exact ⟨Fin.ext values.1, Fin.ext values.2.1, Fin.ext values.2.2⟩

def pairVisit (visit : (Fin 20 × Fin 1025) × Fin 256) : Fin 5248000 :=
  ⟨pairOrdinal visit.1.1 visit.1.2 visit.2,
    pair_ordinal_lt visit.1.1 visit.1.2 visit.2⟩

/-- Flattening the source's nested position/round/slot loops loses no
observation and introduces none. -/
noncomputable def pairVisitEquiv : ((Fin 20 × Fin 1025) × Fin 256) ≃ Fin 5248000 :=
  Equiv.ofBijective pairVisit (by
    apply (Fintype.bijective_iff_injective_and_card pairVisit).mpr
    constructor
    · intro a b equal
      have ordinal : pairOrdinal a.1.1 a.1.2 a.2 =
          pairOrdinal b.1.1 b.1.2 b.2 := congrArg Fin.val equal
      rcases pair_ordinal_injective _ _ _ _ _ _ ordinal with ⟨hp, hr, hs⟩
      exact Prod.ext (Prod.ext hp hr) hs
    · simp only [Fintype.card_prod, Fintype.card_fin])

/-- Each paired candidate/control observation takes two consecutive noise
calls. The remaining query is the final complete-tag verifier. -/
def pairedQueryOrdinal (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) (control : Fin 2) : ℕ :=
  2 * pairOrdinal position round slot + control.val

theorem paired_query_ordinal_lt (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) (control : Fin 2) :
    pairedQueryOrdinal position round slot control < 10496000 := by
  unfold pairedQueryOrdinal
  have hp := pair_ordinal_lt position round slot
  have hc := control.isLt
  omega

def pairedVisit (visit : ((Fin 20 × Fin 1025) × Fin 256) × Fin 2) :
    Fin 10496000 :=
  ⟨pairedQueryOrdinal visit.1.1.1 visit.1.1.2 visit.1.2 visit.2,
    paired_query_ordinal_lt visit.1.1.1 visit.1.1.2 visit.1.2 visit.2⟩

theorem paired_visit_injective : Function.Injective pairedVisit := by
  intro a b equal
  have ordinal : pairedQueryOrdinal a.1.1.1 a.1.1.2 a.1.2 a.2 =
      pairedQueryOrdinal b.1.1.1 b.1.1.2 b.1.2 b.2 :=
    congrArg Fin.val equal
  have ac := a.2.isLt
  have bc := b.2.isLt
  have pairEq : pairOrdinal a.1.1.1 a.1.1.2 a.1.2 =
      pairOrdinal b.1.1.1 b.1.1.2 b.1.2 := by
    unfold pairedQueryOrdinal at ordinal
    omega
  have controlEq : a.2 = b.2 := Fin.ext (by
    unfold pairedQueryOrdinal at ordinal
    omega)
  have visitEq : a.1 = b.1 := pairVisitEquiv.injective (Fin.ext pairEq)
  exact Prod.ext visitEq controlEq

noncomputable def pairedVisitEquiv :
    (((Fin 20 × Fin 1025) × Fin 256) × Fin 2) ≃ Fin 10496000 :=
  Equiv.ofBijective pairedVisit (by
    apply (Fintype.bijective_iff_injective_and_card pairedVisit).mpr
    constructor
    · exact paired_visit_injective
    · simp only [Fintype.card_prod, Fintype.card_fin])

theorem final_verifier_query_ordinal :
    20 * 1025 * 256 * 2 = 10496000 := by decide

/-- `FixtureNoise` increments its call counter before adding three
microseconds; candidate-minus-control drift is always negative three. -/
theorem source_paired_drift (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) :
    (3 * (pairedQueryOrdinal position round slot ⟨0, by decide⟩ + 1) : ℤ) -
      (3 * (pairedQueryOrdinal position round slot ⟨1, by decide⟩ + 1) : ℤ) =
      -3 := by
  simp only [pairedQueryOrdinal]
  omega

def noiseDrawOrdinal (query : Fin 10496001) (which : Fin 2) : ℕ :=
  2 * query.val + which.val

theorem noise_draw_ordinal_lt (query : Fin 10496001) (which : Fin 2) :
    noiseDrawOrdinal query which < 20992002 := by
  unfold noiseDrawOrdinal
  have hq := query.isLt
  have hw := which.isLt
  omega

def noiseDrawVisit (visit : Fin 10496001 × Fin 2) : Fin 20992002 :=
  ⟨noiseDrawOrdinal visit.1 visit.2,
    noise_draw_ordinal_lt visit.1 visit.2⟩

noncomputable def noiseDrawVisitEquiv :
    (Fin 10496001 × Fin 2) ≃ Fin 20992002 :=
  Equiv.ofBijective noiseDrawVisit (by
    apply (Fintype.bijective_iff_injective_and_card noiseDrawVisit).mpr
    constructor
    · intro a b equal
      have ordinal : noiseDrawOrdinal a.1 a.2 =
          noiseDrawOrdinal b.1 b.2 := congrArg Fin.val equal
      have aq := a.1.isLt
      have bq := b.1.isLt
      have aw := a.2.isLt
      have bw := b.2.isLt
      have values : a.1.val = b.1.val ∧ a.2.val = b.2.val := by
        unfold noiseDrawOrdinal at ordinal
        omega
      exact Prod.ext (Fin.ext values.1) (Fin.ext values.2)
    · simp only [Fintype.card_prod, Fintype.card_fin])

def shuffleDrawOrdinal (position : Fin 20) (round : Fin 1025)
    (step : Fin 255) : ℕ :=
  (position.val * 1025 + round.val) * 255 + step.val

theorem shuffle_draw_ordinal_lt (position : Fin 20) (round : Fin 1025)
    (step : Fin 255) : shuffleDrawOrdinal position round step < 5227500 := by
  unfold shuffleDrawOrdinal
  have hp := position.isLt
  have hr := round.isLt
  have hs := step.isLt
  omega

def shuffleDrawVisit (visit : (Fin 20 × Fin 1025) × Fin 255) :
    Fin 5227500 :=
  ⟨shuffleDrawOrdinal visit.1.1 visit.1.2 visit.2,
    shuffle_draw_ordinal_lt visit.1.1 visit.1.2 visit.2⟩

noncomputable def shuffleDrawVisitEquiv :
    ((Fin 20 × Fin 1025) × Fin 255) ≃ Fin 5227500 :=
  Equiv.ofBijective shuffleDrawVisit (by
    apply (Fintype.bijective_iff_injective_and_card shuffleDrawVisit).mpr
    constructor
    · intro a b equal
      have ordinal : shuffleDrawOrdinal a.1.1 a.1.2 a.2 =
          shuffleDrawOrdinal b.1.1 b.1.2 b.2 := congrArg Fin.val equal
      have ap := a.1.1.isLt
      have bp := b.1.1.isLt
      have ar := a.1.2.isLt
      have br := b.1.2.isLt
      have as := a.2.isLt
      have bs := b.2.isLt
      have values : a.1.1.val = b.1.1.val ∧ a.1.2.val = b.1.2.val ∧
          a.2.val = b.2.val := by
        unfold shuffleDrawOrdinal at ordinal
        omega
      exact Prod.ext
        (Prod.ext (Fin.ext values.1) (Fin.ext values.2.1))
        (Fin.ext values.2.2)
    · simp only [Fintype.card_prod, Fintype.card_fin])

theorem full_draw_cap : 20992002 + 5227500 = 26219502 := by decide

end Cryptopals.NoisyTimingBudget
