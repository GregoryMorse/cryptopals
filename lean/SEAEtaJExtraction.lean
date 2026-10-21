import SEAEtaJUnit

/-! The actual descending `j`-coefficient elimination is a unit-diagonal
triangular solve. This proves existence and exact cancellation of every
possible pole cell, without assuming a global polynomial representation.
The latter still requires modularity of the eta-quotient power sum. -/

namespace Cryptopals.SEAEtaJExtraction

open Cryptopals.SEAEtaJTriangular
open Cryptopals.SEAEtaPowerStreams

variable {R : Type*} [CommRing R]

/-- After `steps` source-style elimination steps, all unvisited coefficient
slots are zero; step `n` subtracts the current normalized cell and writes
its residual into coefficient `n`. -/
noncomputable def extractedPrefix (unit target : ℕ → R) (weight : ℕ) : ℕ → ℕ → R
  | 0 => fun _ => 0
  | n + 1 =>
      Function.update (extractedPrefix unit target weight n) n
        (target n - normalizedPolynomialCell unit
          (extractedPrefix unit target weight n) weight n)

theorem extracted_future_zero (unit target : ℕ → R) (weight steps k : ℕ)
    (future : steps ≤ k) : extractedPrefix unit target weight steps k = 0 := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
      have different : k ≠ steps := by omega
      simp only [extractedPrefix, Function.update_of_ne different]
      exact ih (by omega)

theorem extracted_prefix_stable (unit target : ℕ → R) (weight steps k : ℕ)
    (visited : k < steps) :
    extractedPrefix unit target weight (steps + 1) k =
      extractedPrefix unit target weight steps k := by
  have different : k ≠ steps := by omega
  simp [extractedPrefix, Function.update_of_ne different]

theorem extracted_cell_stable (unit target : ℕ → R) (weight steps cell : ℕ)
    (visited : cell < steps) :
    normalizedPolynomialCell unit (extractedPrefix unit target weight (steps + 1))
      weight cell =
    normalizedPolynomialCell unit (extractedPrefix unit target weight steps)
      weight cell := by
  unfold normalizedPolynomialCell
  apply Finset.sum_congr rfl
  intro k member
  rw [extracted_prefix_stable unit target weight steps k]
  exact lt_of_le_of_lt (Nat.lt_succ_iff.mp (Finset.mem_range.mp member)) visited

/-- The newly visited cell becomes exactly the source target cell. -/
theorem extracted_new_cell (unit target : ℕ → R) (weight steps : ℕ)
    (constant : unit 0 = 1) :
    normalizedPolynomialCell unit (extractedPrefix unit target weight (steps + 1))
      weight steps = target steps := by
  unfold normalizedPolynomialCell
  rw [Finset.sum_range_succ]
  have prior :
      (∑ k ∈ Finset.range steps,
        extractedPrefix unit target weight (steps + 1) k *
          powerStream unit (weight - k) (steps - k)) =
      (∑ k ∈ Finset.range steps,
        extractedPrefix unit target weight steps k *
          powerStream unit (weight - k) (steps - k)) := by
    apply Finset.sum_congr rfl
    intro k member
    rw [extracted_prefix_stable unit target weight steps k (Finset.mem_range.mp member)]
  rw [prior, Nat.sub_self, power_stream_constant_one unit constant, mul_one]
  simp only [extractedPrefix, Function.update_self]
  have old : extractedPrefix unit target weight steps steps = 0 :=
    extracted_future_zero unit target weight steps steps le_rfl
  unfold normalizedPolynomialCell
  rw [Finset.sum_range_succ, old, zero_mul, add_zero]
  abel

/-- Every cell visited by the descending extraction matches the complete
analytic/formal target stream, regardless of coefficients beyond the pole. -/
theorem extracted_prefix_correct (unit target : ℕ → R) (weight steps : ℕ)
    (constant : unit 0 = 1) :
    ∀ cell < steps,
      normalizedPolynomialCell unit (extractedPrefix unit target weight steps)
        weight cell = target cell := by
  induction steps with
  | zero => intro cell impossible; omega
  | succ steps ih =>
      intro cell inside
      rcases Nat.lt_succ_iff_lt_or_eq.mp inside with before | current
      · rw [extracted_cell_stable unit target weight steps cell before]
        exact ih cell before
      · subst cell
        exact extracted_new_cell unit target weight steps constant

/-- Running through `weight+1` cells cancels every nonpositive Laurent
coefficient of a target with pole order at most `weight`. -/
theorem extracted_all_pole_cells (unit target : ℕ → R) (weight : ℕ)
    (constant : unit 0 = 1) :
    ∀ cell ≤ weight,
      normalizedPolynomialCell unit
        (extractedPrefix unit target weight (weight + 1)) weight cell =
        target cell := by
  intro cell inside
  exact extracted_prefix_correct unit target weight (weight + 1) constant cell
    (Nat.lt_succ_of_le inside)

/-- If the analytic target is later identified with a degree-`weight`
polynomial in `j`, the constructive source extraction recovers exactly that
polynomial's descending coefficients, not merely some matching prefix. -/
theorem extracted_matches_polynomial (unit target coefficients : ℕ → R)
    (weight : ℕ) (constant : unit 0 = 1)
    (representation : ∀ cell ≤ weight,
      normalizedPolynomialCell unit coefficients weight cell = target cell) :
    ∀ cell ≤ weight,
      extractedPrefix unit target weight (weight + 1) cell = coefficients cell := by
  apply first_cells_determine_polynomial unit
    (extractedPrefix unit target weight (weight + 1)) coefficients
    constant weight
  intro cell within
  rw [extracted_all_pole_cells unit target weight constant cell within]
  exact (representation cell within).symm

/-- The host's exact `v+2+verificationTerms` finite array covers every
cell through the pole degree; the source-shaped finite powers therefore
cancel exactly those cells too. -/
theorem source_finite_extraction_cancels_pole_cells
    (unit target : ℕ → R) (constant : unit 0 = 1)
    (ell i verificationTerms : ℕ) (positive : 0 < ell)
    (stage : i ≤ ell + 1) :
    let weight := i * Cryptopals.SEAEtaParameters.sourceV ell / ell
    let precision := Cryptopals.SEAEtaParameters.sourceV ell + 2 + verificationTerms
    ∀ cell ≤ weight,
      (∑ k ∈ Finset.range (cell + 1),
        extractedPrefix unit target weight (weight + 1) k *
          (finitePowerStream unit precision (weight - k)) (cell - k)) =
        target cell := by
  dsimp only
  intro cell within
  rw [finite_j_cell_eq_normalized unit
    (extractedPrefix unit target
      (i * Cryptopals.SEAEtaParameters.sourceV ell / ell)
      (i * Cryptopals.SEAEtaParameters.sourceV ell / ell + 1))
    (i * Cryptopals.SEAEtaParameters.sourceV ell / ell)
    (Cryptopals.SEAEtaParameters.sourceV ell + 2 + verificationTerms)
    cell (lt_of_le_of_lt within
      (source_precision_covers_weight ell i verificationTerms positive stage))]
  exact extracted_all_pole_cells unit target
    (i * Cryptopals.SEAEtaParameters.sourceV ell / ell) constant cell within

/-- In the literal source path, `jUnit` itself comes from binary powers,
manual inverse, and finite convolution. The descending extracted coefficients
cancel every retained pole cell with that very array. -/
theorem source_binary_j_extraction_cancels_pole_cells
    (target : ℕ → R) (ell i verificationTerms : ℕ)
    (positive : 0 < ell) (stage : i ≤ ell + 1) :
    let weight := i * Cryptopals.SEAEtaParameters.sourceV ell / ell
    let precision := Cryptopals.SEAEtaParameters.sourceV ell + 2 + verificationTerms
    let unit := Cryptopals.SEAEtaJUnit.jUnitCoefficient (R := R)
    ∀ cell ≤ weight,
      (∑ k ∈ Finset.range (cell + 1),
        extractedPrefix unit target weight (weight + 1) k *
          finitePowerStream
            (Cryptopals.SEAEtaJUnit.sourceBinaryJUnitCell (R := R) precision)
            precision (weight - k) (cell - k)) = target cell := by
  dsimp only
  intro cell within
  have inside := lt_of_le_of_lt within
    (source_precision_covers_weight ell i verificationTerms positive stage)
  rw [Cryptopals.SEAEtaJUnit.source_binary_j_extraction_cell
    (Cryptopals.SEAEtaParameters.sourceV ell + 2 + verificationTerms)
    (i * Cryptopals.SEAEtaParameters.sourceV ell / ell) cell
    (extractedPrefix (Cryptopals.SEAEtaJUnit.jUnitCoefficient (R := R)) target
      (i * Cryptopals.SEAEtaParameters.sourceV ell / ell)
      (i * Cryptopals.SEAEtaParameters.sourceV ell / ell + 1))
    (by omega) inside]
  exact extracted_all_pole_cells (Cryptopals.SEAEtaJUnit.jUnitCoefficient (R := R))
    target (i * Cryptopals.SEAEtaParameters.sourceV ell / ell)
    Cryptopals.SEAEtaJUnit.j_unit_constant cell within

end Cryptopals.SEAEtaJExtraction
