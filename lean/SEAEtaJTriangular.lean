import SEAEtaPowerStreams
import SEAEtaParameters
import Mathlib.Tactic

/-! The finite-precision algebra behind the eta generator's descending
`j` extraction. A normalized `j` stream with constant coefficient one
gives a unit-diagonal triangular system. This proves that the first
`w+1` coefficient cells determine a polynomial of degree at most `w`,
provided the target has such a polynomial representation. Global
modularity and that representation are separate obligations. -/

namespace Cryptopals.SEAEtaJTriangular

open Cryptopals.SEAEtaPowerStreams Cryptopals.SEAEtaPhase

variable {R : Type*} [CommRing R]

/-- Every power of a normalized `j` unit has constant coefficient one. -/
theorem power_stream_constant_one (unit : ℕ → R)
    (constant : unit 0 = 1) (degree : ℕ) :
    powerStream unit degree 0 = 1 := by
  induction degree with
  | zero => simp [powerStream, oneStream]
  | succ degree ih =>
      simp [powerStream, convolutionCoefficient, ih, constant]

/-- Cell `n` of `q^w P(j)`, indexed by descending degree: `coefficients k`
is the coefficient of `j^(w-k)`. The source's `jUnit` stores `q*j`, so
the shift by `k` leaves only the first `n+1` terms in cell `n`. -/
noncomputable def normalizedPolynomialCell (unit coefficients : ℕ → R)
    (weight n : ℕ) : R :=
  ∑ k ∈ Finset.range (n+1),
    coefficients k * powerStream unit (weight-k) (n-k)

/-- The same coefficient-cell equality that the source checks implies
equality of every candidate `j` coefficient through the pole degree.
No positive residual beyond cell `weight` is needed for uniqueness once
the polynomial-representation premise has been established. -/
theorem first_cells_determine_polynomial (unit left right : ℕ → R)
    (constant : unit 0 = 1) (weight : ℕ)
    (sameCells : ∀ n ≤ weight,
      normalizedPolynomialCell unit left weight n =
        normalizedPolynomialCell unit right weight n) :
    ∀ n ≤ weight, left n = right n := by
  intro n
  induction n using Nat.strong_induction_on with
  | h n earlier =>
      intro within
      have same := sameCells n within
      unfold normalizedPolynomialCell at same
      rw [Finset.sum_range_succ, Finset.sum_range_succ] at same
      have previous :
          (∑ k ∈ Finset.range n,
            left k * powerStream unit (weight-k) (n-k)) =
          (∑ k ∈ Finset.range n,
            right k * powerStream unit (weight-k) (n-k)) := by
        apply Finset.sum_congr rfl
        intro k member
        have before : k < n := Finset.mem_range.mp member
        have withinWeight : k ≤ weight := le_trans before.le within
        rw [earlier k before withinWeight]
      rw [previous] at same
      simp only [Nat.sub_self,
        power_stream_constant_one unit constant, mul_one] at same
      exact add_left_cancel same

/-- Any retained prefix longer than the pole degree contains every cell
needed by the exact descending extraction. -/
theorem retained_prefix_determines_polynomial (unit left right : ℕ → R)
    (constant : unit 0 = 1) (weight precision : ℕ)
    (enough : weight < precision)
    (samePrefix : ∀ n < precision,
      normalizedPolynomialCell unit left weight n =
        normalizedPolynomialCell unit right weight n) :
    ∀ n ≤ weight, left n = right n := by
  exact first_cells_determine_polynomial unit left right constant weight
    (fun n within => samePrefix n (lt_of_le_of_lt within enough))

/-- The low-first finite power array used by the host yields the same
triangular cell as the complete formal unit power at every retained index. -/
theorem finite_j_cell_eq_normalized (unit coefficients : ℕ → R)
    (weight precision n : ℕ) (inside : n < precision) :
    (∑ k ∈ Finset.range (n+1),
      coefficients k * (finitePowerStream unit precision (weight-k)) (n-k)) =
    normalizedPolynomialCell unit coefficients weight n := by
  unfold normalizedPolynomialCell
  apply Finset.sum_congr rfl
  intro k member
  rw [finite_power_stream_exact]
  have retained : n-k < precision := by omega
  simp [finitePrefix, retained]

/-- The source's `s ≤ 12` arithmetic keeps its pole parameter below the
auxiliary prime. -/
theorem source_v_lt_ell (ell : ℕ) (positive : 0 < ell) :
    Cryptopals.SEAEtaParameters.sourceV ell < ell := by
  have scale := Cryptopals.SEAEtaParameters.source_s_le_twelve ell
  have identity := Cryptopals.SEAEtaParameters.source_v_pole_identity ell
  have product := Nat.mul_le_mul_right (ell-1) scale
  omega

/-- Every Newton stage `i ≤ ell+1` has pole weight at most the source's
base pole `v`; the `v+2+verificationTerms` allocation therefore includes
all `weight+1` triangular extraction cells. -/
theorem source_precision_covers_weight (ell i verificationTerms : ℕ)
    (positive : 0 < ell) (stage : i ≤ ell+1) :
    i * Cryptopals.SEAEtaParameters.sourceV ell / ell <
      Cryptopals.SEAEtaParameters.sourceV ell + 2 + verificationTerms := by
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  have small : v < ell := source_v_lt_ell ell positive
  have product := Nat.mul_le_mul_right v stage
  have below : i*v < ell*(v+1) := by nlinarith
  have weight : i*v/ell < v+1 :=
    (Nat.div_lt_iff_lt_mul positive).mpr (by simpa only [mul_comm] using below)
  change i*v/ell < v+2+verificationTerms
  omega

/-- Under the explicit polynomial-representation premise, the precise
`v+2+verificationTerms` source allocation uniquely determines all
coefficients in every Newton stage through `ell+1`. -/
theorem source_precision_determines_polynomial (unit left right : ℕ → R)
    (constant : unit 0 = 1) (ell i verificationTerms : ℕ)
    (positive : 0 < ell) (stage : i ≤ ell+1)
    (samePrefix : ∀ n <
      Cryptopals.SEAEtaParameters.sourceV ell + 2 + verificationTerms,
      normalizedPolynomialCell unit left
        (i * Cryptopals.SEAEtaParameters.sourceV ell / ell) n =
      normalizedPolynomialCell unit right
        (i * Cryptopals.SEAEtaParameters.sourceV ell / ell) n) :
    ∀ n ≤ i * Cryptopals.SEAEtaParameters.sourceV ell / ell,
      left n = right n := by
  exact retained_prefix_determines_polynomial unit left right constant _ _
    (source_precision_covers_weight ell i verificationTerms positive stage)
    samePrefix

end Cryptopals.SEAEtaJTriangular
