import Mathlib.RingTheory.RootsOfUnity.PrimitiveRoots
import Mathlib.Algebra.Field.GeomSum
import Mathlib.Tactic

/-! Coefficient selection in the eta-conjugate power sums, including
negative Laurent exponents, and the exact Newton pole-weight carry.
No finite coefficient experiment supplies these identities as premises.
The analytic eta transformation and global modular pole bound remain open.
-/
namespace Cryptopals.SEAEtaPhase

open Finset

theorem character_sum {F : Type*} [Field F] (zeta : Fˣ) (ell : Nat)
    (primitive : IsPrimitiveRoot zeta ell) (exponent : Int) :
    (∑ r ∈ Finset.range ell, ((zeta^exponent : Fˣ) : F)^r) =
      if (ell : Int) ∣ exponent then (ell : F) else 0 := by
  classical
  by_cases divides : (ell : Int) ∣ exponent
  · have one := (primitive.zpow_eq_one_iff_dvd exponent).mpr divides
    simp [divides, one]
  · have nonunit : ((zeta^exponent : Fˣ) : F) ≠ 1 := by
      intro one
      apply divides
      apply (primitive.zpow_eq_one_iff_dvd exponent).mp
      exact Units.ext one
    have cyclic : (zeta^exponent)^ell = 1 := by
      rw [← zpow_natCast, ← zpow_mul, mul_comm, zpow_mul, zpow_natCast,
        primitive.pow_eq_one, one_zpow]
    have cyclic' : ((zeta^exponent : Fˣ) : F)^ell = 1 := by
      simpa only [Units.val_pow_eq_pow_val, Units.val_one] using
        congrArg (fun unit : Fˣ => (unit : F)) cyclic
    rw [ite_eq_right divides, geom_sum_eq nonunit, cyclic', sub_self, zero_div]

theorem coefficient_filter {F : Type*} [Field F] (zeta : Fˣ) (ell : Nat)
    (primitive : IsPrimitiveRoot zeta ell) (exponent : Int) (coefficient : F) :
    (∑ r ∈ Finset.range ell, ((zeta^exponent : Fˣ) : F)^r * coefficient) =
      if (ell : Int) ∣ exponent then (ell : F)*coefficient else 0 := by
  rw [← Finset.sum_mul, character_sum zeta ell primitive exponent]
  split_ifs <;> simp

theorem shifted_laurent_filter {F : Type*} [Field F] (zeta : Fˣ) (ell : Nat)
    (primitive : IsPrimitiveRoot zeta ell) (coefficients : Int → F)
    (pole source : Int) :
    (∑ r ∈ Finset.range ell, ((zeta^(source-pole) : Fˣ) : F)^r * coefficients source) =
      if (ell : Int) ∣ source-pole then (ell : F)*coefficients source else 0 := by
  exact coefficient_filter zeta ell primitive (source-pole) (coefficients source)

theorem extracted_laurent_coefficient {F : Type*} [Field F] (zeta : Fˣ) (ell : Nat)
    (primitive : IsPrimitiveRoot zeta ell) (coefficients : Int → F)
    (pole exponent : Int) :
    (∑ r ∈ Finset.range ell,
      ((zeta^(((ell : Int)*exponent+pole)-pole) : Fˣ) : F)^r *
        coefficients ((ell : Int)*exponent+pole)) =
      (ell : F)*coefficients ((ell : Int)*exponent+pole) := by
  rw [shifted_laurent_filter zeta ell primitive coefficients]
  simp

theorem newton_weight_carry (ell v i j : Nat) (positive : 0 < ell) (inside : j ≤ i) :
    let wi := i*v/ell
    let wj := j*v/ell
    let rest := (i-j)*v/ell
    (wi = wj+rest ∨ wi = wj+rest+1) ∧ wj+rest ≤ wi := by
  dsimp
  have split : i*v = j*v+(i-j)*v := by
    rw [← Nat.add_mul, show j+(i-j) = i by omega]
  rw [split, Nat.add_div positive]
  split_ifs <;> omega

theorem newton_shift_at_most_one (ell v i j : Nat) (positive : 0 < ell) (inside : j ≤ i) :
    i*v/ell-j*v/ell-(i-j)*v/ell ≤ 1 := by
  have carry := newton_weight_carry ell v i j positive inside
  dsimp at carry
  omega

/-- Sequential natural subtraction in the host computes the actual signed
Laurent-weight difference: no underflow can be hidden by `Nat.sub`. -/
theorem newton_shift_eq_signed (ell v i j : Nat)
    (positive : 0 < ell) (inside : j ≤ i) :
    (((i*v/ell-j*v/ell-(i-j)*v/ell : Nat) : Int)) =
      (i*v/ell : Nat) - (j*v/ell : Nat) - ((i-j)*v/ell : Nat) := by
  have carry := newton_weight_carry ell v i j positive inside
  dsimp at carry
  omega

/-- The host's signed Laurent extraction index simplifies to a nonnegative
remainder plus `ell*n`. This is the index actually used for the finite array. -/
def sourceIndex (ell v i n : Nat) : Nat := ell*n + (i*v) % ell

theorem source_index_eq_signed (ell v i n : Nat) (_positive : 0 < ell) :
    (sourceIndex ell v i n : Int) =
      (ell : Int) * ((n : Int) - ((i*v/ell : Nat) : Int)) + (i*v : Int) := by
  have division := Nat.mod_add_div (i*v) ell
  have castDivision :
      (((i*v) % ell : Nat) : Int) + (ell : Int) * ((i*v/ell : Nat) : Int) =
        (i*v : Int) := by exact_mod_cast division
  calc
    (sourceIndex ell v i n : Int) =
        (ell : Int)*(n : Int) + (((i*v)%ell : Nat) : Int) := by
          simp only [sourceIndex, Nat.cast_add, Nat.cast_mul]
    _ = (ell : Int)*(n : Int) -
        (ell : Int)*((i*v/ell : Nat) : Int) + (i*v : Int) := by omega
    _ = _ := by ring

theorem source_index_within_expanded (ell v i n precision : Nat)
    (positive : 0 < ell) (inside : n < precision) :
    sourceIndex ell v i n < ell*precision := by
  have remainder : (i*v) % ell < ell := Nat.mod_lt _ positive
  have range : ell*n + ell ≤ ell*precision := by
    calc
      ell*n + ell = ell*(n+1) := by ring
      _ ≤ ell*precision := Nat.mul_le_mul_left ell (by omega)
  dsimp [sourceIndex]
  omega

theorem signed_source_index_safe (ell v i n precision : Nat)
    (positive : 0 < ell) (inside : n < precision) :
    let source : Int :=
      (ell : Int) * ((n : Int) - ((i*v/ell : Nat) : Int)) + (i*v : Int)
    0 ≤ source ∧ source < (ell*precision : Nat) := by
  change 0 ≤ (ell : Int) * ((n : Int) - ((i*v/ell : Nat) : Int)) +
      (i*v : Int) ∧
    (ell : Int) * ((n : Int) - ((i*v/ell : Nat) : Int)) +
      (i*v : Int) < (ell*precision : Nat)
  rw [← source_index_eq_signed ell v i n positive]
  exact ⟨Int.natCast_nonneg _, by
    exact_mod_cast source_index_within_expanded ell v i n precision positive inside⟩

/-- The selected array cell has precisely the Laurent phase divisible by
`ell`; this is the algebra behind the host's `ell * f_power[source]` term. -/
theorem source_index_phase_exponent (ell v i n : Nat) (positive : 0 < ell) :
    (sourceIndex ell v i n : Int) - (i*v : Int) =
      (ell : Int) * ((n : Int) - ((i*v/ell : Nat) : Int)) := by
  rw [source_index_eq_signed ell v i n positive]
  ring

theorem ordinary_power_sum_cell {F : Type*} [Field F]
    (zeta : Fˣ) (ell v i n : Nat) (primitive : IsPrimitiveRoot zeta ell)
    (positive : 0 < ell) (unitPower : Nat → F) :
    (∑ r ∈ Finset.range ell,
      ((zeta^((sourceIndex ell v i n : Int)-(i*v : Int)) : Fˣ) : F)^r *
        unitPower (sourceIndex ell v i n)) =
      (ell : F) * unitPower (sourceIndex ell v i n) := by
  have phase : (ell : Int) ∣
      (sourceIndex ell v i n : Int)-(i*v : Int) := by
    refine ⟨(n : Int) - ((i*v/ell : Nat) : Int), ?_⟩
    exact source_index_phase_exponent ell v i n positive
  rw [coefficient_filter zeta ell primitive]
  simp [phase]

/-- The exceptional conjugate is accessed only after its reciprocal-series
index becomes nonnegative. The guard also keeps that index within the array. -/
theorem exceptional_reciprocal_index_safe (ell v i n precision : Nat)
    (inside : n < precision)
    (guard : (i*v : Int) ≤ (n : Int) - ((i*v/ell : Nat) : Int)) :
    let index : Int := (n : Int) - ((i*v/ell : Nat) : Int) - (i*v : Int)
    0 ≤ index ∧ index < precision := by
  change 0 ≤ (n : Int) - ((i*v/ell : Nat) : Int) - (i*v : Int) ∧
    (n : Int) - ((i*v/ell : Nat) : Int) - (i*v : Int) < precision
  have weightNonnegative : (0 : Int) ≤ ((i*v/ell : Nat) : Int) :=
    Int.natCast_nonneg _
  have productNonnegative : (0 : Int) ≤ (i*v : Int) := Int.natCast_nonneg _
  omega

theorem small_residue_unique (ell a b : Nat) (_positive : 0 < ell)
    (aBound : a < ell) (bBound : b < ell)
    (divides : (ell : Int) ∣ (a : Int) - (b : Int)) : a = b := by
  have zero := Int.emod_eq_zero_of_dvd divides
  have same : (a : Int) % ell = (b : Int) % ell :=
    Int.emod_eq_emod_iff_emod_sub_eq_zero.mpr zero
  have aMod : (a : Int) % ell = a :=
    Int.emod_eq_of_lt (Int.natCast_nonneg _) (by exact_mod_cast aBound)
  have bMod : (b : Int) % ell = b :=
    Int.emod_eq_of_lt (Int.natCast_nonneg _) (by exact_mod_cast bBound)
  rw [aMod, bMod] at same
  exact_mod_cast same

/-- In a block of `ell` consecutive power-series cells, the root-of-unity
filter selects exactly the cell read by the host implementation. -/
theorem phase_selector_unique (ell v i n r : Nat) (positive : 0 < ell)
    (rBound : r < ell)
    (phase : (ell : Int) ∣
      ((ell*n+r : Nat) : Int) - (i*v : Int)) :
    r = (i*v) % ell := by
  have selected : (ell : Int) ∣
      (sourceIndex ell v i n : Int) - (i*v : Int) := by
    refine ⟨(n : Int) - ((i*v/ell : Nat) : Int), ?_⟩
    exact source_index_phase_exponent ell v i n positive
  have difference : (ell : Int) ∣
      (r : Int) - (((i*v) % ell : Nat) : Int) := by
    have d := dvd_sub phase selected
    convert d using 1
    simp only [sourceIndex, Nat.cast_add, Nat.cast_mul]
    ring
  exact small_residue_unique ell r ((i*v) % ell) positive rBound
    (Nat.mod_lt _ positive) difference

/-- Filtering one member of an `ell`-cell block is nonzero precisely at the
remainder chosen by the implementation. -/
theorem block_cell_filter {F : Type*} [Field F]
    (zeta : Fˣ) (ell v i n r : Nat) (primitive : IsPrimitiveRoot zeta ell)
    (positive : 0 < ell) (rBound : r < ell) (unitPower : Nat → F) :
    (∑ t ∈ Finset.range ell,
      ((zeta^(((ell*n+r : Nat) : Int)-(i*v : Int)) : Fˣ) : F)^t *
        unitPower (ell*n+r)) =
      if r = (i*v) % ell then (ell : F)*unitPower (ell*n+r) else 0 := by
  rw [coefficient_filter zeta ell primitive
    (((ell*n+r : Nat) : Int)-(i*v : Int)) (unitPower (ell*n+r))]
  by_cases selected : r = (i*v) % ell
  · rw [ite_eq_left selected]
    have phase : (ell : Int) ∣
        ((ell*n+r : Nat) : Int)-(i*v : Int) := by
      rw [selected]
      exact ⟨(n : Int) - ((i*v/ell : Nat) : Int),
        source_index_phase_exponent ell v i n positive⟩
    rw [ite_eq_left phase]
  · have off : ¬ (ell : Int) ∣
        ((ell*n+r : Nat) : Int)-(i*v : Int) := by
      intro phase
      exact selected (phase_selector_unique ell v i n r positive rBound phase)
    rw [ite_eq_right selected, ite_eq_right off]

/-- Summing the complete conjugate block leaves exactly the array cell used
by the ordinary eta power-sum loop. -/
theorem complete_block_filter {F : Type*} [Field F]
    (zeta : Fˣ) (ell v i n : Nat) (primitive : IsPrimitiveRoot zeta ell)
    (positive : 0 < ell) (unitPower : Nat → F) :
    (∑ r ∈ Finset.range ell, ∑ t ∈ Finset.range ell,
      ((zeta^(((ell*n+r : Nat) : Int)-(i*v : Int)) : Fˣ) : F)^t *
        unitPower (ell*n+r)) =
      (ell : F)*unitPower (sourceIndex ell v i n) := by
  classical
  calc
    _ = ∑ r ∈ Finset.range ell,
          if r = (i*v) % ell then (ell : F)*unitPower (ell*n+r) else 0 := by
      apply Finset.sum_congr rfl
      intro r inRange
      exact block_cell_filter zeta ell v i n r primitive positive
        (Finset.mem_range.mp inRange) unitPower
    _ = (ell : F)*unitPower (sourceIndex ell v i n) := by
      simp [sourceIndex, Nat.mod_lt _ positive]

/-- A sequence with exactly the finite prefix held by a host array. -/
def finitePrefix {R : Type*} [Zero R] (coefficients : Nat → R)
    (precision n : Nat) : R :=
  if n < precision then coefficients n else 0

/-- The coefficient rule implemented by low-first series multiplication. -/
def convolutionCoefficient {R : Type*} [Semiring R]
    (left right : Nat → R) (n : Nat) : R :=
  ∑ k ∈ Finset.range (n+1), left k * right (n-k)

theorem convolution_coefficient_comm {R : Type*} [CommSemiring R]
    (left right : Nat → R) (n : Nat) :
    convolutionCoefficient left right n =
      convolutionCoefficient right left n := by
  unfold convolutionCoefficient
  rw [← Finset.sum_range_reflect (fun k => left k * right (n-k)) (n+1)]
  apply Finset.sum_congr rfl
  intro k inRange
  have kBound : k ≤ n := Nat.lt_succ_iff.mp (Finset.mem_range.mp inRange)
  have index : n+1-1-k = n-k := by omega
  rw [index]
  have mirror : n-(n-k) = k := by omega
  rw [mirror, mul_comm]

/-- Truncating either input after the target coefficient leaves that
coefficient unchanged. This covers both integer and finite-field series. -/
theorem convolution_finite_prefix {R : Type*} [Semiring R]
    (left right : Nat → R) (precision n : Nat) (inside : n < precision) :
    convolutionCoefficient (finitePrefix left precision)
      (finitePrefix right precision) n =
        convolutionCoefficient left right n := by
  unfold convolutionCoefficient
  apply Finset.sum_congr rfl
  intro k inRange
  have kBound : k < precision := by
    have kLe : k ≤ n := Nat.lt_succ_iff.mp (Finset.mem_range.mp inRange)
    omega
  have differenceBound : n-k < precision := by omega
  simp [finitePrefix, kBound, differenceBound]

/-- At Newton stage `i`, the host multiplies only `precision-shift`
coefficients, then writes their output beginning at `shift`. For every
retained output cell this equals the full untruncated product coefficient. -/
theorem newton_shifted_prefix_exact {R : Type*} [Semiring R]
    (ell v i j precision n : Nat) (left right : Nat → R)
    (inside : n < precision) :
    let shift := i*v/ell-j*v/ell-(i-j)*v/ell
    (if shift ≤ n then
      convolutionCoefficient (finitePrefix left (precision-shift))
        (finitePrefix right (precision-shift)) (n-shift) else 0) =
    (if shift ≤ n then
      convolutionCoefficient left right (n-shift) else 0) := by
  dsimp
  by_cases shiftFits : i*v/ell-j*v/ell-(i-j)*v/ell ≤ n
  · rw [ite_eq_left shiftFits, ite_eq_left shiftFits]
    apply convolution_finite_prefix
    omega
  · rw [ite_eq_right shiftFits, ite_eq_right shiftFits]

/-- Coefficient of the product of series represented as `q^-leftWeight` and
`q^-rightWeight` times low-first ordinary series. -/
def laurentProductCoefficient {R : Type*} [Semiring R]
    (leftWeight rightWeight : Nat) (left right : Nat → R)
    (exponent : Int) : R :=
  if 0 ≤ exponent + (leftWeight : Int) + (rightWeight : Int) then
    convolutionCoefficient left right
      (exponent + (leftWeight : Int) + (rightWeight : Int)).toNat
  else 0

/-- Reweighting a Laurent product to a larger pole order is exactly the
host's nonnegative convolution shift. -/
theorem laurent_product_stored_index {R : Type*} [Semiring R]
    (storageWeight leftWeight rightWeight n : Nat) (left right : Nat → R)
    (bound : leftWeight + rightWeight ≤ storageWeight) :
    laurentProductCoefficient leftWeight rightWeight left right
      ((n : Int)-(storageWeight : Int)) =
    (if storageWeight-leftWeight-rightWeight ≤ n then
      convolutionCoefficient left right
        (n-(storageWeight-leftWeight-rightWeight)) else 0) := by
  have signedShift :
      (n : Int)-(storageWeight : Int)+(leftWeight : Int)+(rightWeight : Int) =
        (n : Int)-((storageWeight-leftWeight-rightWeight : Nat) : Int) := by
    omega
  unfold laurentProductCoefficient
  rw [signedShift]
  by_cases fits : storageWeight-leftWeight-rightWeight ≤ n
  · have nonnegative :
        0 ≤ (n : Int)-((storageWeight-leftWeight-rightWeight : Nat) : Int) := by
      omega
    rw [ite_eq_left nonnegative, ite_eq_left fits]
    congr 1
    omega
  · have negative :
        ¬ 0 ≤ (n : Int)-((storageWeight-leftWeight-rightWeight : Nat) : Int) := by
      omega
    rw [ite_eq_right negative, ite_eq_right fits]

/-- The precise Laurent coefficient needed by Newton's recurrence agrees
with the finite shifted product used by the host at every retained cell. -/
theorem newton_laurent_product_finite_exact {R : Type*} [Semiring R]
    (ell v i j precision n : Nat) (left right : Nat → R)
    (positive : 0 < ell) (jInside : j ≤ i) (nInside : n < precision) :
    let shift := i*v/ell-j*v/ell-(i-j)*v/ell
    laurentProductCoefficient (j*v/ell) ((i-j)*v/ell)
      (finitePrefix left (precision-shift))
      (finitePrefix right (precision-shift))
      ((n : Int)-((i*v/ell : Nat) : Int)) =
    (if shift ≤ n then convolutionCoefficient left right (n-shift) else 0) := by
  dsimp
  have carry := newton_weight_carry ell v i j positive jInside
  dsimp at carry
  have bound : j*v/ell + (i-j)*v/ell ≤ i*v/ell := carry.2
  exact (laurent_product_stored_index (i*v/ell) (j*v/ell)
    ((i-j)*v/ell) n _ _ bound).trans
      (newton_shifted_prefix_exact ell v i j precision n left right nInside)

/-- The complete inner `j=1..i` sum of the host Newton loop, written over
its actual finite coefficient windows. -/
def hostNewtonTotal {R : Type*} [Semiring R]
    (ell v i precision n : Nat) (sums coefficients : Nat → Nat → R) : R :=
  ∑ j ∈ Finset.range i,
    let k := j+1
    let shift := i*v/ell-k*v/ell-(i-k)*v/ell
    if shift ≤ n then
      convolutionCoefficient
        (finitePrefix (sums k) (precision-shift))
        (finitePrefix (coefficients (i-k)) (precision-shift))
        (n-shift)
    else 0

/-- The same Newton sum interpreted as coefficients of untruncated weighted
Laurent products, one term for each nonzero power sum. -/
def laurentNewtonTotal {R : Type*} [Semiring R]
    (ell v i n : Nat) (sums coefficients : Nat → Nat → R) : R :=
  ∑ j ∈ Finset.range i,
    let k := j+1
    laurentProductCoefficient (k*v/ell) ((i-k)*v/ell)
      (sums k) (coefficients (i-k))
      ((n : Int)-((i*v/ell : Nat) : Int))

theorem host_newton_total_eq_laurent {R : Type*} [Semiring R]
    (ell v i precision n : Nat) (sums coefficients : Nat → Nat → R)
    (positive : 0 < ell) (inside : n < precision) :
    hostNewtonTotal ell v i precision n sums coefficients =
      laurentNewtonTotal ell v i n sums coefficients := by
  unfold hostNewtonTotal laurentNewtonTotal
  apply Finset.sum_congr rfl
  intro j inRange
  have kInside : j+1 ≤ i := by
    have jBound := Finset.mem_range.mp inRange
    omega
  dsimp
  have carry := newton_weight_carry ell v i (j+1) positive kInside
  dsimp at carry
  have bound : (j+1)*v/ell + (i-(j+1))*v/ell ≤ i*v/ell := carry.2
  exact (newton_shifted_prefix_exact ell v i (j+1) precision n
      (sums (j+1)) (coefficients (i-(j+1))) inside).trans
    (laurent_product_stored_index (i*v/ell) ((j+1)*v/ell)
      ((i-(j+1))*v/ell) n (sums (j+1))
      (coefficients (i-(j+1))) bound).symm

/-- The manual unit-series inverse recurrence used by both eta generators.
At coefficient `n+1` it reads only previously constructed coefficients. -/
noncomputable def inverseUnitCoefficient {R : Type*} [Ring R]
    (unit : Nat → R) (n : Nat) : R :=
  match n with
  | 0 => 1
  | m+1 => -(∑ j : Fin (m+1),
      inverseUnitCoefficient unit j * unit (m+1-j))
termination_by n
decreasing_by exact j.isLt

theorem inverse_unit_coefficient_succ {R : Type*} [Ring R]
    (unit : Nat → R) (m : Nat) :
    inverseUnitCoefficient unit (m+1) =
      -(∑ j ∈ Finset.range (m+1),
        inverseUnitCoefficient unit j * unit (m+1-j)) := by
  rw [inverseUnitCoefficient]
  congr 1
  exact Fin.sum_univ_eq_sum_range
    (fun j => inverseUnitCoefficient unit j * unit (m+1-j)) (m+1)

/-- The same recurrence with the host loop's source index: input coefficient
`i+1` multiplies the previously computed inverse coefficient `m-i`. -/
theorem inverse_unit_source_succ {R : Type*} [CommRing R]
    (unit : Nat → R) (m : Nat) :
    inverseUnitCoefficient unit (m+1) =
      -(∑ i ∈ Finset.range (m+1),
        unit (i+1) * inverseUnitCoefficient unit (m-i)) := by
  rw [inverse_unit_coefficient_succ]
  congr 1
  rw [← Finset.sum_range_reflect
    (fun j => inverseUnitCoefficient unit j * unit (m+1-j)) (m+1)]
  apply Finset.sum_congr rfl
  intro j inRange
  have jBound : j ≤ m := Nat.lt_succ_iff.mp (Finset.mem_range.mp inRange)
  have first : m+1-1-j = m-j := by omega
  rw [first]
  have second : m+1-(m-j) = j+1 := by omega
  rw [second, mul_comm]

/-- Supplying the finite input array cannot change any inverse coefficient
that the host retains. Every recurrence read is strictly below its output
index, so the proof covers the whole loop by strong induction. -/
theorem inverse_unit_finite_prefix {R : Type*} [CommRing R]
    (unit : Nat → R) (precision n : Nat) (inside : n < precision) :
    inverseUnitCoefficient (finitePrefix unit precision) n =
      inverseUnitCoefficient unit n := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    cases n with
    | zero => simp [inverseUnitCoefficient]
    | succ m =>
      rw [inverse_unit_source_succ, inverse_unit_source_succ]
      congr 1
      apply Finset.sum_congr rfl
      intro i inRange
      have iBound : i ≤ m := Nat.lt_succ_iff.mp (Finset.mem_range.mp inRange)
      have coefficientInside : i+1 < precision := by omega
      have earlier : m-i < m+1 := by omega
      rw [finitePrefix, ite_eq_left coefficientInside]
      rw [ih (m-i) earlier (by omega)]

/-- The recursive inverse is an actual two-sided formal unit inverse at
every coefficient, with no finite experimental residual as a hypothesis. -/
theorem inverse_unit_convolution {R : Type*} [CommRing R]
    (unit : Nat → R) (constant : unit 0 = 1) (n : Nat) :
    convolutionCoefficient (inverseUnitCoefficient unit) unit n =
      if n = 0 then 1 else 0 := by
  cases n with
  | zero => simp [convolutionCoefficient, inverseUnitCoefficient, constant]
  | succ m =>
      simp only [Nat.succ_ne_zero, ↓reduceIte]
      unfold convolutionCoefficient
      rw [Finset.sum_range_succ]
      simp only [Nat.sub_self, constant, mul_one]
      rw [inverse_unit_coefficient_succ]
      ring

theorem inverse_unit_convolution_right {R : Type*} [CommRing R]
    (unit : Nat → R) (constant : unit 0 = 1) (n : Nat) :
    convolutionCoefficient unit (inverseUnitCoefficient unit) n =
      if n = 0 then 1 else 0 := by
  rw [convolution_coefficient_comm]
  exact inverse_unit_convolution unit constant n

/-- One literal loop step: append the next inverse coefficient using only the
already-filled prefix. `unit` may itself denote a finite source array by
returning zero outside its length. -/
noncomputable def extendInverseArray {R : Type*} [CommRing R]
    (unit : Nat → R) (filled : List R) : List R :=
  filled ++ [-(∑ j : Fin filled.length,
    unit (j.val+1) * filled.get
      ⟨filled.length-1-j.val, by have := j.isLt; omega⟩)]

noncomputable def collectInverseArray {R : Type*} [CommRing R]
    (unit : Nat → R) : Nat → List R
  | 0 => [1]
  | n+1 => extendInverseArray unit (collectInverseArray unit n)

theorem inverse_array_length {R : Type*} [CommRing R]
    (unit : Nat → R) (n : Nat) :
    (collectInverseArray unit n).length = n+1 := by
  induction n with
  | zero => rfl
  | succ n ih => simp [collectInverseArray, extendInverseArray, ih]

/-- Every cell written by the source-shaped loop equals the mathematical
inverse coefficient, including its exact prefix length. -/
theorem inverse_array_matches_coefficients {R : Type*} [CommRing R]
    (unit : Nat → R) (n : Nat) :
    collectInverseArray unit n =
      List.ofFn (fun j : Fin (n+1) => inverseUnitCoefficient unit j) := by
  induction n with
  | zero => simp [collectInverseArray, List.ofFn_succ, inverseUnitCoefficient]
  | succ n ih =>
      rw [collectInverseArray, ih, extendInverseArray]
      conv_rhs => rw [List.ofFn_succ']
      simp only [List.length_ofFn, List.get_ofFn, Fin.val_castSucc,
        Fin.val_last, Fin.val_cast, List.concat_eq_append]
      congr 2
      rw [inverse_unit_source_succ]
      have filledLength :
          (List.ofFn (fun j : Fin (n+1) => inverseUnitCoefficient unit j)).length =
            n+1 := List.length_ofFn
      rw [filledLength]
      simp only [Nat.add_sub_cancel_right]
      change -(∑ j : Fin (n+1),
        unit (j.val+1) * inverseUnitCoefficient unit (n-j.val)) =
          -(∑ i ∈ Finset.range (n+1),
            unit (i+1) * inverseUnitCoefficient unit (n-i))
      exact congrArg Neg.neg (Fin.sum_univ_eq_sum_range
        (fun i : Nat => unit (i+1) * inverseUnitCoefficient unit (n-i)) (n+1))

/-- An input array of length `precision` and exactly `precision` output cells
produce the full inverse prefix; unavailable high input cells are irrelevant. -/
theorem inverse_array_finite_input {R : Type*} [CommRing R]
    (unit : Nat → R) (precision : Nat) (positive : 0 < precision) :
    collectInverseArray (finitePrefix unit precision) (precision-1) =
      List.ofFn (fun j : Fin precision => inverseUnitCoefficient unit j) := by
  have matched := inverse_array_matches_coefficients
    (finitePrefix unit precision) (precision-1)
  have size : precision-1+1 = precision := by omega
  rw [size] at matched
  rw [matched]
  apply congrArg List.ofFn
  funext j
  exact inverse_unit_finite_prefix unit precision j j.isLt

end Cryptopals.SEAEtaPhase
