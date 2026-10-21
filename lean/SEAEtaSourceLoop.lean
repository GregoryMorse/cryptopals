import SEAEtaEuler

open scoped PowerSeries.WithPiTopology

/-! A pure, cell-by-cell model of the two mutable eta-unit loops. The Python
and C# implementations initialize cell zero to one, visit positive k while
the lower generalized-pentagonal exponent is in range, and write the same
alternating sign at the lower and (if retained) upper exponent. -/

namespace Cryptopals.SEAEtaSourceLoop

open Cryptopals.SEAEtaEuler

def lowerExponent (k : Nat) : Nat := k * (3*k-1) / 2
def upperExponent (k : Nat) : Nat := k * (3*k+1) / 2

theorem lower_eq_pentagonal (k : Nat) :
    lowerExponent k = pentagonal (k : Int) := by
  exact (positive_pentagonal_formula k).symm

theorem upper_eq_pentagonal (k : Nat) :
    upperExponent k = pentagonal (-(k : Int)) := by
  exact (negative_pentagonal_formula k).symm

theorem lower_le_upper (k : Nat) :
    lowerExponent k ≤ upperExponent k := by
  unfold lowerExponent upperExponent
  have product : k * (3*k-1) ≤ k * (3*k+1) := by
    have step : 3*k-1 ≤ 3*k+1 := by omega
    exact Nat.mul_le_mul_left k step
  exact Nat.div_le_div_right product

theorem lower_strictMono : StrictMono lowerExponent := by
  intro a b hab
  rw [lower_eq_pentagonal, lower_eq_pentagonal]
  apply pentagonal_strictMonoOn
  · simp
  · simp
  · exact_mod_cast hab

theorem lower_mono : Monotone lowerExponent := lower_strictMono.monotone

theorem lower_precision_outside (precision : Nat) :
    precision ≤ lowerExponent precision := by
  by_contra contradiction
  have inside : lowerExponent precision < precision := by omega
  have index := pentagonal_index_bounded (precision : Int)
    (lowerExponent precision) precision
    (by rw [lower_eq_pentagonal]) inside
  simp at index

/-- The first failed `while` guard; for positive precision it is the exact
first k that Python and C# do not enter. -/
def cutoff (precision : Nat) : Nat :=
  Nat.find (show ∃ k : Nat, precision ≤ lowerExponent k from
    ⟨precision, lower_precision_outside precision⟩)

theorem cutoff_stopped (precision : Nat) :
    precision ≤ lowerExponent (cutoff precision) := by
  change precision ≤ lowerExponent
    (Nat.find (show ∃ k : Nat, precision ≤ lowerExponent k from
      ⟨precision, lower_precision_outside precision⟩))
  exact Nat.find_spec
    (show ∃ k : Nat, precision ≤ lowerExponent k from
      ⟨precision, lower_precision_outside precision⟩)

theorem cutoff_le_precision (precision : Nat) : cutoff precision ≤ precision := by
  change Nat.find (show ∃ k : Nat, precision ≤ lowerExponent k from
    ⟨precision, lower_precision_outside precision⟩) ≤ precision
  exact Nat.find_le (lower_precision_outside precision)

theorem cutoff_positive (precision : Nat) (positive : 0 < precision) :
    0 < cutoff precision := by
  have stopped := cutoff_stopped precision
  by_contra zero
  have cutoffZero : cutoff precision = 0 := by omega
  simp [cutoffZero, lowerExponent] at stopped
  omega

theorem before_cutoff (precision k : Nat) (before : k < cutoff precision) :
    lowerExponent k < precision := by
  by_contra outside
  have stopped : precision ≤ lowerExponent k := by omega
  have least : cutoff precision ≤ k := by
    change Nat.find (show ∃ j : Nat, precision ≤ lowerExponent j from
      ⟨precision, lower_precision_outside precision⟩) ≤ k
    exact Nat.find_le stopped
  omega

/-- The final `if` is the source's `while` guard. The upper write is guarded
again inside the loop; when it is in range the outer guard follows from
`lower_le_upper`. The `k=0` branch models the separate initialization. -/
def writeCell (precision n k : Nat) (old : Int) : Int :=
  if k = 0 then old
  else if lowerExponent k < precision then
    let sign : Int := (-1)^k
    let afterLower := if n = lowerExponent k then sign else old
    if upperExponent k < precision ∧ n = upperExponent k then sign
    else afterLower
  else old

def loopCell (precision n : Nat) : Nat → Int
  | 0 => if n = 0 then 1 else 0
  | k+1 => writeCell precision n (k+1) (loopCell precision n k)

theorem write_after_stop (precision n stop k : Nat) (old : Int)
    (past : stop ≤ k) (stopped : precision ≤ lowerExponent stop) :
    writeCell precision n k old = old := by
  have guard : ¬ lowerExponent k < precision := by
    have order := lower_mono past
    omega
  simp [writeCell, guard]

theorem loop_after_stop (precision n stop finish : Nat)
    (positive : 0 < stop) (stopped : precision ≤ lowerExponent stop)
    (later : stop ≤ finish) :
    loopCell precision n finish = loopCell precision n (stop-1) := by
  have pred : stop = (stop-1)+1 := by omega
  have base : loopCell precision n stop = loopCell precision n (stop-1) := by
    conv_lhs => rw [pred, loopCell]
    simpa only [← pred] using
      (write_after_stop precision n stop stop (loopCell precision n (stop-1))
        (le_refl _) stopped)
  induction finish, later using Nat.le_induction with
  | base => exact base
  | succ k order ih =>
      rw [loopCell, write_after_stop precision n stop (k+1) _ (by omega) stopped]
      exact ih

noncomputable def eulerCoefficient (n : Nat) : Int :=
  PowerSeries.coeff n (PowerSeries.pentagonalSeries Int)

theorem lower_coefficient (k : Nat) :
    eulerCoefficient (lowerExponent k) = (-1 : Int)^k := by
  rw [lower_eq_pentagonal]
  simp [eulerCoefficient]

theorem upper_coefficient (k : Nat) :
    eulerCoefficient (upperExponent k) = (-1 : Int)^k := by
  rw [upper_eq_pentagonal]
  simp [eulerCoefficient, Int.negOnePow_neg]

/-- Once a cell has the Euler coefficient, either possible source write
preserves it. This is the loop's simple stable invariant. -/
theorem write_preserves_euler (precision n k : Nat) :
    writeCell precision n k (eulerCoefficient n) = eulerCoefficient n := by
  by_cases zero : k = 0
  · simp [writeCell, zero]
  by_cases guard : lowerExponent k < precision
  · by_cases upperHit : upperExponent k < precision ∧ n = upperExponent k
    · simp [writeCell, zero, guard, upperHit, upper_coefficient k]
    · by_cases lowerHit : n = lowerExponent k
      · simp [writeCell, zero, guard, lowerHit,
          lower_coefficient k]
      · simp [writeCell, zero, guard, upperHit, lowerHit]
  · simp [writeCell, zero, guard]

theorem loop_stays_euler (precision n start finish : Nat)
    (atStart : loopCell precision n start = eulerCoefficient n)
    (order : start ≤ finish) :
    loopCell precision n finish = eulerCoefficient n := by
  induction finish, order using Nat.le_induction with
  | base => exact atStart
  | succ k _ ih =>
      rw [loopCell, ih]
      exact write_preserves_euler precision n (k+1)

theorem loop_hits_lower (precision n k : Nat)
    (hit : lowerExponent (k+1) = n) (inside : n < precision) :
    loopCell precision n (k+1) = eulerCoefficient n := by
  have guard : lowerExponent (k+1) < precision := by rw [hit]; exact inside
  have target := lower_coefficient (k+1)
  rw [hit] at target
  simp [loopCell, writeCell, guard, ← hit, ← target]

theorem loop_hits_upper (precision n k : Nat)
    (hit : upperExponent (k+1) = n) (inside : n < precision) :
    loopCell precision n (k+1) = eulerCoefficient n := by
  have upperGuard : upperExponent (k+1) < precision := by rw [hit]; exact inside
  have guard : lowerExponent (k+1) < precision :=
    lt_of_le_of_lt (lower_le_upper (k+1)) upperGuard
  have target := upper_coefficient (k+1)
  rw [hit] at target
  simp [loopCell, writeCell, guard, upperGuard, ← hit, ← target]

/-- At every retained index, the result of the actual lower/upper-write loop
is the corresponding coefficient of the formal Euler product. In particular,
the first out-of-range lower exponent cannot hide a later needed write. -/
theorem loop_cell_correct (precision n : Nat) (inside : n < precision) :
    loopCell precision n precision = eulerCoefficient n := by
  classical
  by_cases present : ∃ j : Int, pentagonal j = n
  · obtain ⟨j, equals⟩ := present
    by_cases zero : j = 0
    · subst j
      have nzero : n = 0 := by simpa [pentagonal_def] using equals.symm
      subst n
      apply loop_stays_euler precision 0 0 precision
      · simpa [loopCell, lowerExponent] using (lower_coefficient 0).symm
      · omega
    · have bounded := pentagonal_index_bounded j n precision equals inside
      have positive : 0 < j.natAbs := by omega
      obtain ⟨k, hk⟩ : ∃ k : Nat, j.natAbs = k+1 :=
        Nat.exists_eq_succ_of_ne_zero (Nat.ne_of_gt positive)
      have stepBound : k+1 ≤ precision := by omega
      by_cases nonnegative : 0 ≤ j
      · have cast : (j.natAbs : Int) = j := by omega
        have hit : lowerExponent (k+1) = n := by
          rw [← hk, lower_eq_pentagonal, cast]
          exact equals
        exact loop_stays_euler precision n (k+1) precision
          (loop_hits_lower precision n k hit inside) stepBound
      · have cast : -(j.natAbs : Int) = j := by omega
        have hit : upperExponent (k+1) = n := by
          rw [← hk, upper_eq_pentagonal, cast]
          exact equals
        exact loop_stays_euler precision n (k+1) precision
          (loop_hits_upper precision n k hit inside) stepBound
  · have absent : n ∉ Set.range pentagonal := by
      simpa only [Set.mem_range] using present
    have nnonzero : n ≠ 0 := by
      intro nzero
      apply absent
      refine ⟨0, ?_⟩
      simp [nzero, pentagonal_def]
    have initial : loopCell precision n 0 = eulerCoefficient n := by
      simp [loopCell, nnonzero, eulerCoefficient,
        PowerSeries.coeff_pentagonalSeries_eq_zero Int absent]
    exact loop_stays_euler precision n 0 precision initial (Nat.zero_le _)

/-- This uses exactly the source's `while` stopping point: the first k whose
lower exponent is outside the allocation. `before_cutoff` proves every
earlier k enters the loop, and `loop_after_stop` proves later visits would
be no-ops. The host requires positive precision to initialize cell zero. -/
def whileCell (precision n : Nat) : Int :=
  loopCell precision n (cutoff precision - 1)

theorem while_cell_correct (precision n : Nat) (positive : 0 < precision)
    (inside : n < precision) :
    whileCell precision n = eulerCoefficient n := by
  have same := loop_after_stop precision n (cutoff precision) precision
    (cutoff_positive precision positive)
    (cutoff_stopped precision) (cutoff_le_precision precision)
  exact same.symm.trans (loop_cell_correct precision n inside)

/-- The BigInteger/Python-integer source loop also gives the correct
coefficient after reduction into any commutative coefficient ring. This is
the entry point for the finite-field SEA stream proofs. -/
theorem while_cell_cast {R : Type*} [CommRing R]
    (precision n : Nat) (positive : 0 < precision)
    (inside : n < precision) :
    (whileCell precision n : R) =
      PowerSeries.coeff n (PowerSeries.pentagonalSeries R) := by
  rw [while_cell_correct precision n positive inside]
  unfold eulerCoefficient
  classical
  by_cases present : ∃ j : Int, pentagonal j = n
  · obtain ⟨j, equals⟩ := present
    rw [← equals, PowerSeries.coeff_pentagonalSeries_pentagonal,
      PowerSeries.coeff_pentagonalSeries_pentagonal]
    simp
  · have absent : n ∉ Set.range pentagonal := by
      simpa only [Set.mem_range] using present
    simp [PowerSeries.coeff_pentagonalSeries_eq_zero _ absent]

theorem while_cell_matches_manual {R : Type*} [CommRing R]
    (precision n : Nat) (positive : 0 < precision)
    (inside : n < precision) :
    (whileCell precision n : R) = manualEtaCoefficient precision n := by
  rw [while_cell_cast precision n positive inside,
    manual_eta_coefficient_correct precision n inside]

theorem while_cell_euler_product {R : Type*} [CommRing R]
    [TopologicalSpace R] [T2Space R]
    (precision n : Nat) (positive : 0 < precision)
    (inside : n < precision) :
    (whileCell precision n : R) =
      PowerSeries.coeff n
        (∏' k : Nat, (1 - PowerSeries.X ^ (k+1) : PowerSeries R)) := by
  rw [PowerSeries.WithPiTopology.tprod_one_sub_X_pow]
  exact while_cell_cast precision n positive inside

end Cryptopals.SEAEtaSourceLoop
