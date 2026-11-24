import LllIntegerCoordinates62

set_option autoImplicit false
set_option Elab.async false

/-! A divisibility bound for mixed minors gives a finite separation
certificate for an integer lattice. A rational functional that is
integer-valued on the lattice certifies primitivity relative to it. -/
namespace Cryptopals.IntegerLatticeMinorGap

open scoped BigOperators
open IntegerLatticeRowOperations (lattice)
open LllIntegerCoordinates62 (integerCombination lattice_coordinates)

def squareNorm {n : Nat} (vector : Fin n → Int) : Int :=
  ∑ i, vector i ^ 2

def minor {n : Nat} (line vector : Fin n → Int) (first second : Fin n) : Int :=
  line first * vector second - line second * vector first

private theorem norm_nonnegative {n : Nat} (vector : Fin n → Int) : 0 ≤ squareNorm vector :=
  Finset.sum_nonneg fun i _ => sq_nonneg (vector i)

private theorem pair_le_norm {n : Nat} (vector : Fin n → Int) (i j : Fin n) (different : i ≠ j) :
    vector i ^ 2 + vector j ^ 2 ≤ squareNorm vector := by
  have bound := Finset.sum_le_sum_of_subset_of_nonneg
    (f := fun k => vector k ^ 2) (Finset.subset_univ ({i, j} : Finset (Fin n)))
    (fun k _ _ => sq_nonneg (vector k))
  simpa only [Finset.sum_pair different, squareNorm] using bound

theorem minor_square_le {n : Nat} (line vector : Fin n → Int) (i j : Fin n) :
    minor line vector i j ^ 2 ≤ squareNorm line * squareNorm vector := by
  by_cases different : i = j
  · subst j
    simpa [minor] using mul_nonneg (norm_nonnegative line) (norm_nonnegative vector)
  calc
    minor line vector i j ^ 2 ≤ (line i ^ 2 + line j ^ 2) * (vector i ^ 2 + vector j ^ 2) := by
      unfold minor
      nlinarith only [sq_nonneg (line i * vector i + line j * vector j)]
    _ ≤ _ := mul_le_mul (pair_le_norm line i j different) (pair_le_norm vector i j different)
      (add_nonneg (sq_nonneg _) (sq_nonneg _)) (norm_nonnegative line)

theorem minor_combination {m n : Nat} (basis : Fin m → Fin n → Int) (line : Fin n → Int)
    (weights : Fin m → Int) (i j : Fin n) :
    minor line (integerCombination basis weights) i j = ∑ row, weights row * minor line (basis row) i j := by
  simp only [minor, integerCombination, Finset.sum_apply, Pi.smul_apply, smul_eq_mul,
    Finset.mul_sum, ← Finset.sum_sub_distrib]
  apply Finset.sum_congr rfl
  intro row _
  ring

theorem lattice_minor_divisible {m n : Nat} (basis : Fin m → Fin n → Int) (line vector : Fin n → Int)
    (divisor : Int) (member : vector ∈ lattice basis) (i j : Fin n)
    (rowDivides : ∀ row, divisor ∣ minor line (basis row) i j) :
    divisor ∣ minor line vector i j := by
  obtain ⟨weights, rfl⟩ := (lattice_coordinates basis vector).mp member
  rw [minor_combination]
  exact Finset.dvd_sum fun row _ => dvd_mul_of_dvd_right (rowDivides row) _

theorem nonzero_minor_lower_bound {n : Nat} (line vector : Fin n → Int) (i j : Fin n) (divisor : Int)
    (divides : divisor ∣ minor line vector i j) (nonzero : minor line vector i j ≠ 0) :
    divisor ^ 2 ≤ squareNorm line * squareNorm vector := by
  obtain ⟨factor, equal⟩ := divides
  have factorNonzero : factor ≠ 0 := by
    intro zero
    exact nonzero (by rw [equal, zero, mul_zero])
  have positive : 0 < factor ^ 2 :=
    lt_of_le_of_ne (sq_nonneg factor) (pow_ne_zero 2 factorNonzero).symm
  have one : 1 ≤ factor ^ 2 := by omega
  refine (show divisor ^ 2 ≤ minor line vector i j ^ 2 from ?_).trans (minor_square_le line vector i j)
  rw [equal, mul_pow]
  simpa only [mul_one] using mul_le_mul_of_nonneg_left one (sq_nonneg divisor)

def evaluate {n : Nat} (functional : Fin n → Rat) (vector : Fin n → Int) : Rat :=
  ∑ i, functional i * (vector i : Rat)

theorem evaluate_combination {m n : Nat} (basis : Fin m → Fin n → Int) (functional : Fin n → Rat)
    (weights : Fin m → Int) :
    evaluate functional (integerCombination basis weights) =
      ∑ row, (weights row : Rat) * evaluate functional (basis row) := by
  simp only [evaluate, integerCombination, Finset.sum_apply, Pi.smul_apply, smul_eq_mul,
    Int.cast_sum, Int.cast_mul, Finset.mul_sum]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro row _
  apply Finset.sum_congr rfl
  intro i _
  ring

theorem integer_multiple_of_vanishing_minors {n : Nat} (line vector : Fin n → Int)
    (functional : Fin n → Rat) (unit : evaluate functional line = 1) (multiple : Int)
    (evaluated : evaluate functional vector = (multiple : Rat))
    (vanishes : ∀ i j, minor line vector i j = 0) :
    vector = multiple • line := by
  funext j
  change vector j = multiple * line j
  have factored : evaluate functional line * (vector j : Rat) =
      evaluate functional vector * (line j : Rat) := by
    simp only [evaluate, Finset.sum_mul]
    apply Finset.sum_congr rfl
    intro i _
    have same : (line i : Rat) * (vector j : Rat) = (line j : Rat) * (vector i : Rat) := by
      exact_mod_cast sub_eq_zero.mp (vanishes i j)
    calc
      (functional i * (line i : Rat)) * (vector j : Rat) = functional i * ((line i : Rat) * (vector j : Rat)) :=
        mul_assoc _ _ _
      _ = _ := by rw [same]; ring
  rw [unit, one_mul, evaluated] at factored
  exact_mod_cast factored

theorem short_vector_is_multiple {m n : Nat} (basis : Fin m → Fin n → Int) (line vector : Fin n → Int)
    (member : vector ∈ lattice basis) (divisor : Int)
    (rowDivides : ∀ row i j, divisor ∣ minor line (basis row) i j)
    (functional : Fin n → Rat) (unit : evaluate functional line = 1)
    (rowValues : Fin m → Int) (integralRows : ∀ row, evaluate functional (basis row) = (rowValues row : Rat))
    (radius : Rat) (separation : (squareNorm line : Rat) * radius < (divisor : Rat) ^ 2)
    (short : (squareNorm vector : Rat) ≤ radius) :
    ∃ multiple : Int, vector = multiple • line := by
  have vanishes (i j : Fin n) : minor line vector i j = 0 := by
    by_contra different
    have integerBound := nonzero_minor_lower_bound line vector i j divisor
      (lattice_minor_divisible basis line vector divisor member i j (fun row => rowDivides row i j)) different
    have bound : (divisor : Rat) ^ 2 ≤ (squareNorm line : Rat) * (squareNorm vector : Rat) := by
      exact_mod_cast integerBound
    have nonnegative : 0 ≤ (squareNorm line : Rat) := by exact_mod_cast norm_nonnegative line
    exact (not_lt_of_ge (bound.trans (mul_le_mul_of_nonneg_left short nonnegative))) separation
  obtain ⟨weights, same⟩ := (lattice_coordinates basis vector).mp member
  let multiple : Int := ∑ row, weights row * rowValues row
  have evaluated : evaluate functional vector = (multiple : Rat) := by
    rw [← same, evaluate_combination]
    simp only [multiple, Int.cast_sum, Int.cast_mul, integralRows]
  exact ⟨multiple, integer_multiple_of_vanishing_minors line vector functional unit multiple evaluated vanishes⟩

theorem outside_line_bound {m n : Nat} (basis : Fin m → Fin n → Int) (line vector : Fin n → Int)
    (member : vector ∈ lattice basis) (divisor : Int)
    (rowDivides : ∀ row i j, divisor ∣ minor line (basis row) i j)
    (functional : Fin n → Rat) (unit : evaluate functional line = 1)
    (rowValues : Fin m → Int) (integralRows : ∀ row, evaluate functional (basis row) = (rowValues row : Rat))
    (radius : Rat) (separation : (squareNorm line : Rat) * radius < (divisor : Rat) ^ 2)
    (outside : ¬∃ multiple : Int, vector = multiple • line) :
    radius < (squareNorm vector : Rat) :=
  lt_of_not_ge fun short => outside
    (short_vector_is_multiple basis line vector member divisor rowDivides functional unit
      rowValues integralRows radius separation short)

end Cryptopals.IntegerLatticeMinorGap
