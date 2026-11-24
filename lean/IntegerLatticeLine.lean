import IntegerLatticeMinorGap
import Mathlib.Algebra.GCDMonoid.Finset
import Mathlib.Data.Int.GCD

set_option autoImplicit false
set_option Elab.async false

/-! Divide a lattice vector's basis coordinates by their common gcd to
obtain a generator for the lattice points on its rational line. -/
namespace Cryptopals.IntegerLatticeLine

open scoped BigOperators
open IntegerLatticeRowOperations (lattice)
open LllIntegerCoordinates62 (integerCombination lattice_coordinates rationalize_combination)
open LllReductionState62 (rationalize)
open IntegerLatticeMinorGap (minor squareNorm)

def content {m : Nat} (weights : Fin m → Int) : Nat :=
  Finset.univ.gcd (fun i => (weights i).natAbs)

private theorem bezout_sum {m : Nat} (s : Finset (Fin m)) (weights : Fin m → Int) :
    ∃ u : Fin m → Int,
      (∑ i ∈ s, u i * weights i) = ((s.gcd (fun i => (weights i).natAbs) : Nat) : Int) := by
  induction s using Finset.induction_on with
  | empty => exact ⟨0, by simp⟩
  | @insert i rest absent ih =>
      obtain ⟨oldWeights, oldSum⟩ := ih
      let old := rest.gcd (fun j => (weights j).natAbs)
      let first := Int.gcdA (weights i) (old : Int)
      let second := Int.gcdB (weights i) (old : Int)
      have step : (((insert i rest).gcd (fun j => (weights j).natAbs) : Nat) : Int) =
          weights i * first + (old : Int) * second := by
        rw [Finset.gcd_insert]
        simpa only [gcd_eq_nat_gcd, Int.gcd, Int.natAbs_natCast, old, first, second] using
          Int.gcd_eq_gcd_ab (weights i) (old : Int)
      have tail : (∑ j ∈ rest, (if j = i then first else second * oldWeights j) * weights j) =
          second * (old : Int) := by
        change _ = second * ((rest.gcd (fun j => (weights j).natAbs) : Nat) : Int)
        rw [← oldSum, Finset.mul_sum]
        apply Finset.sum_congr rfl
        intro j member
        have different : j ≠ i := by rintro rfl; exact absent member
        rw [ite_eq_right different, mul_assoc]
      refine ⟨fun j => if j = i then first else second * oldWeights j, ?_⟩
      rw [Finset.sum_insert absent, tail, step]
      simp only [ite_true]
      ring

theorem content_bezout {m : Nat} (weights : Fin m → Int) :
    ∃ u : Fin m → Int, (∑ i, u i * weights i) = (content weights : Int) :=
  bezout_sum Finset.univ weights

theorem content_dvd {m : Nat} (weights : Fin m → Int) (i : Fin m) :
    (content weights : Int) ∣ weights i := by
  rw [← Int.dvd_natAbs, Int.natCast_dvd_natCast]
  exact Finset.gcd_dvd (Finset.mem_univ i)

def primitiveVector {m n : Nat} (basis : Fin m → Fin n → Int) (weights : Fin m → Int) : Fin n → Int :=
  integerCombination basis (fun i => weights i / (content weights : Int))

theorem scaled_primitive_vector {m n : Nat} (basis : Fin m → Fin n → Int) (weights : Fin m → Int) :
    (content weights : Int) • primitiveVector basis weights = integerCombination basis weights := by
  simp only [primitiveVector, integerCombination, Finset.smul_sum, ← mul_smul]
  apply Finset.sum_congr rfl
  intro i _
  rw [mul_comm (content weights : Int), Int.ediv_mul_cancel (content_dvd weights i)]

theorem primitive_vector_mem {m n : Nat} (basis : Fin m → Fin n → Int) (weights : Fin m → Int) :
    primitiveVector basis weights ∈ lattice basis :=
  (lattice_coordinates basis _).mpr ⟨_, rfl⟩

theorem primitive_eq_of_content_one {m n : Nat} (basis : Fin m → Fin n → Int) (weights : Fin m → Int)
    (one : content weights = 1) : primitiveVector basis weights = integerCombination basis weights := by
  simpa only [one, Nat.cast_one, one_smul] using scaled_primitive_vector basis weights

private theorem has_nonzero_coordinate {n : Nat} (vector : Fin n → Int) (nonzero : vector ≠ 0) :
    ∃ i, vector i ≠ 0 := by
  by_contra! allZero
  exact nonzero (funext allZero)

private theorem proportional_of_vanishing_minors {n : Nat} (line vector : Fin n → Int) (nonzero : line ≠ 0)
    (vanishes : ∀ i j, minor line vector i j = 0) :
    ∃ q : Rat, rationalize vector = q • rationalize line := by
  obtain ⟨pivot, nonzeroPivot⟩ := has_nonzero_coordinate line nonzero
  refine ⟨(vector pivot : Rat) / (line pivot : Rat), ?_⟩
  funext j
  change (vector j : Rat) = ((vector pivot : Rat) / (line pivot : Rat)) * (line j : Rat)
  rw [div_mul_eq_mul_div]
  apply (eq_div_iff (by exact_mod_cast nonzeroPivot)).mpr
  have cross : line pivot * vector j = line j * vector pivot := sub_eq_zero.mp (vanishes pivot j)
  exact_mod_cast (show vector j * line pivot = vector pivot * line j by simpa only [mul_comm] using cross)

private theorem proportional_weights {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun i => rationalize (basis i)))
    (left right : Fin m → Int) (q : Rat)
    (proportion : rationalize (integerCombination basis right) = q • rationalize (integerCombination basis left)) :
    ∀ i, (right i : Rat) = q * (left i : Rat) := by
  have vanishing : (∑ i, ((right i : Rat) - q * (left i : Rat)) • rationalize (basis i)) = 0 := by
    simp only [sub_smul, Finset.sum_sub_distrib, mul_smul, ← Finset.smul_sum]
    rw [← rationalize_combination, ← rationalize_combination, proportion, sub_self]
  intro i
  exact sub_eq_zero.mp ((Fintype.linearIndependent_iff.mp independent) _ vanishing i)

theorem lattice_line_iff {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun i => rationalize (basis i))) (weights : Fin m → Int)
    (nonzero : integerCombination basis weights ≠ 0) (vector : Fin n → Int) :
    (vector ∈ lattice basis ∧ ∀ i j, minor (integerCombination basis weights) vector i j = 0) ↔
      ∃! multiple : Int, vector = multiple • primitiveVector basis weights := by
  constructor
  · rintro ⟨member, vanishes⟩
    obtain ⟨q, proportion⟩ := proportional_of_vanishing_minors _ vector nonzero vanishes
    obtain ⟨coordinates, represented⟩ := (lattice_coordinates basis vector).mp member
    have weightsEq := proportional_weights basis independent weights coordinates q (represented.symm ▸ proportion)
    obtain ⟨u, bezout⟩ := content_bezout weights
    let multiple : Int := ∑ i, u i * coordinates i
    have multipleValue : (multiple : Rat) = q * (content weights : Rat) := calc
      (multiple : Rat) = ∑ i, (u i : Rat) * (coordinates i : Rat) := by
        simp only [multiple, Int.cast_sum, Int.cast_mul]
      _ = ∑ i, q * ((u i : Rat) * (weights i : Rat)) := by
        apply Finset.sum_congr rfl
        intro i _
        rw [weightsEq i]
        ring
      _ = q * ((∑ i, u i * weights i : Int) : Rat) := by
        simp only [Int.cast_sum, Int.cast_mul, Finset.mul_sum]
      _ = _ := by rw [bezout, Int.cast_natCast]
    have equals : vector = multiple • primitiveVector basis weights := by
      funext j
      have scaled : ((integerCombination basis weights) j : Rat) =
          (content weights : Rat) * ((primitiveVector basis weights) j : Rat) := by
        have coordinate := congrFun (scaled_primitive_vector basis weights).symm j
        change _ = (content weights : Int) * primitiveVector basis weights j at coordinate
        exact_mod_cast coordinate
      have equality := congrFun proportion j
      change (vector j : Rat) = q * ((integerCombination basis weights) j : Rat) at equality
      rw [scaled, ← mul_assoc, ← multipleValue] at equality
      change vector j = multiple * primitiveVector basis weights j
      exact_mod_cast equality
    refine ⟨multiple, equals, ?_⟩
    intro other otherEq
    have primitiveNonzero : primitiveVector basis weights ≠ 0 := by
      intro zero
      exact nonzero (by rw [← scaled_primitive_vector, zero, smul_zero])
    obtain ⟨pivot, active⟩ := has_nonzero_coordinate _ primitiveNonzero
    have coordinate := congrFun (otherEq.symm.trans equals) pivot
    change other * primitiveVector basis weights pivot = multiple * primitiveVector basis weights pivot at coordinate
    exact mul_right_cancel₀ active coordinate
  · rintro ⟨multiple, rfl, _⟩
    refine ⟨(lattice basis).smul_mem multiple (primitive_vector_mem basis weights), ?_⟩
    intro i j
    rw [← scaled_primitive_vector basis weights]
    simp only [minor, Pi.smul_apply, smul_eq_mul]
    ring

theorem short_lattice_vector_on_primitive_line {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun i => rationalize (basis i))) (weights : Fin m → Int)
    (nonzero : integerCombination basis weights ≠ 0) (vector : Fin n → Int) (member : vector ∈ lattice basis)
    (divisor : Int) (rowDivides : ∀ row i j, divisor ∣ minor (integerCombination basis weights) (basis row) i j)
    (radius : Rat) (gap : (squareNorm (integerCombination basis weights) : Rat) * radius < (divisor : Rat) ^ 2)
    (short : (squareNorm vector : Rat) ≤ radius) :
    ∃! multiple : Int, vector = multiple • primitiveVector basis weights := by
  apply (lattice_line_iff basis independent weights nonzero vector).mp
  refine ⟨member, ?_⟩
  intro i j
  by_contra different
  let line := integerCombination basis weights
  have divides := IntegerLatticeMinorGap.lattice_minor_divisible basis line vector divisor member i j
    (fun row => rowDivides row i j)
  have lower := IntegerLatticeMinorGap.nonzero_minor_lower_bound line vector i j divisor divides different
  have lowerRat : (divisor : Rat) ^ 2 ≤ (squareNorm line : Rat) * (squareNorm vector : Rat) := by
    exact_mod_cast lower
  have normNonnegative : 0 ≤ (squareNorm line : Rat) := by
    exact_mod_cast (show 0 ≤ squareNorm line from Finset.sum_nonneg fun i _ => sq_nonneg (line i))
  exact (not_lt_of_ge (lowerRat.trans (mul_le_mul_of_nonneg_left short normNonnegative))) gap

end Cryptopals.IntegerLatticeLine
