import LllSuccessiveMinima62
import Mathlib.Algebra.Order.Archimedean.Real.Basic
import Mathlib.Algebra.Order.Floor.Semiring
import LllStateInitialization62
import LllCompleteQuality62

set_option autoImplicit false

/-! Connect the exact rational-coordinate formulation to real Euclidean
squared lengths and real linear independence. No ambient Pi norm (which
has a different default convention) is used. -/
namespace Cryptopals.LllEuclideanMinima62

open LllReductionState62 LllGramSchmidtUpdates62 LllGramDeterminant62 LllStateInitialization62
open LllSuccessiveMinima62 IntegerLatticeRowOperations
open scoped BigOperators Matrix

def realVector {n : Nat} (vector : Fin n → Int) : Fin n → Real := fun column => (vector column : Real)
def realSquared {n : Nat} (vector : Fin n → Int) : Real := ∑ column, (vector column : Real) * (vector column : Real)

def RealAdmissible {m n : Nat} (basis : Fin m → Fin n → Int) (count : Nat) (radius : Real) : Prop :=
  0 ≤ radius ∧ ∃ vectors : Fin count → Fin n → Int, (∀ i, vectors i ∈ lattice basis) ∧
    LinearIndependent Real (fun i => realVector (vectors i)) ∧ ∀ i, realSquared (vectors i) ≤ radius

theorem rational_to_real_independent {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    LinearIndependent Real (fun row => realVector (basis row)) := by
  let integerGram := gram basis m (le_refl m)
  let realGram : Matrix (Fin m) (Fin m) Real := integerGram.map (fun value => (value : Real))
  have positive : (0 : Int) < integerGram.det := determinant_positive (initialState basis) (initialized_valid basis independent) (le_refl m)
  have determinant : realGram.det ≠ 0 := by
    have castPositive : (0 : Real) < (integerGram.det : Int) := by exact_mod_cast positive
    have cast : realGram.det = (integerGram.det : Int) := by simp only [realGram, Int.cast_det]
    rw [cast]
    exact ne_of_gt castPositive
  have gramIndependent := Matrix.linearIndependent_rows_of_det_ne_zero determinant
  have entries (i j : Fin m) : realGram i j = realVector (basis i) ⬝ᵥ realVector (basis j) := by
    simp only [realGram, integerGram, gram, Matrix.map_apply, Int.cast_sum, Int.cast_mul, realVector, dotProduct]
    apply Finset.sum_congr rfl
    intro column _
    have self (row : Fin m) : row.castLE (le_refl m) = row := Fin.ext rfl
    simp only [self]
  apply Fintype.linearIndependent_iff.mpr
  intro weights vanishes index
  have gramZero : (∑ i, weights i • realGram i) = 0 := by
    funext j
    have tested := congrArg (fun vector : Fin n → Real => vector ⬝ᵥ realVector (basis j)) vanishes
    simp only [sum_dotProduct, smul_dotProduct, smul_eq_mul, zero_dotProduct] at tested
    simpa only [Finset.sum_apply, Pi.smul_apply, smul_eq_mul, entries, Pi.zero_apply] using tested
  exact (Fintype.linearIndependent_iff.mp gramIndependent) weights gramZero index

theorem real_to_rational_independent {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Real (fun row => realVector (basis row))) :
    LinearIndependent Rat (fun row => rationalize (basis row)) := by
  apply Fintype.linearIndependent_iff.mpr
  intro weights vanishes index
  have realZero : (∑ i, (weights i : Real) • realVector (basis i)) = 0 := by
    funext column
    have coordinate := congrFun vanishes column
    simp only [Finset.sum_apply, Pi.smul_apply, smul_eq_mul, rationalize, Pi.zero_apply] at coordinate
    simp only [Finset.sum_apply, Pi.smul_apply, smul_eq_mul, realVector, Pi.zero_apply]
    exact_mod_cast coordinate
  have zero := (Fintype.linearIndependent_iff.mp independent) _ realZero index
  exact_mod_cast zero

theorem independence_iff {m n : Nat} (basis : Fin m → Fin n → Int) :
    LinearIndependent Rat (fun row => rationalize (basis row)) ↔ LinearIndependent Real (fun row => realVector (basis row)) :=
  ⟨rational_to_real_independent basis, real_to_rational_independent basis⟩

theorem squared_length_real {n : Nat} (vector : Fin n → Int) : (lengthSquared vector : Real) = realSquared vector := by
  have nonnegative : (0 : Int) ≤ ∑ column, vector column * vector column := Finset.sum_nonneg (fun _ _ => mul_self_nonneg _)
  have integer : (((∑ column, vector column * vector column : Int).toNat : Nat) : Int) =
      ∑ column, vector column * vector column := Int.toNat_of_nonneg nonnegative
  have cast := congrArg (fun value : Int => (value : Real)) integer
  simpa only [lengthSquared, realSquared, Int.cast_natCast, Int.cast_sum, Int.cast_mul] using cast

theorem admissible_iff_real {m n count radius : Nat} (basis : Fin m → Fin n → Int) :
    Admissible basis count radius ↔ RealAdmissible basis count (radius : Real) := by
  constructor
  · rintro ⟨vectors, members, independent, bounds⟩
    refine ⟨by positivity, vectors, members, rational_to_real_independent vectors independent, ?_⟩
    intro i
    rw [← squared_length_real]
    exact_mod_cast bounds i
  · rintro ⟨_, vectors, members, independent, bounds⟩
    refine ⟨vectors, members, real_to_rational_independent vectors independent, ?_⟩
    intro i
    have bound := bounds i
    rw [← squared_length_real] at bound
    exact_mod_cast bound

theorem minimum_real_characterization {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (count : Nat) (bounded : count ≤ m) :
    RealAdmissible basis count (minimum basis independent count bounded : Real) ∧
      ∀ radius : Real, RealAdmissible basis count radius → (minimum basis independent count bounded : Real) ≤ radius := by
  refine ⟨(admissible_iff_real basis).mp (minimum_admissible basis independent count bounded), ?_⟩
  rintro radius ⟨nonnegative, vectors, members, realIndependent, lengths⟩
  have natural : Admissible basis count ⌊radius⌋₊ := by
    refine ⟨vectors, members, real_to_rational_independent vectors realIndependent, ?_⟩
    intro i
    apply Nat.le_floor
    rw [squared_length_real]
    exact lengths i
  have naturalBound := minimum_le_radius basis independent count ⌊radius⌋₊ bounded natural
  have castBound : (minimum basis independent count bounded : Real) ≤ (⌊radius⌋₊ : Real) := by exact_mod_cast naturalBound
  exact le_trans castBound (Nat.floor_le nonnegative)

theorem source_real_successive_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (row : Fin m) :
    realSquared ((LllCompleteReduction62.reduceIndependent basis independent).state.basis row) ≤
      (50 / 37 : Real) ^ (m - 1) * (minimum basis independent (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Real) := by
  have rational := LllCompleteQuality62.source_successive_quality basis independent row
  rw [← length_squared_cast] at rational
  unfold LllQualityNorms62.alpha at rational
  rw [← squared_length_real]
  have realBound := (Rat.cast_le (K := Real)).mpr rational
  simpa only [Rat.cast_natCast, Rat.cast_mul, Rat.cast_pow, Rat.cast_div, Rat.cast_ofNat] using realBound

theorem source_real_first_quality {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (first : Fin m) (zero : first.val = 0) (vector : Fin n → Int) (member : vector ∈ lattice basis) (nonzero : vector ≠ 0) :
    realSquared ((LllCompleteReduction62.reduceIndependent basis independent).state.basis first) ≤
      (50 / 37 : Real) ^ (m - 1) * realSquared vector := by
  have rational := LllCompleteQuality62.source_first_quality basis independent first zero vector member nonzero
  rw [← length_squared_cast, ← length_squared_cast] at rational
  unfold LllQualityNorms62.alpha at rational
  rw [← squared_length_real, ← squared_length_real]
  have realBound := (Rat.cast_le (K := Real)).mpr rational
  simpa only [Rat.cast_natCast, Rat.cast_mul, Rat.cast_pow, Rat.cast_div, Rat.cast_ofNat] using realBound

end Cryptopals.LllEuclideanMinima62
