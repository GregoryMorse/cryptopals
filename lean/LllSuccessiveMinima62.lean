import LllIndependentCompetitors62

set_option autoImplicit false

/-! Actual squared successive minima for an integer lattice. Finite
independent basis prefixes supply admissible radii; well-ordering gives
attained minima, which depend only on the lattice and are positive at
positive rank. The LLL row bound is then stated against these minima. -/
namespace Cryptopals.LllSuccessiveMinima62

open LllReductionState62 LllGramSchmidtUpdates62 LllReducedPrefix62 LllIntegerCoordinates62
open LllIndependentCompetitors62 LllQualityNorms62 IntegerLatticeRowOperations
open scoped BigOperators Matrix

def lengthSquared {n : Nat} (vector : Fin n → Int) : Nat := (∑ column, vector column * vector column : Int).toNat

def Admissible {m n : Nat} (basis : Fin m → Fin n → Int) (count radius : Nat) : Prop :=
  ∃ vectors : Fin count → Fin n → Int,
    (∀ i, vectors i ∈ lattice basis) ∧ LinearIndependent Rat (fun i => rationalize (vectors i)) ∧
      ∀ i, lengthSquared (vectors i) ≤ radius

theorem length_squared_cast {n : Nat} (vector : Fin n → Int) :
    (lengthSquared vector : Rat) = norm (rationalize vector) := by
  have positive : (0 : Int) ≤ ∑ column, vector column * vector column := Finset.sum_nonneg (fun column _ => mul_self_nonneg _)
  have integer : (((∑ column, vector column * vector column : Int).toNat : Nat) : Int) =
      ∑ column, vector column * vector column := Int.toNat_of_nonneg positive
  have cast := congrArg (fun value : Int => (value : Rat)) integer
  simpa only [lengthSquared, Int.cast_natCast, Int.cast_sum, Int.cast_mul, norm, dotProduct, rationalize] using cast

theorem prefix_admissible {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (bounded : count ≤ m) :
    Admissible basis count (∑ i : Fin count, lengthSquared (basis (i.castLE bounded))) := by
  refine ⟨fun i => basis (i.castLE bounded), ?_, ?_, ?_⟩
  · intro i
    exact Submodule.subset_span ⟨i.castLE bounded, rfl⟩
  · exact independent.comp (fun i : Fin count => i.castLE bounded) (by
      intro i j equal
      exact Fin.ext (congrArg (fun row : Fin m => row.val) equal))
  · intro i
    exact Finset.single_le_sum (fun j _ => Nat.zero_le (lengthSquared (basis (j.castLE bounded)))) (Finset.mem_univ i)

theorem admissible_radius_exists {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (bounded : count ≤ m) :
    ∃ radius, Admissible basis count radius := ⟨_, prefix_admissible basis independent bounded⟩

noncomputable def minimum {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (count : Nat) (bounded : count ≤ m) : Nat := by
  classical
  exact Nat.find (admissible_radius_exists basis independent bounded)

theorem minimum_admissible {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (count : Nat) (bounded : count ≤ m) :
    Admissible basis count (minimum basis independent count bounded) := by
  classical
  exact Nat.find_spec (admissible_radius_exists basis independent bounded)

theorem minimum_le_radius {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (count radius : Nat) (bounded : count ≤ m)
    (admissible : Admissible basis count radius) : minimum basis independent count bounded ≤ radius := by
  classical
  exact Nat.find_min' (admissible_radius_exists basis independent bounded) admissible

theorem admissible_restrict {m n first second radius : Nat} (basis : Fin m → Fin n → Int)
    (order : first ≤ second) (admissible : Admissible basis second radius) : Admissible basis first radius := by
  obtain ⟨vectors, members, independent, bounds⟩ := admissible
  refine ⟨fun i => vectors (i.castLE order), fun i => members _, ?_, fun i => bounds _⟩
  exact independent.comp (fun i : Fin first => i.castLE order) (by
    intro i j same
    exact Fin.ext (congrArg (fun row : Fin second => row.val) same))

theorem minimum_mono {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (first second : Nat)
    (order : first ≤ second) (bounded : second ≤ m) :
    minimum basis independent first (le_trans order bounded) ≤ minimum basis independent second bounded := by
  exact minimum_le_radius basis independent first _ (le_trans order bounded)
    (admissible_restrict basis order (minimum_admissible basis independent second bounded))

theorem minimum_zero {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    minimum basis independent 0 (Nat.zero_le m) = 0 := by
  have bound := minimum_le_radius basis independent 0 _ (Nat.zero_le m) (prefix_admissible basis independent (Nat.zero_le m))
  simpa only [Fin.sum_univ_zero, Nat.le_zero] using bound

theorem minimum_positive {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (count : Nat) (bounded : count ≤ m) (positive : 0 < count) :
    0 < minimum basis independent count bounded := by
  obtain ⟨vectors, _, vectorIndependent, lengths⟩ := minimum_admissible basis independent count bounded
  let first : Fin count := ⟨0, positive⟩
  have vectorPositive := (norm_positive_iff (rationalize (vectors first))).mpr (vectorIndependent.ne_zero first)
  have lengthBound : (lengthSquared (vectors first) : Rat) ≤ (minimum basis independent count bounded : Nat) := by
    exact_mod_cast lengths first
  rw [length_squared_cast] at lengthBound
  have castPositive : (0 : Rat) < (minimum basis independent count bounded : Nat) := lt_of_lt_of_le vectorPositive lengthBound
  exact_mod_cast castPositive

theorem admissible_lattice_congr {m firstRows n count radius : Nat} (first : Fin m → Fin n → Int)
    (second : Fin firstRows → Fin n → Int) (same : lattice first = lattice second) :
    Admissible first count radius ↔ Admissible second count radius := by
  unfold Admissible
  rw [same]

theorem minimum_lattice_congr {m firstRows n : Nat} (first : Fin m → Fin n → Int) (second : Fin firstRows → Fin n → Int)
    (firstIndependent : LinearIndependent Rat (fun i => rationalize (first i)))
    (secondIndependent : LinearIndependent Rat (fun i => rationalize (second i)))
    (same : lattice first = lattice second) (count : Nat) (firstBound : count ≤ m) (secondBound : count ≤ firstRows) :
    minimum first firstIndependent count firstBound = minimum second secondIndependent count secondBound := by
  apply Nat.le_antisymm
  · exact minimum_le_radius first firstIndependent count _ firstBound
      ((admissible_lattice_congr first second same).mpr (minimum_admissible second secondIndependent count secondBound))
  · exact minimum_le_radius second secondIndependent count _ secondBound
      ((admissible_lattice_congr first second same).mp (minimum_admissible first firstIndependent count firstBound))

theorem successive_minimum_quality {m n : Nat} (state : State m n) (valid : Valid state) (reduced : IsReduced state) (row : Fin m) :
    norm (rationalize (state.basis row)) ≤ alpha ^ (m - 1) *
      (minimum state.basis (rational_basis_independent state valid) (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat) := by
  obtain ⟨vectors, members, independent, bounds⟩ := minimum_admissible state.basis (rational_basis_independent state valid)
    (row.val + 1) (Nat.succ_le_of_lt row.isLt)
  apply independent_radius_quality state valid reduced row vectors members independent
  intro i
  have cast : (lengthSquared (vectors i) : Rat) ≤
      (minimum state.basis (rational_basis_independent state valid) (row.val + 1) (Nat.succ_le_of_lt row.isLt) : Rat) := by
    exact_mod_cast bounds i
  rwa [length_squared_cast] at cast

end Cryptopals.LllSuccessiveMinima62
