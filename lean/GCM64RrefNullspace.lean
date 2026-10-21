import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Field.ZMod
import Mathlib.LinearAlgebra.LinearIndependent.Defs
import Mathlib.LinearAlgebra.FiniteDimensional.Lemmas

/-! The free-column vectors returned by the Python/C# binary solvers are
    kernel vectors whenever their elimination result has RREF pivot columns.
    This is an algebraic certificate theorem; the literal pivot loop still
    needs a refinement proof. -/
namespace Cryptopals.GCM64RrefNullspace

set_option autoImplicit false
set_option maxRecDepth 10000

def dot {columns : ℕ} (row vector : Fin columns → ZMod 2) : ZMod 2 :=
  ∑ column : Fin columns, row column * vector column

def rowMap {rows columns : ℕ}
    (rref : Fin rows → Fin columns → ZMod 2) :
    (Fin columns → ZMod 2) →ₗ[ZMod 2] (Fin rows → ZMod 2) where
  toFun vector row := dot (rref row) vector
  map_add' left right := by
    funext row
    simp [dot, mul_add, Finset.sum_add_distrib]
  map_smul' scalar vector := by
    funext row
    simp [dot, smul_eq_mul, Finset.mul_sum, mul_left_comm]

theorem rowMap_surjective {rows columns : ℕ}
    (rref : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows → Fin columns)
    (pivotColumns : ∀ i j : Fin rows,
      rref i (pivot j) = if i = j then 1 else 0) :
    Function.Surjective (rowMap rref) := by
  intro target
  let vector : Fin columns → ZMod 2 :=
    ∑ index : Fin rows, target index • Pi.single (pivot index) 1
  refine ⟨vector, ?_⟩
  funext row
  change dot (rref row) vector = target row
  change (rowMap rref) vector row = target row
  simp only [vector, map_sum, map_smul, Finset.sum_apply,
    Pi.smul_apply, smul_eq_mul]
  have basisDot (index : Fin rows) :
      dot (rref row) (Pi.single (pivot index) 1) =
        if row = index then 1 else 0 := by
    simp [dot, Pi.single_apply, pivotColumns]
  simp [rowMap, basisDot]

theorem rowMap_zero_iff {rows columns : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (vector : Fin columns → ZMod 2) :
    rowMap matrix vector = 0 ↔
      ∀ row : Fin rows, dot (matrix row) vector = 0 := by
  constructor
  · intro zero row
    exact congrFun zero row
  · intro zero
    funext row
    exact zero row

theorem dot_add_rows {columns : ℕ}
    (left right vector : Fin columns → ZMod 2) :
    dot (left + right) vector = dot left vector + dot right vector := by
  simp [dot, Pi.add_apply, add_mul, Finset.sum_add_distrib]

def xorRow {rows columns : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (target pivot : Fin rows) :
    Fin rows → Fin columns → ZMod 2 :=
  fun row => if row = target then matrix target + matrix pivot else matrix row

/-- XORing a distinct pivot row into another row preserves precisely the
    homogeneous solutions, matching the host elimination operation. -/
theorem xorRow_preserves_kernel {rows columns : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (target pivot : Fin rows) (different : target ≠ pivot) :
    LinearMap.ker (rowMap (xorRow matrix target pivot)) =
      LinearMap.ker (rowMap matrix) := by
  ext vector
  change rowMap (xorRow matrix target pivot) vector = 0 ↔
    rowMap matrix vector = 0
  rw [rowMap_zero_iff, rowMap_zero_iff]
  constructor
  · intro changed row
    by_cases selected : row = target
    · subst row
      have pivotZero : dot (matrix pivot) vector = 0 := by
        simpa [xorRow, Ne.symm different] using changed pivot
      have targetZero :
          dot (matrix target) vector + dot (matrix pivot) vector = 0 := by
        simpa [xorRow, dot_add_rows] using changed target
      rw [pivotZero, add_zero] at targetZero
      exact targetZero
    · simpa [xorRow, selected] using changed row
  · intro original row
    by_cases selected : row = target
    · subst row
      simp [xorRow, dot_add_rows, original]
    · simpa [xorRow, selected] using original row

def swapRows {rows columns : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (left right : Fin rows) :
    Fin rows → Fin columns → ZMod 2 :=
  fun row =>
    if row = left then matrix right
    else if row = right then matrix left else matrix row

theorem swapRows_involutive {rows columns : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (left right : Fin rows) :
    swapRows (swapRows matrix left right) left right = matrix := by
  funext row
  by_cases same : left = right
  · subst right
    by_cases atLeft : row = left <;> simp [swapRows, atLeft]
  · by_cases atLeft : row = left
    · subst row
      simp [swapRows, Ne.symm same]
    · by_cases atRight : row = right
      · subst row
        simp [swapRows, Ne.symm same]
      · simp [swapRows, atLeft, atRight]

private theorem swapRows_zero_of_zero {rows columns : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (left right : Fin rows) (vector : Fin columns → ZMod 2)
    (zero : rowMap matrix vector = 0) :
    rowMap (swapRows matrix left right) vector = 0 := by
  rw [rowMap_zero_iff] at zero ⊢
  intro row
  by_cases atLeft : row = left
  · simpa [swapRows, atLeft] using zero right
  · by_cases atRight : row = right
    · have distinct : right ≠ left := by
        intro equal
        exact atLeft (atRight.trans equal)
      simpa [swapRows, atLeft, atRight, distinct] using zero left
    · simpa [swapRows, atLeft, atRight] using zero row

/-- The host's pivot-row swap preserves the homogeneous solution space. -/
theorem swapRows_preserves_kernel {rows columns : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (left right : Fin rows) :
    LinearMap.ker (rowMap (swapRows matrix left right)) =
      LinearMap.ker (rowMap matrix) := by
  ext vector
  change rowMap (swapRows matrix left right) vector = 0 ↔
    rowMap matrix vector = 0
  constructor
  · intro zero
    have restored := swapRows_zero_of_zero
      (swapRows matrix left right) left right vector zero
    rwa [swapRows_involutive] at restored
  · exact swapRows_zero_of_zero matrix left right vector

inductive RowOperation (rows : ℕ) where
  | swap (left right : Fin rows)
  | xor (target pivot : Fin rows) (distinct : target ≠ pivot)

def applyOperation {rows columns : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2) :
    RowOperation rows → Fin rows → Fin columns → ZMod 2
  | .swap left right => swapRows matrix left right
  | .xor target pivot _ => xorRow matrix target pivot

def applyOperations {rows columns : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2) :
    List (RowOperation rows) → Fin rows → Fin columns → ZMod 2
  | [] => matrix
  | operation :: rest =>
      applyOperations (applyOperation matrix operation) rest

/-- Any finite trace of the host's row swaps and pivot XORs preserves the
    exact homogeneous solution space, independently of pivot selection. -/
theorem applyOperations_preserves_kernel {rows columns : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (operations : List (RowOperation rows)) :
    LinearMap.ker (rowMap (applyOperations matrix operations)) =
      LinearMap.ker (rowMap matrix) := by
  induction operations generalizing matrix with
  | nil => rfl
  | cons operation rest ih =>
      change LinearMap.ker
          (rowMap (applyOperations (applyOperation matrix operation) rest)) =
        LinearMap.ker (rowMap matrix)
      calc
        _ = LinearMap.ker (rowMap (applyOperation matrix operation)) :=
          ih _
        _ = LinearMap.ker (rowMap matrix) := by
          cases operation with
          | swap left right => exact swapRows_preserves_kernel matrix left right
          | xor target pivot distinct =>
              exact xorRow_preserves_kernel matrix target pivot distinct

def freeVector {rows columns : ℕ}
    (rref : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows → Fin columns) (free : Fin columns) :
    Fin columns → ZMod 2 :=
  fun column =>
    (if column = free then 1 else 0) +
      ∑ index : Fin rows,
        rref index free * (if column = pivot index then 1 else 0)

/-- The host's free-column extraction rule satisfies every RREF row. -/
theorem freeVector_kernel {rows columns : ℕ}
    (rref : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows → Fin columns) (free : Fin columns)
    (pivotColumns : ∀ i j : Fin rows,
      rref i (pivot j) = if i = j then 1 else 0) :
    ∀ row : Fin rows, dot (rref row) (freeVector rref pivot free) = 0 := by
  intro row
  unfold dot freeVector
  simp only [mul_add, Finset.sum_add_distrib]
  have first :
      (∑ column : Fin columns,
        rref row column * if column = free then 1 else 0) =
        rref row free := by simp
  rw [first]
  have second :
      (∑ column : Fin columns,
        rref row column *
          ∑ index : Fin rows,
            rref index free * if column = pivot index then 1 else 0) =
        rref row free := by
    simp_rw [Finset.mul_sum]
    rw [Finset.sum_comm]
    calc
      (∑ index : Fin rows, ∑ column : Fin columns,
        rref row column *
          (rref index free * if column = pivot index then 1 else 0)) =
          ∑ index : Fin rows,
            rref index free * rref row (pivot index) := by
        apply Finset.sum_congr rfl
        intro index _
        simp_rw [mul_left_comm (rref row _)]
        rw [← Finset.mul_sum]
        simp
      _ = rref row free := by simp [pivotColumns]
  rw [second]
  exact CharTwo.add_self_eq_zero _

/-- Every returned vector has exactly its chosen free bit set among the
    nonpivot columns, matching the host extractor's `1 << free` rule. -/
theorem freeVector_at_nonpivot {rows columns : ℕ}
    (rref : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows → Fin columns)
    (free column : Fin columns)
    (nonpivot : ∀ index : Fin rows, column ≠ pivot index) :
    freeVector rref pivot free column =
      if column = free then 1 else 0 := by
  simp [freeVector, nonpivot]

/-- The extracted free-column vectors are independent whenever the host's
    free-column list is duplicate-free and disjoint from the pivots. -/
theorem freeVectors_independent {rows columns freeCount : ℕ}
    (rref : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows → Fin columns)
    (freeColumns : Fin freeCount → Fin columns)
    (distinct : Function.Injective freeColumns)
    (nonpivot : ∀ free : Fin freeCount, ∀ index : Fin rows,
      freeColumns free ≠ pivot index) :
    LinearIndependent (ZMod 2)
      (fun free => freeVector rref pivot (freeColumns free)) := by
  classical
  rw [linearIndependent_iff']
  intro selected coefficients vanishes free included
  have evaluated := congrFun vanishes (freeColumns free)
  simp only [Finset.sum_apply, Pi.smul_apply, smul_eq_mul,
    Pi.zero_apply] at evaluated
  have coordinate (choice : Fin freeCount) :
      freeVector rref pivot (freeColumns choice) (freeColumns free) =
        if choice = free then 1 else 0 := by
    rw [freeVector_at_nonpivot rref pivot _ _ (nonpivot free)]
    simp only [distinct.eq_iff]
    simp only [eq_comm]
  simp_rw [coordinate] at evaluated
  simpa [included] using evaluated

/-- With one free column per nonpivot dimension, the host-shaped extracted
    vectors form the entire homogeneous solution space of the RREF system. -/
theorem freeVectors_span_kernel {rows columns freeCount : ℕ}
    (rref : Fin rows → Fin columns → ZMod 2)
    (pivot : Fin rows → Fin columns)
    (freeColumns : Fin freeCount → Fin columns)
    (count : rows + freeCount = columns)
    (pivotColumns : ∀ i j : Fin rows,
      rref i (pivot j) = if i = j then 1 else 0)
    (distinct : Function.Injective freeColumns)
    (nonpivot : ∀ free : Fin freeCount, ∀ index : Fin rows,
      freeColumns free ≠ pivot index) :
    Submodule.span (ZMod 2)
        (Set.range (fun free => freeVector rref pivot (freeColumns free))) =
      LinearMap.ker (rowMap rref) := by
  let extracted : Fin freeCount → Fin columns → ZMod 2 :=
    fun free => freeVector rref pivot (freeColumns free)
  have subset : Submodule.span (ZMod 2) (Set.range extracted) ≤
      LinearMap.ker (rowMap rref) := by
    apply Submodule.span_le.mpr
    rintro vector ⟨free, rfl⟩
    change rowMap rref (extracted free) = 0
    funext row
    exact freeVector_kernel rref pivot (freeColumns free) pivotColumns row
  have spanDimension : Module.finrank (ZMod 2)
      (Submodule.span (ZMod 2) (Set.range extracted)) = freeCount := by
    simpa [extracted] using
      (finrank_span_eq_card
        (freeVectors_independent rref pivot freeColumns distinct nonpivot))
  have onto := rowMap_surjective rref pivot pivotColumns
  have rangeTop : LinearMap.range (rowMap rref) = ⊤ :=
    LinearMap.range_eq_top.mpr onto
  have dimensions := (rowMap rref).finrank_range_add_finrank_ker
  rw [rangeTop, finrank_top, Module.finrank_fin_fun] at dimensions
  have kernelDimension : Module.finrank (ZMod 2)
      (LinearMap.ker (rowMap rref)) = freeCount := by
    rw [Module.finrank_fin_fun] at dimensions
    omega
  exact Submodule.eq_of_le_of_finrank_eq subset
    (spanDimension.trans kernelDimension.symm)

/-- A replayed elimination trace plus RREF pivot/free-column data certifies
    the solver's returned vectors as a basis of the *original* system's
    nullspace. The trace may use any valid pivot choices. -/
theorem traced_freeVectors_span_original_kernel
    {rows columns freeCount : ℕ}
    (original : Fin rows → Fin columns → ZMod 2)
    (operations : List (RowOperation rows))
    (pivot : Fin rows → Fin columns)
    (freeColumns : Fin freeCount → Fin columns)
    (count : rows + freeCount = columns)
    (pivotColumns : ∀ i j : Fin rows,
      (applyOperations original operations) i (pivot j) =
        if i = j then 1 else 0)
    (distinct : Function.Injective freeColumns)
    (nonpivot : ∀ free : Fin freeCount, ∀ index : Fin rows,
      freeColumns free ≠ pivot index) :
    Submodule.span (ZMod 2)
      (Set.range (fun free =>
        freeVector (applyOperations original operations)
          pivot (freeColumns free))) =
      LinearMap.ker (rowMap original) := by
  rw [freeVectors_span_kernel (applyOperations original operations)
    pivot freeColumns count pivotColumns distinct nonpivot]
  exact applyOperations_preserves_kernel original operations

/-- A host need not trust a particular elimination trace if it checks the
returned homogeneous vectors directly. Kernel membership, independence, and
the independently measured row rank together certify a complete basis. -/
theorem certified_vectors_span_kernel {rows columns freeCount : ℕ}
    (matrix : Fin rows → Fin columns → ZMod 2)
    (vectors : Fin freeCount → Fin columns → ZMod 2)
    (satisfies : ∀ index, rowMap matrix (vectors index) = 0)
    (independent : LinearIndependent (ZMod 2) vectors)
    (dimension : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap matrix)) + freeCount = columns) :
    Submodule.span (ZMod 2) (Set.range vectors) =
      LinearMap.ker (rowMap matrix) := by
  have subset : Submodule.span (ZMod 2) (Set.range vectors) ≤
      LinearMap.ker (rowMap matrix) := by
    apply Submodule.span_le.mpr
    rintro vector ⟨index, rfl⟩
    exact satisfies index
  have spanDimension : Module.finrank (ZMod 2)
      (Submodule.span (ZMod 2) (Set.range vectors)) = freeCount := by
    simpa using finrank_span_eq_card independent
  have rankNullity := (rowMap matrix).finrank_range_add_finrank_ker
  rw [Module.finrank_fin_fun] at rankNullity
  have kernelDimension : Module.finrank (ZMod 2)
      (LinearMap.ker (rowMap matrix)) = freeCount := by omega
  exact Submodule.eq_of_le_of_finrank_eq subset
    (spanDimension.trans kernelDimension.symm)

/-- In the square Challenge 65 system, independently certified full row rank
and a checked particular solution imply that no second affine tweak exists. -/
theorem certified_square_affine_solution_unique {columns : ℕ}
    (matrix : Fin columns → Fin columns → ZMod 2)
    (target particular : Fin columns → ZMod 2)
    (fullRank : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap matrix)) = columns)
    (solves : rowMap matrix particular = target)
    (other : Fin columns → ZMod 2)
    (otherSolves : rowMap matrix other = target) :
    other = particular := by
  have rankNullity := (rowMap matrix).finrank_range_add_finrank_ker
  rw [fullRank, Module.finrank_fin_fun] at rankNullity
  have zeroKernel : Module.finrank (ZMod 2)
      (LinearMap.ker (rowMap matrix)) = 0 := by omega
  have bottom : LinearMap.ker (rowMap matrix) = ⊥ :=
    Submodule.finrank_eq_zero.mp zeroKernel
  have injective := LinearMap.ker_eq_bot.mp bottom
  exact injective (otherSolves.trans solves.symm)

/-- If all 128 independent homogeneous constraints have been learned, the
actual authentication key is zero and no final oracle probe is needed. -/
theorem full_rank_homogeneous_key_zero
    (matrix : Fin 128 → Fin 128 → ZMod 2)
    (fullRank : Module.finrank (ZMod 2)
      (LinearMap.range (rowMap matrix)) = 128)
    (actual : Fin 128 → ZMod 2)
    (satisfies : rowMap matrix actual = 0) :
    actual = 0 := by
  have dimensions := (rowMap matrix).finrank_range_add_finrank_ker
  rw [fullRank, Module.finrank_fin_fun] at dimensions
  have zeroKernel : Module.finrank (ZMod 2)
      (LinearMap.ker (rowMap matrix)) = 0 := by omega
  have emptyKernel : LinearMap.ker (rowMap matrix) = ⊥ :=
    Submodule.finrank_eq_zero.mp zeroKernel
  have member : actual ∈ LinearMap.ker (rowMap matrix) := satisfies
  rw [emptyKernel] at member
  simpa using member

def augmentedRowMap {rows : Nat}
    (matrix : Fin rows → Fin 128 → ZMod 2)
    (newRow : Fin 128 → ZMod 2) :
    (Fin 128 → ZMod 2) →ₗ[ZMod 2]
      (Fin rows → ZMod 2) × ZMod 2 where
  toFun vector := (rowMap matrix vector, dot newRow vector)
  map_add' left right := by
    apply Prod.ext
    · exact map_add (rowMap matrix) left right
    · simp [dot, mul_add, Finset.sum_add_distrib]
  map_smul' scalar vector := by
    apply Prod.ext
    · exact map_smul (rowMap matrix) scalar vector
    · simp [dot, smul_eq_mul, Finset.mul_sum, mul_left_comm]

/-- One newly observed row that is nonzero on a surviving nullspace
candidate strictly raises the rank of the known key equations. -/
theorem nonzero_candidate_effect_advances_rank {rows : Nat}
    (matrix : Fin rows → Fin 128 → ZMod 2)
    (newRow candidate : Fin 128 → ZMod 2)
    (survives : rowMap matrix candidate = 0)
    (distinguishes : dot newRow candidate ≠ 0) :
    Module.finrank (ZMod 2)
      (LinearMap.range (rowMap matrix)) <
    Module.finrank (ZMod 2)
      (LinearMap.range (augmentedRowMap matrix newRow)) := by
  have containment : LinearMap.ker (augmentedRowMap matrix newRow) ≤
      LinearMap.ker (rowMap matrix) := by
    intro vector inAugmented
    change (rowMap matrix vector, dot newRow vector) = (0, 0) at inAugmented
    have first := congrArg
      (fun pair : (Fin rows → ZMod 2) × ZMod 2 => pair.1) inAugmented
    exact first
  have outside : candidate ∉ LinearMap.ker
      (augmentedRowMap matrix newRow) := by
    intro inAugmented
    change (rowMap matrix candidate, dot newRow candidate) = (0, 0) at inAugmented
    have second := congrArg
      (fun pair : (Fin rows → ZMod 2) × ZMod 2 => pair.2) inAugmented
    exact distinguishes second
  have proper : LinearMap.ker (augmentedRowMap matrix newRow) <
      LinearMap.ker (rowMap matrix) := by
    apply lt_of_le_of_ne containment
    intro equal
    exact outside (equal.symm ▸ survives)
  have kernelDrop := Submodule.finrank_lt_finrank_of_lt proper
  have oldDimensions := (rowMap matrix).finrank_range_add_finrank_ker
  have newDimensions :=
    (augmentedRowMap matrix newRow).finrank_range_add_finrank_ker
  rw [Module.finrank_fin_fun] at oldDimensions newDimensions
  omega

/-- A successful authentication query adds a zero equation on the actual
key. If it distinguishes a surviving candidate, the actual key remains in
the new nullspace while the known equation rank strictly increases. -/
theorem accepted_constraint_preserves_key_and_advances_rank {rows : Nat}
    (matrix : Fin rows → Fin 128 → ZMod 2)
    (newRow actual candidate : Fin 128 → ZMod 2)
    (actualSurvives : rowMap matrix actual = 0)
    (accepted : dot newRow actual = 0)
    (candidateSurvives : rowMap matrix candidate = 0)
    (distinguishes : dot newRow candidate ≠ 0) :
    actual ∈ LinearMap.ker (augmentedRowMap matrix newRow) ∧
    Module.finrank (ZMod 2) (LinearMap.range (rowMap matrix)) <
      Module.finrank (ZMod 2)
        (LinearMap.range (augmentedRowMap matrix newRow)) := by
  constructor
  · change (rowMap matrix actual, dot newRow actual) = (0, 0)
    exact Prod.ext actualSurvives accepted
  · exact nonzero_candidate_effect_advances_rank matrix newRow candidate
      candidateSurvives distinguishes

end Cryptopals.GCM64RrefNullspace
