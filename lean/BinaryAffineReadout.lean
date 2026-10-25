import PackedAffineController

set_option autoImplicit false

/-! Read the actual pivot RHS values, reject precisely the contradictory
constant equations, and characterize the entire affine solution set. -/
namespace Cryptopals.BinaryAffineReadout

open Cryptopals.GCM64RrefNullspace
open Cryptopals.BinaryColumnController
open Cryptopals.BinaryColumnInvariant
open Cryptopals.BinaryAffineSemantics

def pivot {rows columns : Nat} (state : State rows (columns + 1)) (valid : Prefix state columns) :
    Fin state.rank → Fin columns :=
  fun index => ⟨(state.pivots.get index).val, valid.below _ (List.get_mem _ _)⟩

def activeIndex {rows columns : Nat} (state : State rows (columns + 1)) (valid : Prefix state columns) :
    Fin state.rank → Fin rows := Fin.castLE valid.rankBound

def particular {rows columns : Nat} (state : State rows (columns + 1)) (valid : Prefix state columns) :
    Fin columns → ZMod 2 :=
  ∑ index : Fin state.rank, rhs state.matrix (activeIndex state valid index) •
    Pi.single (pivot state valid index) 1

theorem pivot_minor {rows columns : Nat} (state : State rows (columns + 1)) (valid : Prefix state columns)
    (row : Fin rows) (index : Fin state.rank) :
    coefficients state.matrix row (pivot state valid index) = if row.val = index.val then 1 else 0 := by
  have same : (pivot state valid index).castSucc = state.pivots.get index := Fin.ext rfl
  change state.matrix row (pivot state valid index).castSucc = _
  rw [same]
  exact valid.minor index.val index.isLt row

theorem pivot_injective {rows columns : Nat} (state : State rows (columns + 1)) (valid : Prefix state columns) :
    Function.Injective (pivot state valid) := by
  intro left right same
  have values := congrArg (fun column : Fin columns => column.val) same
  have entries : state.pivots.get left = state.pivots.get right := Fin.ext values
  have distinct : state.pivots.Nodup := by
    change List.Pairwise (fun left right => left ≠ right) _
    exact valid.ordered.imp (fun {left right} before equal =>
      (Nat.ne_of_lt before) (congrArg Fin.val equal))
  exact distinct.injective_get entries

theorem particular_dot {rows columns : Nat} (state : State rows (columns + 1)) (valid : Prefix state columns)
    (row : Fin rows) :
    dot (coefficients state.matrix row) (particular state valid) =
      if row.val < state.rank then rhs state.matrix row else 0 := by
  change (rowMap (coefficients state.matrix)) (particular state valid) row = _
  simp only [particular, map_sum, map_smul, Finset.sum_apply, Pi.smul_apply, smul_eq_mul]
  have unit (index : Fin state.rank) :
      rowMap (coefficients state.matrix) (Pi.single (pivot state valid index) 1) row =
        if row.val = index.val then 1 else 0 := by
    change dot _ _ = _
    simp only [dot, Pi.single_apply, mul_ite, mul_one, mul_zero, Finset.sum_ite_eq', Finset.mem_univ,
      ite_true]
    exact pivot_minor state valid row index
  simp only [unit]
  by_cases active : row.val < state.rank
  · rw [ite_eq_left active]
    let chosen : Fin state.rank := ⟨row.val, active⟩
    rw [Finset.sum_eq_single chosen]
    · have same : activeIndex state valid chosen = row := Fin.ext rfl
      simp only [chosen, ite_true, mul_one, same]
    · intro index _ different
      have unequal : row.val ≠ index.val := by
        intro equal
        exact different (Fin.ext equal.symm)
      simp only [unequal, ite_false, mul_zero]
    · simp
  · rw [ite_eq_right active]
    apply Finset.sum_eq_zero
    intro index _
    have unequal : row.val ≠ index.val := by have := index.isLt; omega
    simp only [unequal, ite_false, mul_zero]

def Consistent {rows columns : Nat} (state : State rows (columns + 1)) : Prop :=
  ∀ row : Fin rows, state.rank ≤ row.val → rhs state.matrix row = 0

theorem particular_solves {rows columns : Nat} (state : State rows (columns + 1))
    (valid : Prefix state columns) (consistent : Consistent state) :
    Solves state.matrix (particular state valid) := by
  apply funext
  intro row
  change dot (coefficients state.matrix row) (particular state valid) = rhs state.matrix row
  rw [particular_dot]
  by_cases active : row.val < state.rank
  · rw [ite_eq_left active]
  · rw [ite_eq_right active, consistent row (by omega)]

theorem solution_implies_consistent {rows columns : Nat} (state : State rows (columns + 1))
    (valid : Prefix state columns) (vector : Fin columns → ZMod 2) (solves : Solves state.matrix vector) :
    Consistent state := by
  intro row after
  have coefficientZero : coefficients state.matrix row = 0 := by
    funext column
    exact valid.tail row after column.castSucc column.isLt
  have atRow := congrFun solves row
  change dot (coefficients state.matrix row) vector = rhs state.matrix row at atRow
  rw [coefficientZero] at atRow
  simpa only [dot, Pi.zero_apply, zero_mul, Finset.sum_const_zero] using atRow.symm

theorem consistent_iff_solvable {rows columns : Nat} (state : State rows (columns + 1))
    (valid : Prefix state columns) : Consistent state ↔ ∃ vector, Solves state.matrix vector :=
  ⟨fun consistent => ⟨particular state valid, particular_solves state valid consistent⟩,
    fun ⟨vector, solves⟩ => solution_implies_consistent state valid vector solves⟩

theorem inconsistent_iff_no_solution {rows columns : Nat} (state : State rows (columns + 1))
    (valid : Prefix state columns) : ¬Consistent state ↔ ¬∃ vector, Solves state.matrix vector :=
  not_congr (consistent_iff_solvable state valid)

theorem zero_coefficients_iff_tail {rows columns : Nat} (state : State rows (columns + 1))
    (valid : Prefix state columns) (row : Fin rows) :
    coefficients state.matrix row = 0 ↔ state.rank ≤ row.val := by
  constructor
  · intro zero
    by_contra active
    have inside : row.val < state.rank := by omega
    have unit := pivot_minor state valid row ⟨row.val, inside⟩
    rw [zero] at unit
    simp at unit
  · intro after
    funext column
    exact valid.tail row after column.castSucc column.isLt

theorem affine_coset {rows columns : Nat} (matrix : Fin rows → Fin (columns + 1) → ZMod 2)
    (particular : Fin columns → ZMod 2) (solves : Solves matrix particular)
    (vector : Fin columns → ZMod 2) :
    Solves matrix vector ↔ vector - particular ∈ LinearMap.ker (rowMap (coefficients matrix)) := by
  change rowMap (coefficients matrix) vector = rhs matrix ↔
    rowMap (coefficients matrix) (vector - particular) = 0
  rw [map_sub, show rowMap (coefficients matrix) particular = rhs matrix from solves, sub_eq_zero]

theorem complete_solution_set {rows columns : Nat} (state : State rows (columns + 1))
    (valid : Prefix state columns) (consistent : Consistent state) (vector : Fin columns → ZMod 2) :
    Solves state.matrix vector ↔
      ∃ homogeneous ∈ LinearMap.ker (rowMap (coefficients state.matrix)),
        vector = particular state valid + homogeneous := by
  rw [affine_coset state.matrix _ (particular_solves state valid consistent)]
  constructor
  · intro member
    exact ⟨vector - particular state valid, member, by abel⟩
  · rintro ⟨homogeneous, member, rfl⟩
    simpa only [add_sub_cancel_left] using member

end Cryptopals.BinaryAffineReadout
