import PackedPivotRefinement
import BinaryColumnRank

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The integer column controller computes the same rows and ordered pivots
as the proved binary controller. The relation ignores proof-only traces. -/
namespace Cryptopals.PackedColumnController

open Cryptopals.PackedPivotRefinement
open Cryptopals.GCM64RrefNullspace
open Cryptopals.BinaryColumnInvariant
open Cryptopals.BinaryColumnRank

structure PackedState (rows width : Nat) where
  matrix : Fin rows → Nat
  pivots : List (Fin width)

def PackedState.rank {rows width : Nat} (state : PackedState rows width) : Nat := state.pivots.length

def view {rows width : Nat} (state : PackedState rows width) :
    Cryptopals.BinaryColumnController.State rows width :=
  ⟨unpackMatrix width state.matrix, state.pivots, []⟩

structure Refines {rows width : Nat} (packed : PackedState rows width)
    (binary : Cryptopals.BinaryColumnController.State rows width) : Prop where
  matrix : unpackMatrix width packed.matrix = binary.matrix
  pivots : packed.pivots = binary.pivots

def packedStep {rows width : Nat} (state : PackedState rows width) (column : Fin width) :
    PackedState rows width :=
  if room : state.rank < rows then
    match packedFind state.matrix column state.rank (List.finRange rows) with
    | none => state
    | some _ => ⟨packedStage state.matrix ⟨state.rank, room⟩ column, state.pivots ++ [column]⟩
  else state

def packedRun {rows width : Nat} (state : PackedState rows width) (next : Nat) : Nat → PackedState rows width
  | 0 => state
  | fuel + 1 =>
      if inside : next < width then
        if state.rank < rows then packedRun (packedStep state ⟨next, inside⟩) (next + 1) fuel
        else state
      else state

def packedReduce {rows width : Nat} (matrix : Fin rows → Nat) (pivotable : Nat) : PackedState rows width :=
  packedRun ⟨matrix, []⟩ 0 pivotable

theorem refines_rank {rows width : Nat} (packed : PackedState rows width)
    (binary : Cryptopals.BinaryColumnController.State rows width) (same : Refines packed binary) :
    packed.rank = binary.rank := congrArg List.length same.pivots

theorem step_refines {rows width : Nat} (packed : PackedState rows width)
    (binary : Cryptopals.BinaryColumnController.State rows width) (column : Fin width)
    (same : Refines packed binary) :
    Refines (packedStep packed column) (Cryptopals.BinaryColumnController.step binary column) := by
  rcases packed with ⟨matrix, pivots⟩
  rcases binary with ⟨binaryMatrix, binaryPivots, operations⟩
  rcases same with ⟨matrixEq, pivotsEq⟩
  dsimp only at matrixEq pivotsEq
  subst binaryMatrix
  subst binaryPivots
  by_cases room : pivots.length < rows
  · have packedRoom : (⟨matrix, pivots⟩ : PackedState rows width).rank < rows := room
    have binaryRoom :
        (⟨unpackMatrix width matrix, pivots, operations⟩ :
          Cryptopals.BinaryColumnController.State rows width).rank < rows := room
    rw [packedStep, dite_eq_left packedRoom,
      Cryptopals.BinaryColumnController.step, dite_eq_left binaryRoom]
    rw [packed_find_refines]
    dsimp only [PackedState.rank, Cryptopals.BinaryColumnController.State.rank]
    change Refines
      (match Cryptopals.BinaryPivotSearch.first (unpackMatrix width matrix) column pivots.length with
        | none => ⟨matrix, pivots⟩
        | some _ => ⟨packedStage matrix ⟨pivots.length, room⟩ column, pivots ++ [column]⟩)
      _
    cases result : Cryptopals.BinaryPivotSearch.first (unpackMatrix width matrix) column pivots.length with
    | none => exact ⟨rfl, rfl⟩
    | some selected => exact ⟨packed_stage_refines matrix _ column, rfl⟩
  · have packedFull : ¬(⟨matrix, pivots⟩ : PackedState rows width).rank < rows := room
    have binaryFull :
        ¬(⟨unpackMatrix width matrix, pivots, operations⟩ :
          Cryptopals.BinaryColumnController.State rows width).rank < rows := room
    rw [packedStep, dite_eq_right packedFull,
      Cryptopals.BinaryColumnController.step, dite_eq_right binaryFull]
    exact ⟨rfl, rfl⟩

theorem run_refines {rows width : Nat} (packed : PackedState rows width)
    (binary : Cryptopals.BinaryColumnController.State rows width) (next fuel : Nat)
    (same : Refines packed binary) :
    Refines (packedRun packed next fuel) (Cryptopals.BinaryColumnController.run binary next fuel) := by
  induction fuel generalizing packed binary next with
  | zero => exact same
  | succ fuel ih =>
      rw [packedRun, Cryptopals.BinaryColumnController.run]
      by_cases inside : next < width
      · rw [dite_eq_left inside, dite_eq_left inside]
        have ranks := refines_rank packed binary same
        by_cases room : packed.rank < rows
        · rw [ite_eq_left room, ite_eq_left (by omega)]
          exact ih _ _ _ (step_refines packed binary _ same)
        · rw [ite_eq_right room, ite_eq_right (by omega)]
          exact same
      · rw [dite_eq_right inside, dite_eq_right inside]
        exact same

theorem reduce_refines {rows width : Nat} (matrix : Fin rows → Nat) (pivotable : Nat) :
    Refines (packedReduce (width := width) matrix pivotable)
      (Cryptopals.BinaryColumnController.reduce (unpackMatrix width matrix) pivotable) :=
  run_refines ⟨matrix, []⟩ (Cryptopals.BinaryColumnController.initial (unpackMatrix width matrix))
    0 pivotable ⟨rfl, rfl⟩

theorem step_bounded {rows width : Nat} (state : PackedState rows width) (column : Fin width)
    (bounded : ∀ row, state.matrix row < 2 ^ width) :
    ∀ row, (packedStep state column).matrix row < 2 ^ width := by
  unfold packedStep
  split
  · split
    · exact bounded
    · exact packed_stage_bounded state.matrix _ column bounded
  · exact bounded

theorem run_bounded {rows width : Nat} (state : PackedState rows width) (next fuel : Nat)
    (bounded : ∀ row, state.matrix row < 2 ^ width) :
    ∀ row, (packedRun state next fuel).matrix row < 2 ^ width := by
  induction fuel generalizing state next with
  | zero => exact bounded
  | succ fuel ih =>
      rw [packedRun]
      split
      · split
        · exact ih _ _ (step_bounded state _ bounded)
        · exact bounded
      · exact bounded

theorem reduce_bounded {rows width : Nat} (matrix : Fin rows → Nat) (pivotable : Nat)
    (bounded : ∀ row, matrix row < 2 ^ width) :
    ∀ row, (packedReduce (width := width) matrix pivotable).matrix row < 2 ^ width :=
  run_bounded ⟨matrix, []⟩ 0 pivotable bounded

theorem prefix_transfer {rows width : Nat} (packed : PackedState rows width)
    (binary : Cryptopals.BinaryColumnController.State rows width) (visited : Nat)
    (same : Refines packed binary) (valid : Prefix binary visited) : Prefix (view packed) visited := by
  rcases packed with ⟨matrix, pivots⟩
  rcases binary with ⟨binaryMatrix, binaryPivots, operations⟩
  rcases same with ⟨matrixEq, pivotsEq⟩
  dsimp only at matrixEq pivotsEq
  subst binaryMatrix
  subst binaryPivots
  exact ⟨valid.rankBound, valid.ordered, valid.below, valid.minor, valid.leading, valid.tail⟩

theorem reduce_prefix {rows width : Nat} (matrix : Fin rows → Nat)
    (pivotable : Nat) (within : pivotable ≤ width) :
    Prefix (view (packedReduce (width := width) matrix pivotable)) pivotable :=
  prefix_transfer _ _ _ (reduce_refines matrix pivotable)
    (Cryptopals.BinaryColumnInvariant.reduce_prefix (unpackMatrix width matrix) pivotable within)

theorem reduce_rank_exact {rows width : Nat} (matrix : Fin rows → Nat)
    (pivotable : Nat) (within : pivotable ≤ width) :
    Module.finrank (ZMod 2)
      (LinearMap.range (rowMap (selectColumns (unpackMatrix width matrix) (Fin.castLE within)))) =
        (packedReduce (width := width) matrix pivotable).rank := by
  exact (Cryptopals.BinaryColumnRank.reduce_rank_exact (unpackMatrix width matrix) pivotable within).trans
    (refines_rank _ _ (reduce_refines matrix pivotable)).symm

theorem reduce_rank_bounds {rows width : Nat} (matrix : Fin rows → Nat)
    (pivotable : Nat) (within : pivotable ≤ width) :
    (packedReduce (width := width) matrix pivotable).rank ≤ rows ∧
      (packedReduce (width := width) matrix pivotable).rank ≤ pivotable := by
  rw [refines_rank _ _ (reduce_refines matrix pivotable)]
  exact Cryptopals.BinaryColumnRank.reduce_rank_bounds _ pivotable within

theorem reduce_executes {rows width : Nat} (matrix : Fin rows → Nat) (pivotable : Nat) :
    unpackMatrix width (packedReduce (width := width) matrix pivotable).matrix =
      applyOperations (unpackMatrix width matrix)
        (Cryptopals.BinaryColumnController.reduce (unpackMatrix width matrix) pivotable).operations :=
  (reduce_refines matrix pivotable).matrix.trans
    (Cryptopals.BinaryColumnController.reduce_executes (unpackMatrix width matrix) pivotable)

theorem reduce_full_rank {rows width : Nat} (matrix : Fin rows → Nat) :
    Module.finrank (ZMod 2) (LinearMap.range (rowMap (unpackMatrix width matrix))) =
      (packedReduce (width := width) matrix width).rank :=
  reduce_rank_exact matrix width (Nat.le_refl width)

theorem reduce_empty_budget {rows width : Nat} (matrix : Fin rows → Nat) :
    packedReduce (width := width) matrix 0 = ⟨matrix, []⟩ := rfl

theorem reduce_empty_rows (width pivotable : Nat) (matrix : Fin 0 → Nat) :
    packedReduce (width := width) matrix pivotable = ⟨matrix, []⟩ := by
  cases pivotable with
  | zero => rfl
  | succ fuel =>
      unfold packedReduce packedRun
      split
      · simp only [PackedState.rank, List.length_nil, lt_self_iff_false, ite_false]
      · rfl

end Cryptopals.PackedColumnController
