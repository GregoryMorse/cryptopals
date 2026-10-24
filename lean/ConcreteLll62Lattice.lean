import LllArrayLattice62
import ConcreteLll62Result

set_option autoImplicit false

/-! Apply literal array/lattice refinement to the already-certified finite
integer-row receipt. This does not assume a general short-vector exposure law. -/
namespace Cryptopals.ConcreteLll62Lattice

open LllArrayLattice62 ConcreteLll62SourceBridge ConcreteLll62TraceGroup15

theorem host_basis_well_formed : WellFormed 22 22 hostBasis := by
  have height : hostBasis.size = 22 := by simp only [hostBasis, Array.size_ofFn]
  refine ⟨height, ?_⟩
  intro row inside
  rw [getElem!_pos hostBasis row (by rw [height]; exact inside)]
  simp only [hostBasis, Array.getElem_ofFn, Array.size_ofFn]

theorem receipt_steps_valid : ∀ step ∈ allSteps, LllRowReplay62.validStep 22 step = true :=
  List.all_eq_true.mp ConcreteLll62Result.receipt_operations_valid

theorem receipt_dimensions_preserved : WellFormed 22 22 (LllRowReplay62.replay hostBasis allSteps) :=
  source_replay_well_formed 22 22 hostBasis allSteps host_basis_well_formed receipt_steps_valid

theorem receipt_lattice_preserved :
    IntegerLatticeRowOperations.lattice (vectors 22 22 (LllRowReplay62.replay hostBasis allSteps)) =
      IntegerLatticeRowOperations.lattice (vectors 22 22 hostBasis) :=
  source_replay_preserves_lattice 22 22 hostBasis allSteps host_basis_well_formed receipt_steps_valid

theorem certified_row_in_original_lattice :
    (fun column : Fin 22 => ConcreteLll62Result.witnessRow[column.val]!) ∈
      IntegerLatticeRowOperations.lattice (vectors 22 22 hostBasis) := by
  have member : vectors 22 22 (LllRowReplay62.replay hostBasis allSteps) (1 : Fin 22) ∈
      IntegerLatticeRowOperations.lattice (vectors 22 22 (LllRowReplay62.replay hostBasis allSteps)) :=
    Submodule.subset_span ⟨(1 : Fin 22), rfl⟩
  rw [receipt_lattice_preserved] at member
  change (fun column : Fin 22 => ((LllRowReplay62.replay hostBasis allSteps)[1]!)[column.val]!) ∈ _ at member
  rw [ConcreteLll62Result.host_basis_replay_witness_row] at member
  exact member

end Cryptopals.ConcreteLll62Lattice
