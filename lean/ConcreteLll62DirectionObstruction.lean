import LllTraceArrayBridge62
import ConcreteLll62Quality
import ConcreteLll62Lattice
import Mathlib.Tactic.FinCases

set_option autoImplicit false

/-! The fixed lattice already contains a shorter vector outside the
specified witness's direction. Even the meaningful first-vector direction
gap cannot certify this particular row-one witness. This is an exact
geometric obstruction, not a random-data or implementation claim. -/
namespace Cryptopals.ConcreteLll62DirectionObstruction

open LllReductionState62 LllGramSchmidtUpdates62 LllPrimitiveExposure62 LllQualityNorms62
open ConcreteLll62ReductionState ConcreteBiasedECDSA62 IntegerLatticeRowOperations

def target : Fin 22 → Int := fun column => ConcreteLll62Result.witnessRow[column.val]!

def short : Fin 22 → Int := fun column => (ConcreteLll62TraceStage154.expected[0]!)[column.val]!

theorem short_form : short = fun column => if column.val = 20 then -q else 0 := by
  funext column
  fin_cases column <;> rfl

theorem target_last : target (21 : Fin 22) = q := rfl

theorem host_array : LllTraceArrayBridge62.array basis = ConcreteLll62SourceBridge.hostBasis := rfl

theorem short_in_lattice : short ∈ lattice basis := by
  have member : LllArrayLattice62.vectors 22 22
      (LllRowReplay62.replay ConcreteLll62SourceBridge.hostBasis ConcreteLll62TraceGroup15.allSteps) (0 : Fin 22) ∈
      lattice (LllArrayLattice62.vectors 22 22
        (LllRowReplay62.replay ConcreteLll62SourceBridge.hostBasis ConcreteLll62TraceGroup15.allSteps)) :=
    Submodule.subset_span ⟨(0 : Fin 22), rfl⟩
  rw [ConcreteLll62Lattice.receipt_lattice_preserved] at member
  have finalRows : LllRowReplay62.replay ConcreteLll62SourceBridge.hostBasis ConcreteLll62TraceGroup15.allSteps =
      ConcreteLll62TraceStage154.expected := by
    rw [← ConcreteLll62SourceBridge.receipt_input_eq_host_basis]
    exact ConcreteLll62TraceGroup15.correct
  rw [finalRows, ← host_array, LllTraceArrayBridge62.array_vectors] at member
  exact member

theorem short_squared : norm (rationalize short) = (q : Rat) ^ 2 := by decide +kernel

theorem target_squared_lower : (q : Rat) ^ 2 ≤ norm (rationalize target) := by
  have component := Finset.single_le_sum (fun column (_ : column ∈ Finset.univ) =>
    mul_self_nonneg (target column : Rat)) (Finset.mem_univ (21 : Fin 22))
  simpa only [target_last, pow_two, norm, rationalize, dotProduct] using component

theorem outside_target_direction : ¬∃ multiple : Int, short = multiple • target := by
  rintro ⟨multiple, same⟩
  have last := congrFun same (21 : Fin 22)
  have product : (0 : Int) = multiple * q := by
    simpa [short_form, target_last] using last
  have zero : multiple = 0 := (mul_eq_zero.mp product.symm).resolve_right (by norm_num [q])
  have middle := congrFun same (20 : Fin 22)
  norm_num [short_form, zero, q] at middle

theorem direction_gap_false : ¬DirectionGap basis target := by
  intro gap
  have separated := gap short short_in_lattice outside_target_direction
  have factor : (1 : Rat) ≤ alpha ^ 21 := by norm_num [alpha]
  have targetNonnegative : (0 : Rat) ≤ norm (rationalize target) := by
    unfold norm
    exact Finset.sum_nonneg (fun _ _ => mul_self_nonneg _)
  have scale := mul_le_mul_of_nonneg_right factor targetNonnegative
  have bounded : norm (rationalize short) ≤ alpha ^ 21 * norm (rationalize target) := by
    rw [short_squared]
    exact le_trans target_squared_lower (by simpa only [one_mul] using scale)
  exact (not_lt_of_ge bounded) separated

end Cryptopals.ConcreteLll62DirectionObstruction
