import LllProjectionWork62

set_option autoImplicit false

/-! Apply projection expression/loop work to the actual source table
prefix. Input height supplies every dot, norm, coordinate and reached
projection-prefix bound. Cached norms are identified by validity. -/
namespace Cryptopals.LllInitializationProjectionWork62

open LllGramSchmidtUpdates62 LllReductionState62 LllStateInitialization62
open LllInitializationOperandBounds62 LllInitializationDotBounds62 LllCanonicalArithmetic62
open LllRawPairBounds62 LllSourceArithmeticBounds62 LllDotAccumulatorBounds62
open LllGramSchmidtState62 LllProjectionLoop62
open scoped Matrix

theorem source_member_index {m n count : Nat} (basis : Fin m → Fin n → Int)
    (previous : Vector n) (member : previous ∈ (sourceData basis).orthogonal.take count) :
    ∃ row : Fin m, (sourceData basis).orthogonal[row.val]! = previous := by
  have full := List.mem_of_mem_take member
  obtain ⟨index, bounded, same⟩ := List.mem_iff_getElem.mp full
  have indexBound : index < m := by simpa only [source_orthogonal_length] using bounded
  exact ⟨⟨index, indexBound⟩, by simpa only [getElem!_pos, bounded] using same⟩

theorem cached_norm_correct {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) (row : Fin m) :
    (initialState basis).norms row = norm ((sourceData basis).orthogonal[row.val]!) ∧
      0 < norm ((sourceData basis).orthogonal[row.val]!) := by
  have valid := initialized_valid basis independent
  refine ⟨valid.norm_eq row, ?_⟩
  change 0 < norm ((initialState basis).orthogonal row)
  rw [← valid.norm_eq row]
  exact valid.positive row

theorem member_operands {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (inputRow : Fin m) (previous : Vector n) (member : previous ∈ (sourceData basis).orthogonal.take count) :
    LllDotWork62.work (List.ofFn (rationalize (basis inputRow))) (List.ofFn previous) 0 ≤
      n * LllDotWork62.stepBudget (sourceBits m n height) + 1 ∧
    Height (canonical (rationalize (basis inputRow) ⬝ᵥ previous)) (sourceBits m n height) ∧
    Height (canonical (norm previous)) (sourceBits m n height) ∧ norm previous ≠ 0 ∧
    ∀ i, Height (canonical (previous i)) (sourceBits m n height) := by
  obtain ⟨row, same⟩ := source_member_index basis previous member
  rw [← same]
  have dot := initialization_dot_pair_height basis independent height entries (le_refl n) inputRow row
  dsimp only at dot
  have takeLeft : (List.ofFn (rationalize (basis inputRow))).take n = List.ofFn (rationalize (basis inputRow)) :=
    List.take_of_length_le (by simp)
  have takeRight : (List.ofFn ((sourceData basis).orthogonal[row.val]!)).take n =
      List.ofFn ((sourceData basis).orthogonal[row.val]!) := List.take_of_length_le (by simp)
  rw [takeLeft, takeRight, dot_accumulator_ofFn] at dot
  have cached := cached_norm_correct basis independent row
  have squared := initial_norm_height basis independent height entries row
  rw [cached.1] at squared
  exact ⟨initialization_dot_work basis independent height entries inputRow row,
    dot, squared, ne_of_gt cached.2, orthogonal_coordinate_height basis independent height entries row⟩

theorem initialization_projection_work {m n count : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row)))
    (height : Nat) (entries : ∀ i j, |basis i j| ≤ (2 : Int) ^ height)
    (bounded : count ≤ m) (inputRow : Fin m) :
    LllProjectionWork62.work (rationalize (basis inputRow)) ((sourceData basis).orthogonal.take count)
      (rationalize (basis inputRow)) ≤ count * LllProjectionWork62.stepBudget n (sourceBits m n height) + 1 := by
  have operands := member_operands basis independent height entries inputRow (count := count)
  have length : ((sourceData basis).orthogonal.take count).length = count := by
    simp only [List.length_take, source_orthogonal_length, Nat.min_eq_left bounded]
  have result := LllProjectionWork62.work_bound (rationalize (basis inputRow))
    ((sourceData basis).orthogonal.take count) (rationalize (basis inputRow)) (sourceBits m n height)
    (fun u member => (operands u member).1)
    (fun u member => (operands u member).2.1)
    (fun u member => (operands u member).2.2.1)
    (fun u member => (operands u member).2.2.2.1)
    (fun u member => (operands u member).2.2.2.2) (by
      intro index indexBound column
      rw [length] at indexBound
      have representation := projection_prefix_height basis independent height entries (le_trans indexBound bounded) inputRow column
      simpa only [List.take_take, Nat.min_eq_left indexBound, Nat.min_eq_right indexBound] using representation)
  simpa only [length] using result

theorem paired_loop_projection {n : Nat} (original current : Vector n) (previous : List (Vector n)) :
    (projectAndCoefficients original previous current).1 = projectLoop original previous current ∧
      (projectAndCoefficients original previous current).2 = previous.map (coefficient original) := by
  rw [inner_loop_value]
  exact ⟨rfl, rfl⟩

end Cryptopals.LllInitializationProjectionWork62
