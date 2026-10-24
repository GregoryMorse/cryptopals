import LllComputedTrace62
import LllArrayLattice62

set_option autoImplicit false

/-! Convert checked source decisions to the sparse nested-array receipt
format. Zero reductions disappear; the reversed constructor order of the
array swap is handled by symmetry. Exact row replay, not just equality of
lattices, is transported to the computed reducer. -/
namespace Cryptopals.LllTraceArrayBridge62

open LllReductionState62 LllStateReplay62 LllArrayLattice62

def Emittable {m : Nat} : Instruction m → Prop
  | .subtract _ _ multiple => multiple ≠ 0
  | .exchange _ _ => True

def raw {m : Nat} : Instruction m → LllRowReplay62.Step
  | .subtract row previous multiple => .reduce row.val previous.val multiple
  | .exchange _ right => .swap right.val

theorem descending_emittable {m : Nat} (row : Fin m) (choices : List (LllDescendingTrace62.Decision m)) :
    ∀ instruction ∈ LllDescendingTrace62.instructions row choices, Emittable instruction := by
  intro instruction member
  obtain ⟨⟨previous, multiple⟩, _, selected⟩ := List.mem_filterMap.mp member
  simp only at selected
  split at selected
  · simp only [reduceCtorEq] at selected
  · rename_i nonzero
    have same : Instruction.subtract row previous multiple = instruction := Option.some.inj selected
    subst instruction
    exact nonzero

theorem round_emittable {m : Nat} (record : LllIterationTrace62.Round m) :
    ∀ instruction ∈ LllIterationTrace62.instructions record, Emittable instruction := by
  intro instruction member
  simp only [LllIterationTrace62.instructions, List.mem_append] at member
  rcases member with earlier | later
  · exact descending_emittable record.row record.choices instruction earlier
  · by_cases exchanged : record.exchanged = true
    · have same : instruction = .exchange (LllIterationTrace62.previous record.row) record.row := by
        simpa only [exchanged, ite_true, List.mem_singleton] using later
      subst instruction
      trivial
    · simp only [exchanged, Bool.false_eq_true, ite_false, List.not_mem_nil] at later

theorem records_emittable {m : Nat} (records : List (LllIterationTrace62.Round m)) :
    ∀ instruction ∈ LllTraceVerification62.instructions records, Emittable instruction := by
  intro instruction member
  obtain ⟨record, _, belongs⟩ := List.mem_flatMap.mp member
  exact round_emittable record instruction belongs

theorem raw_valid {m : Nat} (instruction : Instruction m) (admissible : Admissible instruction)
    (emittable : Emittable instruction) : LllRowReplay62.validStep m (raw instruction) = true := by
  cases instruction with
  | subtract row previous multiple => exact decide_eq_true ⟨admissible, row.isLt, emittable⟩
  | exchange left right =>
    have positive : 0 < right.val := by change right.val = left.val + 1 at admissible; omega
    exact decide_eq_true ⟨positive, right.isLt⟩

theorem typed_action {m n : Nat} (basis : Fin m → Fin n → Int) (instruction : Instruction m)
    (admissible : Admissible instruction) (emittable : Emittable instruction) :
    IntegerLatticeRowOperations.applyOperation basis (typedOperation m (raw instruction) (raw_valid instruction admissible emittable)) =
      IntegerLatticeRowOperations.applyOperation basis (integerInstruction instruction) := by
  cases instruction with
  | subtract row previous multiple => rfl
  | exchange left right =>
    have before : right.val - 1 < m := lt_of_le_of_lt (Nat.sub_le right.val 1) right.isLt
    change basis ∘ Equiv.swap right (⟨right.val - 1, before⟩ : Fin m) = basis ∘ Equiv.swap left right
    have same : (⟨right.val - 1, before⟩ : Fin m) = left := by
      apply Fin.ext
      change right.val - 1 = left.val
      change right.val = left.val + 1 at admissible
      omega
    rw [same, Equiv.swap_comm]

theorem raw_step_vectors {m n : Nat} (basis : Matrix) (shape : WellFormed m n basis)
    (instruction : Instruction m) (admissible : Admissible instruction) (emittable : Emittable instruction) :
    vectors m n (LllRowReplay62.applyStep basis (raw instruction)) =
      IntegerLatticeRowOperations.applyOperation (vectors m n basis) (integerInstruction instruction) := by
  rw [source_step_vectors m n basis (raw instruction) shape (raw_valid instruction admissible emittable),
    typed_action (vectors m n basis) instruction admissible emittable]

theorem raw_replay_vectors {m n : Nat} (basis : Matrix) (shape : WellFormed m n basis)
    (steps : List (Instruction m)) (admissible : ∀ instruction ∈ steps, Admissible instruction)
    (emittable : ∀ instruction ∈ steps, Emittable instruction) :
    vectors m n (LllRowReplay62.replay basis (steps.map raw)) =
      IntegerLatticeRowOperations.replay (vectors m n basis) (steps.map integerInstruction) := by
  induction steps generalizing basis with
  | nil => rfl
  | cons instruction tail ih =>
    change vectors m n (LllRowReplay62.replay (LllRowReplay62.applyStep basis (raw instruction)) (tail.map raw)) =
      IntegerLatticeRowOperations.replay (IntegerLatticeRowOperations.applyOperation (vectors m n basis) (integerInstruction instruction))
        (tail.map integerInstruction)
    rw [ih _ (source_step_well_formed m n basis _ shape
      (raw_valid instruction (admissible _ (by simp)) (emittable _ (by simp))))
      (fun step member => admissible step (by simp [member])) (fun step member => emittable step (by simp [member])),
      raw_step_vectors basis shape instruction (admissible _ (by simp)) (emittable _ (by simp))]

def array {m n : Nat} (basis : Fin m → Fin n → Int) : Matrix :=
  Array.ofFn fun row => Array.ofFn (basis row)

theorem array_shape {m n : Nat} (basis : Fin m → Fin n → Int) : WellFormed m n (array basis) := by
  refine ⟨by simp only [array, Array.size_ofFn], ?_⟩
  intro row inside
  rw [getElem!_pos _ _ (by simpa only [array, Array.size_ofFn] using inside)]
  simp only [array, Array.getElem_ofFn, Array.size_ofFn]

theorem array_vectors {m n : Nat} (basis : Fin m → Fin n → Int) : vectors m n (array basis) = basis := by
  funext row column
  have rowRead : (array basis)[row.val]! = Array.ofFn (basis row) := by
    rw [getElem!_pos (array basis) row.val (by simpa only [array, Array.size_ofFn] using row.isLt)]
    simp only [array, Array.getElem_ofFn]
  change ((array basis)[row.val]!)[column.val]! = basis row column
  rw [rowRead, getElem!_pos (Array.ofFn (basis row)) column.val (by simpa only [Array.size_ofFn] using column.isLt)]
  simp only [Array.getElem_ofFn]

def sourceSteps {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) : List LllRowReplay62.Step :=
  (LllTraceVerification62.instructions (LllComputedTrace62.sourceRecords basis independent)).map raw

theorem source_steps_valid {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    ∀ step ∈ sourceSteps basis independent, LllRowReplay62.validStep m step = true := by
  intro step member
  obtain ⟨instruction, belongs, rfl⟩ := List.mem_map.mp member
  exact raw_valid instruction (LllComputedTrace62.source_admissible basis independent instruction belongs)
    (records_emittable _ instruction belongs)

theorem source_array_replay {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    vectors m n (LllRowReplay62.replay (array basis) (sourceSteps basis independent)) =
      (LllCompleteReduction62.reduceIndependent basis independent).state.basis := by
  rw [sourceSteps, raw_replay_vectors _ (array_shape basis) _ (LllComputedTrace62.source_admissible basis independent)
    (records_emittable _), array_vectors, LllComputedTrace62.source_integer_replay]

theorem accepted_array_replay {m n : Nat} (state : State m n) (index : Nat)
    (records : List (LllIterationTrace62.Round m)) (target : State m n × Nat)
    (basis : Matrix) (shape : WellFormed m n basis) (initial : vectors m n basis = state.basis)
    (accepted : LllTraceVerification62.check state index records = some target) :
    vectors m n (LllRowReplay62.replay basis ((LllTraceVerification62.instructions records).map raw)) = target.1.basis := by
  have result := LllTraceVerification62.check_sound state index records target accepted
  rw [raw_replay_vectors basis shape _ result.2.2.2.1 (records_emittable _), initial,
    ← replay_basis state, result.2.2.1]

end Cryptopals.LllTraceArrayBridge62
