import P256MoveProgram
import P256SelectStores
import P256SelectHeader

set_option autoImplicit false
set_option maxRecDepth 8192
set_option maxHeartbeats 1000000

/-! Both conditional-copy branches, all six literal stores and complete
raw point return. Condition uses its low 32-bit lane, after MOVQ. -/
namespace Cryptopals.P256MoveCorrect

open P256CarryLimb P256SimdLane P256SelectMachine P256PointAlgebra

def result (left right : Nat → Nat) (condition : Nat) (state : State) : Point Words :=
  P256TableLayout.readPoint (P256MoveMachine.run left right condition P256MoveProgram.program state).output 0

theorem literal_output (left right : Nat → Nat) (condition : Nat) (state : State)
    (leftBound : ∀ i, left i < radix) (rightBound : ∀ i, right i < radix) :
    result left right condition state = if condition % laneRadix = 0 then P256TableLayout.readPoint right 0 else P256TableLayout.readPoint left 0 := by
  have leftMasks : ∀ address, mask &&& pair left address = pair left address := by
    intro address
    rw [Nat.and_comm]
    exact and_mask _ (pair_bound left leftBound address)
  have rightMasks : ∀ address, pair right address &&& mask = pair right address :=
    fun address => and_mask _ (pair_bound right rightBound address)
  by_cases zeroCondition : condition % laneRadix = 0
  all_goals
    simp [result, P256MoveProgram.program, P256MoveMachine.run, P256MoveMachine.execute,
      put, compare_shuffled_zero, P256SelectHeader.index_low, zeroCondition,
      write, P256TableLayout.readPoint, leftMasks, rightMasks,
      P256SelectStores.pair_low left leftBound, P256SelectStores.pair_high left leftBound,
      P256SelectStores.pair_low right rightBound, P256SelectStores.pair_high right rightBound]

theorem outside_output (left right : Nat → Nat) (condition : Nat) (state : State) (address : Nat) (outside : 12 ≤ address) :
    (P256MoveMachine.run left right condition P256MoveProgram.program state).output address = state.output address := by
  simp only [P256MoveProgram.program, P256MoveMachine.run, P256MoveMachine.execute, put]
  rw [P256SelectStores.write_outside _ 10 _ address (by omega),
    P256SelectStores.write_outside _ 8 _ address (by omega), P256SelectStores.write_outside _ 6 _ address (by omega),
    P256SelectStores.write_outside _ 4 _ address (by omega), P256SelectStores.write_outside _ 2 _ address (by omega),
    P256SelectStores.write_outside _ 0 _ address (by omega)]

def initial : State := ⟨fun _ => 0, 0, 0, fun _ => 0⟩

def memory (input : Point Words) : Nat → Nat := P256TableLayout.pointWord input

def move (left right : Point Words) (condition : Nat) : Point Words := result (memory left) (memory right) condition initial

theorem input_read (input : Point Words) : P256TableLayout.readPoint (memory input) 0 = input := by
  simp only [P256TableLayout.readPoint, memory, P256TableLayout.pointWord, P256TableLayout.word,
    Nat.reduceMul, Nat.reduceAdd, Nat.reduceLT, ↓reduceIte, Nat.reduceSub]

theorem move_exact (left right : Point Words) (condition : Nat)
    (leftBound : P256TableRaw.WordBound left) (rightBound : P256TableRaw.WordBound right) :
    move left right condition = if condition % laneRadix = 0 then right else left := by
  rw [move, literal_output (memory left) (memory right) condition initial
    (P256TableLayout.point_word_bound left leftBound) (P256TableLayout.point_word_bound right rightBound),
    input_read, input_read]

theorem move_bound (left right : Point Words) (condition : Nat)
    (leftBound : P256TableRaw.WordBound left) (rightBound : P256TableRaw.WordBound right) : P256TableRaw.WordBound (move left right condition) := by
  rw [move_exact left right condition leftBound rightBound]
  split_ifs <;> assumption

theorem every_prefix (left right : Point Words) (condition count : Nat) (state : State)
    (leftBound : P256TableRaw.WordBound left) (rightBound : P256TableRaw.WordBound right) (within : Bounded state) :
    Bounded (P256MoveMachine.run (memory left) (memory right) condition (P256MoveProgram.program.take count) state) :=
  P256MoveMachine.every_prefix _ _ condition state P256MoveProgram.program count
    (P256TableLayout.point_word_bound left leftBound) (P256TableLayout.point_word_bound right rightBound) within

theorem low_condition (left right : Point Words) (condition : Nat)
    (leftBound : P256TableRaw.WordBound left) (rightBound : P256TableRaw.WordBound right) :
    move left right (condition % laneRadix) = move left right condition := by
  rw [move_exact left right _ leftBound rightBound, move_exact left right _ leftBound rightBound, Nat.mod_mod]

end Cryptopals.P256MoveCorrect
