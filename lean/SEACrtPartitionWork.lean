import SEACrtOrderingWork
import SEAControllerPrimePartition59

set_option autoImplicit false
set_option Elab.async false

/-! Actual smaller-product partition, with left-on-tie choice, append
copies and both growing counters. The source sort and partition are
composed without an ideal balancing or uniform-hash premise. -/
namespace Cryptopals.SEACrtPartitionWork

open SEAControllerFallback SEAControllerGroupPrecheck SchoofCrtStepWork

structure Report where
  state : GroupState
  work : Nat

def step (limit : Nat) (state : GroupState) (item : Observation) : Report :=
  let paid := charge state.leftCount state.rightCount + SEACrtOrderingWork.administration limit
  if state.leftCount ≤ state.rightCount then
    ⟨{state with left := state.left ++ [item], leftCount := state.leftCount * item.candidates.length},
      paid + charge state.leftCount item.candidates.length + 2 * (state.left.length + 1) + 8⟩
  else
    ⟨{state with right := state.right ++ [item], rightCount := state.rightCount * item.candidates.length},
      paid + charge state.rightCount item.candidates.length + 2 * (state.right.length + 1) + 8⟩

def run (limit : Nat) : List Observation → GroupState → Report
  | [], state => ⟨state, 1⟩
  | item :: rest, state =>
      let first := step limit state item
      let later := run limit rest first.state
      ⟨later.state, first.work + later.work + 3⟩

def compute (observations : List Observation) : Report := run observations.length observations initial

def remainingBits (observations : List Observation) : Nat :=
  (observations.map (fun item => item.candidates.length.size)).sum

def stepBudget (bits limit : Nat) : Nat :=
  2 * (2 * bits + 1)^2 + SEACrtOrderingWork.administration limit + 2 * (limit + 1) + 8

def budget (observations : List Observation) : Nat :=
  observations.length * (stepBudget (1 + remainingBits observations) observations.length + 3) + 1

theorem step_erasure (limit : Nat) (state : GroupState) (item : Observation) :
    (step limit state item).state = SEAControllerGroupPrecheck.step state item := by
  unfold step SEAControllerGroupPrecheck.step
  dsimp only
  split <;> rfl

theorem run_erasure (limit : Nat) (observations : List Observation) (state : GroupState) :
    (run limit observations state).state = observations.foldl SEAControllerGroupPrecheck.step state := by
  induction observations generalizing state with
  | nil => rfl
  | cons item rest ih =>
      rw [run]
      dsimp only
      rw [ih, step_erasure]
      rfl

theorem compute_erasure (observations : List Observation) :
    (compute observations).state = distribute observations := run_erasure observations.length observations initial

theorem step_length (limit : Nat) (state : GroupState) (item : Observation) :
    (step limit state item).state.left.length + (step limit state item).state.right.length =
      state.left.length + state.right.length + 1 := by
  unfold step
  dsimp only
  split <;> dsimp only <;> simp only [List.length_append, List.length_cons, List.length_nil] <;> omega

theorem step_bit_potential (limit bits : Nat) (state : GroupState) (item : Observation) (rest : List Observation)
    (left : state.leftCount.size + remainingBits (item :: rest) ≤ bits)
    (right : state.rightCount.size + remainingBits (item :: rest) ≤ bits) :
    (step limit state item).state.leftCount.size + remainingBits rest ≤ bits ∧
      (step limit state item).state.rightCount.size + remainingBits rest ≤ bits := by
  have leftProduct := product_bits state.leftCount item.candidates.length state.leftCount.size item.candidates.length.size
    (Nat.le_refl _) (Nat.le_refl _)
  have rightProduct := product_bits state.rightCount item.candidates.length state.rightCount.size item.candidates.length.size
    (Nat.le_refl _) (Nat.le_refl _)
  simp only [remainingBits, List.map_cons, List.sum_cons] at left right ⊢
  unfold step
  dsimp only
  split <;> dsimp only <;> exact ⟨by omega, by omega⟩

theorem step_complete_cost (limit bits : Nat) (state : GroupState) (item : Observation)
    (left : state.leftCount.size ≤ bits) (right : state.rightCount.size ≤ bits)
    (itemBits : item.candidates.length.size ≤ bits)
    (capacity : state.left.length + state.right.length ≤ limit) :
    (step limit state item).work ≤ stepBudget bits limit := by
  have compared := charge_bound state.leftCount state.rightCount bits
    (by simpa only [Int.natAbs_natCast] using left) (by simpa only [Int.natAbs_natCast] using right)
  have leftFee := charge_bound state.leftCount item.candidates.length bits
    (by simpa only [Int.natAbs_natCast] using left) (by simpa only [Int.natAbs_natCast] using itemBits)
  have rightFee := charge_bound state.rightCount item.candidates.length bits
    (by simpa only [Int.natAbs_natCast] using right) (by simpa only [Int.natAbs_natCast] using itemBits)
  unfold step
  dsimp only
  split <;> dsimp only [stepBudget] <;> omega

theorem run_complete_cost (limit bits : Nat) (observations : List Observation) (state : GroupState)
    (left : state.leftCount.size + remainingBits observations ≤ bits)
    (right : state.rightCount.size + remainingBits observations ≤ bits)
    (capacity : state.left.length + state.right.length + observations.length ≤ limit) :
    (run limit observations state).work ≤ observations.length * (stepBudget bits limit + 3) + 1 := by
  induction observations generalizing state with
  | nil => simp [run]
  | cons item rest ih =>
      have potential := step_bit_potential limit bits state item rest left right
      have first := step_complete_cost limit bits state item (by omega) (by omega)
        (by simp only [remainingBits, List.map_cons, List.sum_cons] at left; omega) (by omega)
      have length := step_length limit state item
      have later := ih (step limit state item).state potential.1 potential.2
        (by simp only [List.length_cons] at capacity; omega)
      rw [run]
      dsimp only
      simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem complete_cost (observations : List Observation) : (compute observations).work ≤ budget observations := by
  exact run_complete_cost observations.length (1 + remainingBits observations) observations initial
    (by simp [initial]) (by simp [initial]) (by simp [initial])

theorem counts_and_partition (observations : List Observation) :
    Valid (compute observations).state ∧
      ((compute observations).state.left ++ (compute observations).state.right).Perm observations := by
  rw [compute_erasure]
  exact ⟨distribute_valid observations, SEAControllerPrimePartition59.distributed_groups_perm observations⟩

def Balanced (factor : Nat) (state : GroupState) : Prop :=
  state.leftCount ≤ factor * state.rightCount ∧ state.rightCount ≤ factor * state.leftCount

theorem step_balanced (limit factor : Nat) (state : GroupState) (item : Observation)
    (balanced : Balanced factor state) (lower : 1 ≤ item.candidates.length) (upper : item.candidates.length ≤ factor) :
    Balanced factor (step limit state item).state := by
  have leftGrowth : state.leftCount ≤ state.leftCount * item.candidates.length := by
    simpa only [Nat.mul_one] using Nat.mul_le_mul_left state.leftCount lower
  have rightGrowth : state.rightCount ≤ state.rightCount * item.candidates.length := by
    simpa only [Nat.mul_one] using Nat.mul_le_mul_left state.rightCount lower
  unfold step Balanced
  dsimp only
  split
  · rename_i smaller
    refine ⟨?_, balanced.2.trans (Nat.mul_le_mul_left factor leftGrowth)⟩
    simpa only [Nat.mul_comm] using Nat.mul_le_mul smaller upper
  · rename_i smaller
    refine ⟨balanced.1.trans (Nat.mul_le_mul_left factor rightGrowth), ?_⟩
    simpa only [Nat.mul_comm] using Nat.mul_le_mul (show state.rightCount ≤ state.leftCount by omega) upper

theorem run_balanced (limit factor : Nat) (observations : List Observation) (state : GroupState)
    (balanced : Balanced factor state) (factors : ∀ item ∈ observations, 1 ≤ item.candidates.length ∧ item.candidates.length ≤ factor) :
    Balanced factor (run limit observations state).state := by
  induction observations generalizing state with
  | nil => exact balanced
  | cons item rest ih =>
      have bounds := factors item List.mem_cons_self
      exact ih (step limit state item).state (step_balanced limit factor state item balanced bounds.1 bounds.2)
        (fun item member => factors item (List.mem_cons_of_mem _ member))

theorem computed_balance (factor : Nat) (observations : List Observation) (positive : 1 ≤ factor)
    (factors : ∀ item ∈ observations, 1 ≤ item.candidates.length ∧ item.candidates.length ≤ factor) :
    Balanced factor (compute observations).state := by
  exact run_balanced observations.length factor observations initial
    (by simpa only [Balanced, initial, Nat.mul_one, and_self] using positive) factors

structure Preparation where
  ordered : List Observation
  state : GroupState
  work : Nat

def prepare (observations : List Observation) : Preparation :=
  let ordered := SEACrtOrderingWork.compute observations
  let grouped := compute ordered.values
  ⟨ordered.values, grouped.state, ordered.work + grouped.work + 3⟩

theorem remaining_bits_perm (left right : List Observation) (permutation : left.Perm right) :
    remainingBits left = remainingBits right := by
  exact (permutation.map (fun item => item.candidates.length.size)).sum_eq

theorem preparation_complete_cost (observations : List Observation) :
    (prepare observations).work ≤ SEACrtOrderingWork.budget observations + budget observations + 3 := by
  have ordered := SEACrtOrderingWork.complete_cost observations
  have grouped := complete_cost (SEACrtOrderingWork.compute observations).values
  have permutation := SEACrtOrderingWork.sort_perm observations.length observations
  have length := permutation.length_eq
  have bits := remaining_bits_perm _ _ permutation
  change (SEACrtOrderingWork.compute observations).values.length = observations.length at length
  change remainingBits (SEACrtOrderingWork.compute observations).values = remainingBits observations at bits
  simp only [budget, length, bits] at grouped
  change (SEACrtOrderingWork.compute observations).work + (compute (SEACrtOrderingWork.compute observations).values).work + 3 ≤ _
  unfold budget
  omega

end Cryptopals.SEACrtPartitionWork
