import LllReductionExpressionBounds62

set_option autoImplicit false

/-! Literal source scalar call graphs, with both manual subtraction
routes charged. Intermediate nodes are derived, not supplied as bounded
data. Scalar counts and all raw operand/work bounds are explicit. -/
namespace Cryptopals.LllExpressionCallWork62

open LllRawPairBounds62 LllScalarWork62 LllReductionExpressionBounds62

inductive Operation where
  | add | sub | mul | div | compare

structure Call where
  operation : Operation
  left : Rat
  right : Rat

def callCost (call : Call) : Nat :=
  match call.operation with
  | .add => addCost (canonical call.left) (canonical call.right)
  | .sub => max (subCost (canonical call.left) (canonical call.right)) (pythonSubCost (canonical call.left) (canonical call.right))
  | .mul => mulCost (canonical call.left) (canonical call.right)
  | .div => divCost (canonical call.left) (canonical call.right)
  | .compare => comparisonCost (canonical call.left) (canonical call.right)

def callsCost (calls : List Call) : Nat := (calls.map callCost).sum

def coreCalls (mu leftNorm rightNorm : Rat) : List Call :=
  let combined := rightNorm + mu * mu * leftNorm
  [⟨.mul, mu, mu⟩, ⟨.mul, mu * mu, leftNorm⟩, ⟨.add, rightNorm, mu * mu * leftNorm⟩,
    ⟨.mul, mu, leftNorm⟩, ⟨.div, mu * leftNorm, combined⟩,
    ⟨.mul, rightNorm, leftNorm⟩, ⟨.div, rightNorm * leftNorm, combined⟩]

def laterCalls (mu newMu left right : Rat) : List Call :=
  [⟨.mul, mu, right⟩, ⟨.sub, left, mu * right⟩,
    ⟨.mul, newMu, left - mu * right⟩, ⟨.add, right, newMu * (left - mu * right)⟩]

def sizeCalls (current previous multiple : Rat) : List Call :=
  [⟨.mul, multiple, previous⟩, ⟨.sub, current, multiple * previous⟩]

def lovaszCalls (delta mu leftNorm rightNorm : Rat) : List Call :=
  [⟨.mul, mu, mu⟩, ⟨.sub, delta, mu * mu⟩,
    ⟨.mul, delta - mu * mu, leftNorm⟩, ⟨.compare, rightNorm, (delta - mu * mu) * leftNorm⟩]

theorem call_cost_bound (call : Call) (bits : Nat)
    (left : Height (canonical call.left) bits) (right : Height (canonical call.right) bits) :
    callCost call ≤ scalarBudget (2 * bits + 1) := by
  have bounded := binary_work_bound call.left call.right bits left right
  cases kind : call.operation with
  | add => simpa only [callCost, kind] using bounded.1
  | sub => simpa only [callCost, kind] using bounded.2.1
  | mul => simpa only [callCost, kind] using bounded.2.2.1
  | div => simpa only [callCost, kind] using bounded.2.2.2.1
  | compare => simpa only [callCost, kind] using bounded.2.2.2.2

theorem calls_cost_bound (calls : List Call) (bits : Nat)
    (operands : ∀ call ∈ calls, Height (canonical call.left) bits ∧ Height (canonical call.right) bits) :
    callsCost calls ≤ calls.length * scalarBudget (2 * bits + 1) := by
  induction calls with
  | nil => simp only [callsCost, List.map_nil, List.sum_nil, List.length_nil, Nat.zero_mul]; exact le_rfl
  | cons call rest ih =>
    have head := call_cost_bound call bits (operands call (by simp)).1 (operands call (by simp)).2
    have tail := ih (fun call member => operands call (List.mem_cons_of_mem _ member))
    simp only [callsCost, List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul] at *
    omega

theorem core_calls_nodes (mu leftNorm rightNorm : Rat) (call : Call) (member : call ∈ coreCalls mu leftNorm rightNorm) :
    call.left ∈ coreNodes mu leftNorm rightNorm ∧ call.right ∈ coreNodes mu leftNorm rightNorm := by
  simp only [coreCalls, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> constructor <;> simp [coreNodes]

theorem later_calls_nodes (mu newMu left right : Rat) (call : Call) (member : call ∈ laterCalls mu newMu left right) :
    call.left ∈ laterNodes mu newMu left right ∧ call.right ∈ laterNodes mu newMu left right := by
  simp only [laterCalls, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl <;> constructor <;> simp [laterNodes]

theorem source_call_counts (mu newMu left right delta : Rat) :
    (coreCalls mu left right).length = 7 ∧ (laterCalls mu newMu left right).length = 4 ∧
      (sizeCalls left right mu).length = 2 ∧ (lovaszCalls delta mu left right).length = 4 := by
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem core_work_bound (mu leftNorm rightNorm : Rat) (bits : Nat)
    (a : Height (canonical mu) bits) (b : Height (canonical leftNorm) bits) (c : Height (canonical rightNorm) bits)
    (nonzero : rightNorm + mu * mu * leftNorm ≠ 0) :
    callsCost (coreCalls mu leftNorm rightNorm) ≤ 7 * scalarBudget (2 * (10 * bits + 3) + 1) := by
  have nodes := core_nodes_bound mu leftNorm rightNorm bits a b c nonzero
  exact calls_cost_bound _ _ (fun call member =>
    ⟨nodes call.left (core_calls_nodes mu leftNorm rightNorm call member).1,
      nodes call.right (core_calls_nodes mu leftNorm rightNorm call member).2⟩)

theorem later_work_bound (mu newMu left right : Rat) (bits : Nat)
    (a : Height (canonical mu) bits) (b : Height (canonical newMu) (6 * bits + 1))
    (c : Height (canonical left) bits) (d : Height (canonical right) bits) :
    callsCost (laterCalls mu newMu left right) ≤ 4 * scalarBudget (2 * (10 * bits + 3) + 1) := by
  have nodes := later_nodes_bound mu newMu left right bits a b c d
  exact calls_cost_bound _ _ (fun call member =>
    ⟨nodes call.left (later_calls_nodes mu newMu left right call member).1,
      nodes call.right (later_calls_nodes mu newMu left right call member).2⟩)

theorem core_raw_operand_bound (mu leftNorm rightNorm : Rat) (bits : Nat)
    (a : Height (canonical mu) bits) (b : Height (canonical leftNorm) bits) (c : Height (canonical rightNorm) bits)
    (nonzero : rightNorm + mu * mu * leftNorm ≠ 0) (call : Call) (member : call ∈ coreCalls mu leftNorm rightNorm) :
    Height (LllRationalPair62.add (canonical call.left) (canonical call.right)) (2 * (10 * bits + 3) + 1) ∧
    Height (directSub (canonical call.left) (canonical call.right)) (2 * (10 * bits + 3) + 1) ∧
    Height (LllRationalPair62.mul (canonical call.left) (canonical call.right)) (2 * (10 * bits + 3) + 1) ∧
    Height (LllRationalPair62.div (canonical call.left) (canonical call.right)) (2 * (10 * bits + 3) + 1) := by
  have nodes := core_nodes_bound mu leftNorm rightNorm bits a b c nonzero
  exact binary_raw_heights _ _ _ (nodes call.left (core_calls_nodes mu leftNorm rightNorm call member).1)
    (nodes call.right (core_calls_nodes mu leftNorm rightNorm call member).2)

theorem size_work_bound (current previous multiple : Rat) (bits : Nat)
    (a : Height (canonical current) bits) (b : Height (canonical previous) bits) (c : Height (canonical multiple) bits) :
    callsCost (sizeCalls current previous multiple) ≤ 2 * scalarBudget (2 * (3 * bits + 1) + 1) := by
  have product := LllCanonicalArithmetic62.mul_pair_height multiple previous bits bits c b
  have currentBound := height_mono _ _ (3 * bits + 1) a (by omega)
  have previousBound := height_mono _ _ (3 * bits + 1) b (by omega)
  have multipleBound := height_mono _ _ (3 * bits + 1) c (by omega)
  have productBound := height_mono _ _ (3 * bits + 1) product (by omega)
  apply calls_cost_bound
  intro call member
  simp only [sizeCalls, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl
  · exact ⟨multipleBound, previousBound⟩
  · exact ⟨currentBound, productBound⟩

theorem lovasz_work_bound (delta mu leftNorm rightNorm : Rat) (bits : Nat)
    (a : Height (canonical delta) bits) (b : Height (canonical mu) bits)
    (c : Height (canonical leftNorm) bits) (d : Height (canonical rightNorm) bits) :
    callsCost (lovaszCalls delta mu leftNorm rightNorm) ≤ 4 * scalarBudget (2 * (4 * bits + 1) + 1) := by
  have square := LllCanonicalArithmetic62.mul_pair_height mu mu bits bits b b
  have difference := LllCanonicalArithmetic62.sub_pair_height delta (mu * mu) bits (bits + bits) a square
  have threshold := (lovasz_heights delta mu leftNorm rightNorm bits a b c d).1
  have deltaBound := height_mono _ _ (4 * bits + 1) a (by omega)
  have muBound := height_mono _ _ (4 * bits + 1) b (by omega)
  have leftBound := height_mono _ _ (4 * bits + 1) c (by omega)
  have rightBound := height_mono _ _ (4 * bits + 1) d (by omega)
  have squareBound := height_mono _ _ (4 * bits + 1) square (by omega)
  have differenceBound := height_mono _ _ (4 * bits + 1) difference (by omega)
  apply calls_cost_bound
  intro call member
  simp only [lovaszCalls, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl
  · exact ⟨muBound, muBound⟩
  · exact ⟨deltaBound, squareBound⟩
  · exact ⟨differenceBound, leftBound⟩
  · exact ⟨rightBound, threshold⟩

end Cryptopals.LllExpressionCallWork62
