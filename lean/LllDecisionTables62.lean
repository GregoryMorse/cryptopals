import LllIterationTrace62

set_option autoImplicit false

/-! The two finite rational tables determine every LLL decision.
Integer basis rows and orthogonal witnesses are not evaluated by this
certificate checker. Projection theorems identify its decisions with the
full source state, including zero reductions and exact half ties. -/
namespace Cryptopals.LllDecisionTables62

open LllReductionState62 LllSizeReduction62 LllDescendingReduction62
open LllIterationTrace62

structure Tables (m : Nat) where
  mu : Fin m → Fin m → Rat
  norms : Fin m → Rat

def mask {m : Nat} (coefficients : Fin m → Fin m → Rat) : Fin m → Fin m → Rat :=
  fun row column => if column < row then coefficients row column else 0

def project {m n : Nat} (state : State m n) : Tables m := ⟨mask state.mu, state.norms⟩

def fromArrays {m : Nat} (coefficients : Array (Array Rat)) (norms : Array Rat) : Tables m :=
  { mu := fun row column => (coefficients.getD row.val #[]).getD column.val 0
    norms := fun row => norms.getD row.val 0 }

theorem mask_below {m : Nat} (coefficients : Fin m → Fin m → Rat) (row column : Fin m) (before : column < row) :
    mask coefficients row column = coefficients row column := by simp only [mask, before, ite_true]

theorem triangular_mask {m : Nat} (coefficients : Fin m → Fin m → Rat) :
    triangular (mask coefficients) = triangular coefficients := by
  funext row column
  by_cases before : column < row <;> simp only [triangular, mask, before, ite_true, ite_false]

theorem mask_reduce {m : Nat} (coefficients : Fin m → Fin m → Rat) (row previous : Fin m)
    (multiple : Rat) (before : previous < row) :
    mask (reduceMu coefficients row previous multiple) = mask (reduceMu (mask coefficients) row previous multiple) := by
  funext i j
  by_cases below : j < i
  · have original := triangular_reduction coefficients row previous i j multiple before
    have projected := triangular_reduction (mask coefficients) row previous i j multiple before
    rw [triangular_mask] at projected
    rw [triangular_below _ i j below] at original projected
    simpa only [mask_below _ i j below] using original.trans projected.symm
  · simp only [mask, below, ite_false]

theorem mask_exchange {m : Nat} (coefficients : Fin m → Fin m → Rat) (left right : Fin m)
    (newMu : Rat) (adjacent : right.val = left.val + 1) :
    mask (LllSwapReconstruction62.swapMu coefficients left right newMu) =
      mask (LllSwapReconstruction62.swapMu (mask coefficients) left right newMu) := by
  have before : left < right := by change left.val < right.val; omega
  funext i j
  by_cases below : j < i
  · have original := LllSwapReconstruction62.source_triangular_swap coefficients left right i j newMu adjacent
    have projected := LllSwapReconstruction62.source_triangular_swap (mask coefficients) left right i j newMu adjacent
    rw [triangular_mask, mask_below coefficients right left before] at projected
    rw [triangular_below _ i j below] at original projected
    simpa only [mask_below _ i j below] using original.trans projected.symm
  · simp only [mask, below, ite_false]

def freeze {m : Nat} (tables : Tables m) : Tables m :=
  let coefficients := Array.ofFn fun row => Array.ofFn (tables.mu row)
  let norms := Array.ofFn tables.norms
  { mu := fun row column => (coefficients[row.val]!)[column.val]!
    norms := fun row => norms[row.val]! }

theorem freeze_eq {m : Nat} (tables : Tables m) : freeze tables = tables := by
  have lookup {α : Type} [Inhabited α] (values : Fin m → α) (index : Fin m) :
      (Array.ofFn values)[index.val]! = values index := by
    rw [getElem!_pos _ _ (by simpa only [Array.size_ofFn] using index.isLt)]
    simp only [Array.getElem_ofFn]
  cases tables with
  | mk mu norms =>
    dsimp only [freeze]
    congr 1
    · funext row column
      simp only [lookup]
    · funext row
      simp only [lookup]

def reduce {m : Nat} (tables : Tables m) (row previous : Fin m) (multiple : Int) : Tables m :=
  if multiple = 0 then tables else
    ⟨mask (reduceMu tables.mu row previous (multiple : Rat)), tables.norms⟩

def combined {m : Nat} (tables : Tables m) (left right : Fin m) : Rat :=
  tables.norms right + tables.mu right left * tables.mu right left * tables.norms left

def coefficient {m : Nat} (tables : Tables m) (left right : Fin m) : Rat :=
  tables.mu right left * tables.norms left / combined tables left right

def exchange {m : Nat} (tables : Tables m) (left right : Fin m) : Tables m :=
  { mu := mask (LllSwapReconstruction62.swapMu tables.mu left right (coefficient tables left right))
    norms := fun i => if i = left then combined tables left right
      else if i = right then tables.norms right * tables.norms left / combined tables left right else tables.norms i }

theorem project_reduce {m n : Nat} (state : State m n) (row previous : Fin m) (multiple : Int) (before : previous < row) :
    project (LllSizeReduction62.reduce state row previous multiple) = reduce (project state) row previous multiple := by
  by_cases zero : multiple = 0
  · simp only [zero, LllSizeReduction62.zero_reduction, reduce, ite_true]
  · simp only [reduce, zero, ite_false]
    change (⟨mask (reduceMu state.mu row previous (multiple : Rat)), state.norms⟩ : Tables m) = _
    rw [mask_reduce state.mu row previous (multiple : Rat) before]
    rfl

theorem project_exchange {m n : Nat} (state : State m n) (left right : Fin m) (adjacent : right.val = left.val + 1) :
    project (LllAdjacentSwap62.swap state left right) = exchange (project state) left right := by
  have before : left < right := by change left.val < right.val; omega
  simp only [project, exchange, LllAdjacentSwap62.swap, LllAdjacentSwap62.newCoefficient,
    LllAdjacentSwap62.combinedNorm, coefficient, combined, mask_below state.mu right left before]
  rw [mask_exchange state.mu left right _ adjacent]

def Forward {m : Nat} (tables : Tables m) (row : Fin m) : Prop :=
  tables.norms row ≥ (LllIteration62.delta - tables.mu row (previous row) * tables.mu row (previous row)) * tables.norms (previous row)

instance {m : Nat} (tables : Tables m) (row : Fin m) : Decidable (Forward tables row) :=
  inferInstanceAs (Decidable (_ ≥ _))

theorem project_forward {m n : Nat} (state : State m n) (row : Fin m) :
    0 < row.val → (Forward (project state) row ↔ LllIterationTrace62.Forward state row) := by
  intro positive
  have before : previous row < row := by change row.val - 1 < row.val; omega
  simp only [Forward, LllIterationTrace62.Forward, project, mask_below state.mu row (previous row) before]

def scan {m : Nat} (tables : Tables m) (row : Fin m) (count : Nat)
    (choices : List (LllDescendingTrace62.Decision m)) : Option (Tables m) :=
  match count, choices with
  | 0, [] => some tables
  | previous + 1, (index, multiple) :: tail =>
    if index.val = previous ∧ index < row ∧ multiple = nearest (tables.mu row index) then
      scan (reduce tables row index multiple) row previous tail
    else none
  | _, _ => none

theorem project_prefix {m n : Nat} (state : State m n) (row : Fin m) (count : Nat)
    (choices : List (LllDescendingTrace62.Decision m)) :
    (LllDescendingTrace62.check state row count choices).map project = scan (project state) row count choices := by
  induction count generalizing state choices with
  | zero => cases choices <;> rfl
  | succ previous ih =>
    cases choices with
    | nil => rfl
    | cons entry tail =>
      obtain ⟨index, multiple⟩ := entry
      by_cases before : index < row
      · have sameCoefficient : (project state).mu row index = state.mu row index := mask_below _ _ _ before
        simp only [LllDescendingTrace62.check, scan, sameCoefficient]
        by_cases guard : index.val = previous ∧ index < row ∧ multiple = nearest (state.mu row index)
        · simp only [guard, and_self, ite_true]
          rw [ih, project_reduce state row index _ before]
        · simp only [guard, ite_false, Option.map_none]
      · simp only [LllDescendingTrace62.check, scan, before, false_and, and_false, ite_false, Option.map_none]

def round {m : Nat} (tables : Tables m) (record : Round m) : Option (Tables m × Nat) :=
  if 0 < record.row.val then
    match scan tables record.row record.row.val record.choices with
    | none => none
    | some reduced =>
      if record.exchanged then
        if Forward reduced record.row then none
        else some (exchange reduced (previous record.row) record.row, max (record.row.val - 1) 1)
      else
        if Forward reduced record.row then some (reduced, record.row.val + 1) else none
  else none

def projectNext {m n : Nat} (next : State m n × Nat) : Tables m × Nat := (project next.1, next.2)

theorem project_round {m n : Nat} (state : State m n) (record : Round m) :
    (LllIterationTrace62.check state record).map projectNext = round (project state) record := by
  unfold LllIterationTrace62.check round
  by_cases positive : 0 < record.row.val
  · simp only [positive, ite_true]
    rw [← project_prefix]
    cases checked : LllDescendingTrace62.check state record.row record.row.val record.choices with
    | none => rfl
    | some reduced =>
      have adjacent : record.row.val = (previous record.row).val + 1 := by simp only [previous]; omega
      simp only [Option.map_some, project_forward _ record.row positive]
      cases record.exchanged <;> by_cases forward : LllIterationTrace62.Forward reduced record.row <;>
        simp only [forward, ite_true, Bool.false_eq_true, ite_false, Option.map_some, Option.map_none,
          projectNext, project_exchange _ (previous record.row) record.row adjacent]
  · simp only [positive, ite_false, Option.map_none]

theorem round_lifts {m n : Nat} (state : State m n) (record : Round m) (target : Tables m × Nat)
    (accepted : round (project state) record = some target) :
    ∃ next : State m n × Nat, LllIterationTrace62.check state record = some next ∧ projectNext next = target := by
  rw [← project_round] at accepted
  exact Option.map_eq_some_iff.mp accepted

end Cryptopals.LllDecisionTables62
