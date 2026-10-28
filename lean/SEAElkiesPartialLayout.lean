import SEAElkiesPartialStream

set_option autoImplicit false

/-! The actual low-first nested coefficient layout. Empty and zero rows
retain their original indices. Flattening is a specification view used
to relate nested source visits to the immediate arithmetic stream. -/
namespace Cryptopals.SEAElkiesPartialLayout

open SEAElkiesPartialStream

def rowCells (i : Nat) : Nat → List Int → List Cell
  | _,[] => []
  | j,coefficient::rest => ⟨i,j,coefficient⟩::rowCells i (j+1) rest

def cells : Nat → List (List Int) → List Cell
  | _,[] => []
  | i,row::rest => rowCells i 0 row++cells (i+1) rest

def cellCount : List (List Int) → Nat
  | [] => 0
  | row::rest => row.length+cellCount rest

def InputBounded (input : List (List Int)) (width bits : Nat) : Prop :=
  ∀ row∈input,row.length ≤ width ∧ ∀ coefficient∈row,coefficient.natAbs.size ≤ bits

theorem row_length (i j : Nat) (values : List Int) : (rowCells i j values).length=values.length := by
  induction values generalizing j with
  | nil => rfl
  | cons coefficient rest ih => simp only [rowCells,List.length_cons,ih]

theorem cells_length (i : Nat) (input : List (List Int)) : (cells i input).length=cellCount input := by
  induction input generalizing i with
  | nil => rfl
  | cons row rest ih => simp only [cells,List.length_append,row_length,ih,cellCount]

theorem row_member (i j : Nat) (values : List Int) (cell : Cell) (member : cell∈rowCells i j values) :
    cell.i=i ∧ j ≤ cell.j ∧ cell.j < j+values.length ∧ cell.coefficient∈values := by
  induction values generalizing j with
  | nil => cases member
  | cons coefficient rest ih =>
      rcases List.mem_cons.mp member with same | later
      · subst cell
        exact ⟨rfl,le_refl _,by simp only [List.length_cons]; omega,List.mem_cons_self⟩
      · have previous := ih (j+1) later
        exact ⟨previous.1,by omega,by simp only [List.length_cons]; omega,
          List.mem_cons_of_mem coefficient previous.2.2.2⟩

theorem cells_member (i : Nat) (input : List (List Int)) (cell : Cell) (member : cell∈cells i input) :
    i ≤ cell.i ∧ cell.i < i+input.length ∧
      ∃ row∈input,cell.j < row.length ∧ cell.coefficient∈row := by
  induction input generalizing i with
  | nil => cases member
  | cons row rest ih =>
      rcases List.mem_append.mp member with first | later
      · have entry := row_member i 0 row cell first
        refine ⟨by omega,by simp only [List.length_cons]; omega,row,List.mem_cons_self,?_,entry.2.2.2⟩
        simpa only [Nat.zero_add] using entry.2.2.1
      · have previous := ih (i+1) later
        obtain ⟨source,sourceMember,column,coefficient⟩ := previous.2.2
        exact ⟨by omega,by simp only [List.length_cons]; omega,
          source,List.mem_cons_of_mem row sourceMember,column,coefficient⟩

theorem original_bounds (input : List (List Int)) (width bits xBits yBits : Nat)
    (bounded : InputBounded input width bits) :
    SEAElkiesPartialStream.Bounded (cells 0 input) ⟨input.length,width,bits,xBits,yBits⟩ := by
  intro cell member
  have entry := cells_member 0 input cell member
  obtain ⟨row,rowMember,column,coefficient⟩ := entry.2.2
  have source := bounded row rowMember
  exact ⟨by dsimp only; omega,by dsimp only; omega,source.2 cell.coefficient coefficient⟩

theorem cell_count_bound (input : List (List Int)) (width bits : Nat) (bounded : InputBounded input width bits) :
    cellCount input ≤ input.length*width := by
  induction input with
  | nil => exact Nat.zero_le _
  | cons row rest ih =>
      have first := (bounded row List.mem_cons_self).1
      have later := ih (fun r member => bounded r (List.mem_cons_of_mem row member))
      simp only [cellCount,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem active_count_bound (config : Config) (input : List (List Int)) (width bits : Nat)
    (bounded : InputBounded input width bits) :
    activeCount config (cells 0 input) ≤ input.length*width :=
  (SEAElkiesPartialStream.active_count_bound config _).trans
    (by rw [cells_length]; exact cell_count_bound input width bits bounded)

theorem row_append (i j : Nat) (left right : List Int) :
    rowCells i j (left++right)=rowCells i j left++rowCells i (j+left.length) right := by
  induction left generalizing j with
  | nil => simp only [List.nil_append,rowCells,List.length_nil,Nat.add_zero]
  | cons coefficient rest ih =>
      simp only [List.cons_append,rowCells,ih,List.length_cons]
      rw [show j+1+rest.length=j+(rest.length+1) by omega]

theorem cells_append (i : Nat) (left right : List (List Int)) :
    cells i (left++right)=cells i left++cells (i+left.length) right := by
  induction left generalizing i with
  | nil => simp only [List.nil_append,cells,List.length_nil,Nat.add_zero]
  | cons row rest ih =>
      simp only [List.cons_append,cells,ih,List.length_cons,List.append_assoc]
      rw [show i+1+rest.length=i+(rest.length+1) by omega]

theorem empty_row_preserves_index (i : Nat) (rest : List (List Int)) :
    cells i ([]::rest)=cells (i+1) rest := rfl

theorem excessive_x_order (config : Config) (input : List (List Int)) (excessive : input.length ≤ config.dx) :
    ∀ cell∈cells 0 input,¬Selected config cell := by
  intro cell member selected
  have entry := cells_member 0 input cell member
  have lower := selected.1
  omega

theorem excessive_y_order (config : Config) (input : List (List Int)) (width bits : Nat)
    (bounded : InputBounded input width bits) (excessive : width ≤ config.dy) :
    ∀ cell∈cells 0 input,¬Selected config cell := by
  intro cell member selected
  obtain ⟨row,rowMember,column,_⟩ := (cells_member 0 input cell member).2.2
  have source := (bounded row rowMember).1
  have lower := selected.2.1
  omega

end Cryptopals.SEAElkiesPartialLayout
