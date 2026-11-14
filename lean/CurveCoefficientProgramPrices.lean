import SEACoefficientRowsWork

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Monotone static height propagation for the actual scalar coefficient
programs. This compares every saved register before reduction, not just
the canonical returned coefficient. The generic program lemma is consumed
below by the source's fixed arithmetic and literal instruction lists. -/
namespace Cryptopals.CurveCoefficientProgramPrices

open SEAHeightProgram SEAClassicRawSyntax

theorem update_mono (widths caps : Widths) (next small large : Nat)
    (within : ∀ index, widths index ≤ caps index) (value : small ≤ large) :
    ∀ index, Function.update widths next small index ≤ Function.update caps next large index := by
  intro index
  by_cases equal : index=next
  · subst index; simpa only [Function.update_self] using value
  · simpa only [Function.update_of_ne equal] using within index

theorem program_heights {O S : Type} (ops : Arithmetic O S) (allowed : O → Prop)
    (height : ∀ op, allowed op → ∀ left right leftCap rightCap,
      left ≤ leftCap → right ≤ rightCap → ops.height op left right ≤ ops.height op leftCap rightCap)
    (code : List (Instruction O)) (valid : ∀ instruction ∈ code, allowed instruction.operation)
    (next : Nat) (widths caps : Widths) (within : ∀ index, widths index ≤ caps index) :
    ∀ index, propagate ops code next widths index ≤ propagate ops code next caps index := by
  induction code generalizing next widths caps with
  | nil => exact within
  | cons instruction rest ih =>
      have head := valid instruction (List.mem_cons_self ..)
      have later : ∀ i ∈ rest, allowed i.operation := fun i member => valid i (List.mem_cons_of_mem _ member)
      have raised := height instruction.operation head _ _ _ _ (within instruction.left) (within instruction.right)
      exact ih later (next+1) _ _ (update_mono widths caps next _ _ within raised)

theorem program_budget {O S : Type} (ops : Arithmetic O S) (allowed : O → Prop)
    (height : ∀ op, allowed op → ∀ left right leftCap rightCap,
      left ≤ leftCap → right ≤ rightCap → ops.height op left right ≤ ops.height op leftCap rightCap)
    (price : ∀ op, allowed op → ∀ left right leftCap rightCap,
      left ≤ leftCap → right ≤ rightCap → ops.price op left right ≤ ops.price op leftCap rightCap)
    (code : List (Instruction O)) (valid : ∀ instruction ∈ code, allowed instruction.operation)
    (next : Nat) (widths caps : Widths) (within : ∀ index, widths index ≤ caps index) :
    SEAHeightProgram.budget ops code next widths ≤ SEAHeightProgram.budget ops code next caps := by
  induction code generalizing next widths caps with
  | nil => exact Nat.le_refl _
  | cons instruction rest ih =>
      have head := valid instruction (List.mem_cons_self ..)
      have later : ∀ i ∈ rest, allowed i.operation := fun i member => valid i (List.mem_cons_of_mem _ member)
      have raised := height instruction.operation head _ _ _ _ (within instruction.left) (within instruction.right)
      have first := price instruction.operation head _ _ _ _ (within instruction.left) (within instruction.right)
      have tail := ih later (next+1) _ _ (update_mono widths caps next _ _ within raised)
      change ops.price instruction.operation (widths instruction.left) (widths instruction.right)+_+1 ≤
        ops.price instruction.operation (caps instruction.left) (caps instruction.right)+_+1
      dsimp only [instructionHeight] at tail ⊢
      omega

def scalarOperation : Operation → Prop
  | .constant _ | .neg | .add | .sub | .mul | .normalize | .inverse => True
  | _ => False

theorem scalar_height (p : Nat) (op : Operation) (allowed : scalarOperation op)
    (left right leftCap rightCap : Nat) (l : left ≤ leftCap) (r : right ≤ rightCap) :
    SEAClassicRawWork.height p op left right ≤ SEAClassicRawWork.height p op leftCap rightCap := by
  cases op <;> simp only [scalarOperation] at allowed <;> try contradiction
  all_goals dsimp only [SEAClassicRawWork.height]; gcongr

theorem inverse_input_mono (p bits cap : Nat) (within : bits ≤ cap) :
    SEAFieldInverseWork.budget p bits ≤ SEAFieldInverseWork.budget p cap := by
  have normalized := SEAFieldScalarWork.normalize_budget_mono p bits cap within
  unfold SEAFieldInverseWork.budget
  omega

theorem scalar_price (p : Nat) (op : Operation) (allowed : scalarOperation op)
    (left right leftCap rightCap : Nat) (l : left ≤ leftCap) (r : right ≤ rightCap) :
    SEAClassicRawWork.price p 0 0 0 op left right ≤ SEAClassicRawWork.price p 0 0 0 op leftCap rightCap := by
  cases op with
  | constant value => exact Nat.le_refl _
  | neg => dsimp only [SEAClassicRawWork.price]; gcongr
  | add => dsimp only [SEAClassicRawWork.price]; gcongr
  | sub => dsimp only [SEAClassicRawWork.price]; gcongr
  | mul => dsimp only [SEAClassicRawWork.price]; gcongr
  | normalize => exact Nat.add_le_add_right (SEAFieldScalarWork.normalize_budget_mono p left leftCap l) 1
  | inverse => exact Nat.add_le_add_right (inverse_input_mono p left leftCap l) 1
  | integerPower exponent => cases allowed
  | modularPower exponent => cases allowed
  | quotientPower divisor => cases allowed
  | partialDerivative dx dy => cases allowed

theorem literal_scalar_operations (row : SEACoefficientRowPrograms.Row) :
    ∀ instruction ∈ SEACoefficientRowPrograms.code row, scalarOperation instruction.operation := by
  cases row <;> simp [SEACoefficientRowPrograms.code,scalarOperation]

theorem row_heights_mono (p bits cap : Nat) (row : SEACoefficientRowPrograms.Row) (within : bits ≤ cap) :
    ∀ index, SEACoefficientRowPrograms.widths p bits row index ≤ SEACoefficientRowPrograms.widths p cap row index := by
  exact program_heights (SEACoefficientRowPrograms.runtime false p) scalarOperation
    (scalar_height p) (SEACoefficientRowPrograms.code row) (literal_scalar_operations row)
    6 (fun _ => bits) (fun _ => cap) (fun _ => within)

theorem row_budget_mono (p bits cap : Nat) (row : SEACoefficientRowPrograms.Row) (within : bits ≤ cap) :
    SEACoefficientRowPrograms.budget p bits row ≤ SEACoefficientRowPrograms.budget p cap row := by
  exact program_budget (SEACoefficientRowPrograms.runtime false p) scalarOperation
    (scalar_height p) (scalar_price p) (SEACoefficientRowPrograms.code row) (literal_scalar_operations row)
    6 (fun _ => bits) (fun _ => cap) (fun _ => within)

theorem input_bits_mono (p parameters capacity parameterCap capacityCap : Nat)
    (height : parameters ≤ parameterCap) (width : capacity ≤ capacityCap) :
    SEACoefficientRowsWork.inputBits p parameters capacity ≤ SEACoefficientRowsWork.inputBits p parameterCap capacityCap := by
  have index := Nat.size_le_size width
  have pairs := Nat.size_le_size (Nat.pow_le_pow_left (show capacity+1 ≤ capacityCap+1 by omega) 2)
  unfold SEACoefficientRowsWork.inputBits
  omega

theorem exp_input_bits_mono (p parameters capacity parameterCap capacityCap : Nat)
    (height : parameters ≤ parameterCap) (width : capacity ≤ capacityCap) :
    SEACoefficientRowsWork.expInputBits p parameters capacity ≤ SEACoefficientRowsWork.expInputBits p parameterCap capacityCap := by
  have input := input_bits_mono p parameters capacity parameterCap capacityCap height width
  have index := Nat.size_le_size width
  unfold SEACoefficientRowsWork.expInputBits
  omega

end Cryptopals.CurveCoefficientProgramPrices
