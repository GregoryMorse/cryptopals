import SchoofCanonicalCoefficients

set_option autoImplicit false

/-! The literal canonical multiply/subtract/mod row. The generated trace
contains each reached old cell; no external trace or height certificate
is supplied. Signed normalized modulo is one arithmetic primitive. -/
namespace Cryptopals.SchoofSubtractionRowWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSchoolbookWork

structure Operation where
  index : Nat
  value : Int
  lead : Int
  coefficient : Int

def operations (p : Nat) (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) : List Operation :=
  match coefficients with
  | [] => []
  | coefficient :: rest =>
      let within : start < values.length := by simp only [List.length_cons] at fits; omega
      let updated := subtractIntegerCoefficient p values start (lead*coefficient) within
      ⟨start,values.get ⟨start,within⟩,lead,coefficient⟩ ::
        operations p updated rest (start+1) lead (by
          simp only [updated,subtractIntegerCoefficient,List.length_set]
          simp only [List.length_cons] at fits
          omega)

def operationCost (p : Nat) (operation : Operation) : Nat :=
  charge operation.lead operation.coefficient + charge operation.value (operation.lead*operation.coefficient) +
    charge (operation.value-operation.lead*operation.coefficient) p + 7

def rowCost (p : Nat) (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) : Nat :=
  ((operations p values coefficients start lead fits).map (operationCost p)).sum + 1

def updateBudget (bits : Nat) : Nat := (2*bits+1)^2 + 2*(3*bits+1)^2 + 7

theorem operation_count (p : Nat) (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) :
    (operations p values coefficients start lead fits).length = coefficients.length := by
  induction coefficients generalizing values start with
  | nil => rfl
  | cons coefficient rest ih => simp only [operations,List.length_cons,ih]

theorem operations_canonical (p : Nat) (positive : 0<p) (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) (valid : Canonical p values)
    (coefficientValid : Canonical p coefficients) (leadValid : Cell p lead) :
    ∀ operation ∈ operations p values coefficients start lead fits,
      Cell p operation.value ∧ Cell p operation.lead ∧ Cell p operation.coefficient := by
  induction coefficients generalizing values start with
  | nil => intro operation member; cases member
  | cons coefficient rest ih =>
      have within : start < values.length := by simp only [List.length_cons] at fits; omega
      let updated := subtractIntegerCoefficient p values start (lead*coefficient) within
      have remaining : start+1+rest.length ≤ updated.length := by
        simp only [updated,subtractIntegerCoefficient,List.length_set]
        simp only [List.length_cons] at fits
        omega
      have nextValid : Canonical p updated :=
        row_canonical p positive values [coefficient] start lead (by simp only [List.length_singleton]; omega) valid
      intro operation member
      change operation ∈ _ :: operations p updated rest (start+1) lead remaining at member
      rcases List.mem_cons.mp member with same | later
      · subst operation
        exact ⟨get_cell p values start within valid,leadValid,coefficientValid coefficient List.mem_cons_self⟩
      · exact ih updated (start+1) remaining nextValid
          (fun value member => coefficientValid value (List.mem_cons_of_mem coefficient member)) operation later

theorem operation_indices (p : Nat) (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) :
    ∀ operation ∈ operations p values coefficients start lead fits, operation.index < values.length := by
  induction coefficients generalizing values start with
  | nil => intro operation member; cases member
  | cons coefficient rest ih =>
      have within : start < values.length := by simp only [List.length_cons] at fits; omega
      let updated := subtractIntegerCoefficient p values start (lead*coefficient) within
      have remaining : start+1+rest.length ≤ updated.length := by
        simp only [updated,subtractIntegerCoefficient,List.length_set]
        simp only [List.length_cons] at fits
        omega
      intro operation member
      change operation ∈ _ :: operations p updated rest (start+1) lead remaining at member
      rcases List.mem_cons.mp member with same | later
      · subst operation; exact within
      · have bound := ih updated (start+1) remaining operation later
        simpa only [updated,subtractIntegerCoefficient,List.length_set] using bound

theorem charge_of_sizes (left right : Int) (leftBits rightBits : Nat)
    (hl : left.natAbs.size ≤ leftBits) (hr : right.natAbs.size ≤ rightBits) :
    charge left right ≤ (leftBits+rightBits+1)^2 := by
  unfold charge
  exact Nat.pow_le_pow_left (by omega) 2

theorem operation_cost_bound (p bits : Nat) (positive : 0<p) (within : p<2^bits) (operation : Operation)
    (valid : Cell p operation.value ∧ Cell p operation.lead ∧ Cell p operation.coefficient) :
    operationCost p operation ≤ updateBudget bits := by
  obtain ⟨valueBits,leadBits,coefficientBits,productBits,differenceBits⟩ :=
    operand_bits p bits positive within operation.value operation.lead operation.coefficient valid.1 valid.2.1 valid.2.2
  have multiply := charge_of_sizes operation.lead operation.coefficient bits bits leadBits coefficientBits
  have subtract := charge_of_sizes operation.value (operation.lead*operation.coefficient) bits (2*bits) valueBits productBits
  have modulo := charge_of_sizes (operation.value-operation.lead*operation.coefficient) p (2*bits) bits differenceBits
    (Nat.size_le.mpr within)
  unfold operationCost updateBudget
  nlinarith

theorem sum_map_bound {V : Type*} (values : List V) (cost : V → Nat) (limit : Nat)
    (bounded : ∀ value ∈ values, cost value ≤ limit) : (values.map cost).sum ≤ values.length*limit := by
  induction values with
  | nil => simp only [List.map_nil,List.sum_nil,List.length_nil,Nat.zero_mul,le_refl]
  | cons value rest ih =>
      have first := bounded value List.mem_cons_self
      have later := ih (fun next member => bounded next (List.mem_cons_of_mem value member))
      simp only [List.map_cons,List.sum_cons,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem row_cost_bound (p bits : Nat) (positive : 0<p) (within : p<2^bits)
    (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start+coefficients.length ≤ values.length) (valid : Canonical p values)
    (coefficientValid : Canonical p coefficients) (leadValid : Cell p lead) :
    rowCost p values coefficients start lead fits ≤ coefficients.length*updateBudget bits+1 := by
  have each := operations_canonical p positive values coefficients start lead fits valid coefficientValid leadValid
  have bound := sum_map_bound (operations p values coefficients start lead fits) (operationCost p) (updateBudget bits)
    (fun operation member => operation_cost_bound p bits positive within operation (each operation member))
  simpa only [rowCost,operation_count] using Nat.add_le_add_right bound 1

def factorCost (p : Nat) (top inverseLead : Int) : Nat :=
  charge top inverseLead + charge (top*inverseLead) p + 4

def factorBudget (bits : Nat) : Nat := (2*bits+1)^2 + (3*bits+1)^2 + 4

theorem factor_cost_bound (p bits : Nat) (positive : 0<p) (within : p<2^bits) (top inverseLead : Int)
    (ht : Cell p top) (hi : Cell p inverseLead) : factorCost p top inverseLead ≤ factorBudget bits := by
  have topBits := Nat.size_le.mpr ((cell_nat_abs p top ht).trans within)
  have inverseBits := Nat.size_le.mpr ((cell_nat_abs p inverseLead hi).trans within)
  have product := (operand_bits p bits positive within top top inverseLead ht ht hi).2.2.2.1
  have multiply := charge_of_sizes top inverseLead bits bits topBits inverseBits
  have modulo := charge_of_sizes (top*inverseLead) p (2*bits) bits product (Nat.size_le.mpr within)
  unfold factorCost factorBudget
  nlinarith

end Cryptopals.SchoofSubtractionRowWork
