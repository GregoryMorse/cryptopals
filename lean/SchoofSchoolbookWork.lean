import SchoofSchoolbookBounds

set_option autoImplicit false

/-! Arithmetic-core bit work of the signed schoolbook source loops.
Each integer multiplication/addition is charged by squared combined
operand bit lengths. Loop administration is charged separately. Native
allocation, compiler behavior and asymptotic prime density are not modeled. -/
namespace Cryptopals.SchoofSchoolbookWork

open SchoofIntBridge IntegerCoefficientMass SchoofSchoolbookBounds

def charge (left right : Int) : Nat := (left.natAbs.size + right.natAbs.size + 1) ^ 2
def updateCost (value lead coefficient : Int) : Nat :=
  charge lead coefficient + charge value (lead * coefficient) + 5
def updateBudget (bits : Nat) : Nat := 2 * (2 * bits + 1) ^ 2 + 5

def rowCost (values coefficients : List Int) (start : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length) : Nat :=
  match coefficients with
  | [] => 1
  | coefficient :: rest =>
      let within : start < values.length := by simp only [List.length_cons] at fits; omega
      let updated := addIntegerCoefficient values start (lead * coefficient) within
      updateCost (values.get ⟨start, within⟩) lead coefficient +
        rowCost updated rest (start + 1) lead (by
          simp only [updated, addIntegerCoefficient, List.length_set]
          simp only [List.length_cons] at fits
          omega)

def rowsCost (skip : Bool) (values left right : List Int) (start : Nat)
    (fits : start + left.length + right.length ≤ values.length + 1) : Nat :=
  match left with
  | [] => 1
  | coefficient :: rest =>
      let rowFits : start + right.length ≤ values.length := by simp only [List.length_cons] at fits; omega
      let updated := accumulateIntegerRow values right start coefficient rowFits
      (if skip && coefficient == 0 then 0 else rowCost values right start coefficient rowFits) + 3 +
        rowsCost skip updated rest right (start + 1) (by
          rw [accumulateIntegerRow_length]
          simp only [List.length_cons] at fits
          omega)

def updates (skip : Bool) : List Int → Nat → Nat
  | [], _ => 0
  | coefficient :: rest, width =>
      (if skip && coefficient == 0 then 0 else width) + updates skip rest width

def nonzeroRows : List Int → Nat
  | [] => 0
  | coefficient :: rest => (if coefficient = 0 then 0 else 1) + nonzeroRows rest

theorem python_zero_row_cost (values rest right : List Int) (start : Nat)
    (fits : start + (0 :: rest).length + right.length ≤ values.length + 1) :
    rowsCost true values (0 :: rest) right start fits =
      3 + rowsCost true values rest right (start + 1) (by simp only [List.length_cons] at fits; omega) := by
  simp only [rowsCost, beq_self_eq_true, Bool.true_and, ↓reduceIte, Nat.zero_add,
    accumulateIntegerRow_zero_lead]

theorem csharp_updates (left : List Int) (width : Nat) : updates false left width = left.length * width := by
  induction left with
  | nil => simp only [updates, List.length_nil, Nat.zero_mul]
  | cons coefficient rest ih => simp only [updates, Bool.false_and, Bool.false_eq_true,
      ↓reduceIte, List.length_cons, Nat.add_mul, Nat.one_mul, ih, Nat.add_comm]

theorem python_updates (left : List Int) (width : Nat) : updates true left width = nonzeroRows left * width := by
  induction left with
  | nil => simp only [updates, nonzeroRows, Nat.zero_mul]
  | cons coefficient rest ih =>
      simp only [updates, Bool.true_and, beq_iff_eq, nonzeroRows, ih, Nat.add_mul]
      split_ifs <;> simp only [Nat.zero_mul, Nat.one_mul]

theorem nonzero_rows_bound (left : List Int) : nonzeroRows left ≤ left.length := by
  induction left with
  | nil => exact Nat.le_refl 0
  | cons coefficient rest ih => simp only [nonzeroRows, List.length_cons]; split_ifs <;> omega

theorem updates_bound (skip : Bool) (left : List Int) (width : Nat) : updates skip left width ≤ left.length * width := by
  cases skip
  · exact (csharp_updates left width).le
  · rw [python_updates]; exact Nat.mul_le_mul_right width (nonzero_rows_bound left)

theorem charge_bound (left right : Int) (bits : Nat)
    (leftBound : left.natAbs < 2 ^ bits) (rightBound : right.natAbs < 2 ^ bits) :
    charge left right ≤ (2 * bits + 1) ^ 2 := by
  have leftSize := Nat.size_le.mpr leftBound
  have rightSize := Nat.size_le.mpr rightBound
  unfold charge
  nlinarith

theorem update_cost_bound (values : List Int) (index bits : Nat) (lead coefficient : Int)
    (within : index < values.length) (leadBound : lead.natAbs < 2 ^ bits)
    (coefficientBound : coefficient.natAbs < 2 ^ bits)
    (envelope : mass values + (lead * coefficient).natAbs < 2 ^ bits) :
    updateCost (values.get ⟨index, within⟩) lead coefficient ≤ updateBudget bits := by
  have valueBound := (get_bound values index within).trans_lt (show mass values < 2 ^ bits by omega)
  have productBound : (lead * coefficient).natAbs < 2 ^ bits := by omega
  have multiply := charge_bound lead coefficient bits leadBound coefficientBound
  have add := charge_bound _ (lead * coefficient) bits valueBound productBound
  unfold updateCost updateBudget
  simp only [List.get_eq_getElem]
  omega

theorem row_cost_bound (values coefficients : List Int) (start bits : Nat) (lead : Int)
    (fits : start + coefficients.length ≤ values.length)
    (leadBound : lead.natAbs < 2 ^ bits) (coefficientBound : mass coefficients < 2 ^ bits)
    (envelope : mass values + lead.natAbs * mass coefficients < 2 ^ bits) :
    rowCost values coefficients start lead fits ≤ coefficients.length * updateBudget bits + 1 := by
  induction coefficients generalizing values start with
  | nil => simp only [rowCost, List.length_nil, Nat.zero_mul, Nat.zero_add, le_refl]
  | cons coefficient rest ih =>
      have within : start < values.length := by simp only [List.length_cons] at fits; omega
      let updated := addIntegerCoefficient values start (lead * coefficient) within
      have remaining : start + 1 + rest.length ≤ updated.length := by
        simp only [updated, addIntegerCoefficient, List.length_set]
        simp only [List.length_cons] at fits
        omega
      have coefficientSmall : coefficient.natAbs < 2 ^ bits := by rw [mass] at coefficientBound; omega
      have restSmall : mass rest < 2 ^ bits := by rw [mass] at coefficientBound; omega
      have productSmall : mass values + (lead * coefficient).natAbs < 2 ^ bits := by
        rw [Int.natAbs_mul]
        simp only [mass, Nat.mul_add] at envelope
        omega
      have now := update_cost_bound values start bits lead coefficient within leadBound coefficientSmall productSmall
      have changed := update_mass values start (lead * coefficient) within
      have laterEnvelope : mass updated + lead.natAbs * mass rest < 2 ^ bits := by
        dsimp only [updated]
        simp only [Int.natAbs_mul] at changed
        simp only [mass, Nat.mul_add] at envelope
        omega
      have later := ih updated (start + 1) remaining restSmall laterEnvelope
      change updateCost _ lead coefficient + rowCost updated rest (start + 1) lead remaining ≤ _
      simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem rows_cost_bound (skip : Bool) (values left right : List Int) (start bits : Nat)
    (fits : start + left.length + right.length ≤ values.length + 1)
    (leftBound : mass left < 2 ^ bits) (rightBound : mass right < 2 ^ bits)
    (envelope : mass values + mass left * mass right < 2 ^ bits) :
    rowsCost skip values left right start fits ≤ left.length * (right.length * updateBudget bits + 4) + 1 := by
  induction left generalizing values start with
  | nil => simp only [rowsCost, List.length_nil, Nat.zero_mul, Nat.zero_add, le_refl]
  | cons coefficient rest ih =>
      have rowFits : start + right.length ≤ values.length := by simp only [List.length_cons] at fits; omega
      let updated := accumulateIntegerRow values right start coefficient rowFits
      have remaining : start + 1 + rest.length + right.length ≤ updated.length + 1 := by
        rw [accumulateIntegerRow_length]
        simp only [List.length_cons] at fits
        omega
      have coefficientSmall : coefficient.natAbs < 2 ^ bits := by rw [mass] at leftBound; omega
      have restSmall : mass rest < 2 ^ bits := by rw [mass] at leftBound; omega
      have rowEnvelope : mass values + coefficient.natAbs * mass right < 2 ^ bits := by
        simp only [mass, Nat.add_mul] at envelope
        omega
      have now := row_cost_bound values right start bits coefficient rowFits coefficientSmall rightBound rowEnvelope
      have changed := row_mass values right start coefficient rowFits
      have laterEnvelope : mass updated + mass rest * mass right < 2 ^ bits := by
        dsimp only [updated]
        simp only [mass, Nat.add_mul] at envelope
        omega
      have later := ih updated (start + 1) remaining restSmall laterEnvelope
      change (if skip && coefficient == 0 then 0 else rowCost values right start coefficient rowFits) + 3 +
        rowsCost skip updated rest right (start + 1) remaining ≤ _
      simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
      split_ifs <;> omega

def inputBits (left right : List Int) : Nat :=
  (mass left + mass right + mass left * mass right + 1).size

theorem input_envelope (left right : List Int) :
    mass left < 2 ^ inputBits left right ∧ mass right < 2 ^ inputBits left right ∧
      mass left * mass right < 2 ^ inputBits left right := by
  have within := Nat.lt_size_self (mass left + mass right + mass left * mass right + 1)
  unfold inputBits
  omega

def convolutionCost (skip : Bool) : List Int → List Int → Nat
  | [], _ => 0
  | _, [] => 0
  | first :: rest, second :: others =>
      rowsCost skip (List.replicate (rest.length + others.length + 1) 0)
        (first :: rest) (second :: others) 0 (by simp only [List.length_replicate, List.length_cons]; omega)

def convolutionBudget (left right : List Int) : Nat :=
  left.length * (right.length * updateBudget (inputBits left right) + 4) + 1

theorem convolution_cost_bound (skip : Bool) (left right : List Int) :
    convolutionCost skip left right ≤ convolutionBudget left right := by
  cases left with
  | nil => exact Nat.zero_le _
  | cons first rest =>
      cases right with
      | nil => exact Nat.zero_le _
      | cons second others =>
          obtain ⟨leftBound, rightBound, productBound⟩ := input_envelope (first :: rest) (second :: others)
          exact rows_cost_bound skip (List.replicate (rest.length + others.length + 1) 0)
            (first :: rest) (second :: others) 0 _ (by simp only [List.length_replicate, List.length_cons]; omega)
            leftBound rightBound (by simpa only [mass_replicate_zero, Nat.zero_add] using productBound)

def normalizationCost (p : Nat) (values : List Int) : Nat :=
  (values.map (fun value => (value.natAbs.size + p.size + 1) ^ 2 + 2)).sum + 1

theorem normalization_cost_bound (p bits : Nat) (values : List Int) (envelope : mass values < 2 ^ bits) :
    normalizationCost p values ≤ values.length * ((bits + p.size + 1) ^ 2 + 2) + 1 := by
  induction values with
  | nil => simp only [normalizationCost, List.map_nil, List.sum_nil, List.length_nil, Nat.zero_mul, Nat.zero_add, le_refl]
  | cons value rest ih =>
      have valueSmall : value.natAbs < 2 ^ bits := by simp only [mass] at envelope; omega
      have restSmall : mass rest < 2 ^ bits := by simp only [mass] at envelope; omega
      have sizeBound := Nat.size_le.mpr valueSmall
      have squareBound : (value.natAbs.size + p.size + 1) ^ 2 ≤ (bits + p.size + 1) ^ 2 :=
        Nat.pow_le_pow_left (by omega) 2
      have later := ih restSmall
      simp only [normalizationCost, List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul] at *
      omega

def normalizedCost (skip : Bool) (p : Nat) (left right : List Int) : Nat :=
  convolutionCost skip left right + normalizationCost p (convolution left right)

def normalizedBudget (p : Nat) (left right : List Int) : Nat :=
  convolutionBudget left right +
    (left.length + right.length) * ((inputBits left right + p.size + 1) ^ 2 + 2) + 1

theorem normalized_cost_bound (skip : Bool) (p : Nat) (left right : List Int) :
    normalizedCost skip p left right ≤ normalizedBudget p left right := by
  have loop := convolution_cost_bound skip left right
  have normalize := normalization_cost_bound p (inputBits left right) (convolution left right)
    ((convolution_mass left right).trans_lt (input_envelope left right).2.2)
  have lengthBound : (convolution left right).length ≤ left.length + right.length := by
    rw [convolution_length]
    split_ifs <;> omega
  have sizeCost := Nat.mul_le_mul_right ((inputBits left right + p.size + 1) ^ 2 + 2) lengthBound
  unfold normalizedCost normalizedBudget
  omega

end Cryptopals.SchoofSchoolbookWork
