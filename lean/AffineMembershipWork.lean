import AffineSignedValidation
import AffineScalarWork

set_option autoImplicit false

/-! Conservative elementary arithmetic charges for the signed-coordinate
guard. Comparisons are bounded before any polynomial work is charged.
Arbitrarily large rejected inputs retain their own width parameter; they
are not incorrectly bounded by field width alone. -/
namespace Cryptopals.AffineMembershipWork

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineIntegerHeight
open Cryptopals.AffineArithmeticWork

def residual (a b : Int) (x y : Nat) : Int :=
  (y : Int) * y - ((x : Int) * x * x + a * x + b)

def equationOperations (p : Nat) (a b : Int) (x y : Nat) : List (Int × Int) :=
  [(y, y), (x, x), ((x : Int) * x, x), (a, x),
    ((x : Int) * x * x, a * x), ((x : Int) * x * x + a * x, b),
    ((y : Int) * y, (x : Int) * x * x + a * x + b),
    (residual a b x y, p), (residual a b x y % (p : Int), 0)]

def equationFootprint (p : Nat) (a b : Int) (x y : Nat) : List Int :=
  [0, p, a, b, x, y, (x : Int) * x, (y : Int) * y,
    (x : Int) * x * x, a * x, (x : Int) * x * x + a * x,
    (x : Int) * x * x + a * x + b, residual a b x y,
    residual a b x y % (p : Int)]

theorem equation_operand_membership (p : Nat) (a b : Int) (x y : Nat) :
    ∀ operands ∈ equationOperations p a b x y,
      operands.1 ∈ equationFootprint p a b x y ∧ operands.2 ∈ equationFootprint p a b x y := by
  simp [equationOperations, equationFootprint]

theorem equation_operand_height (p : Nat) (a b : Int) (x y : Nat)
    (positive : 0 < p) (hx : x ≤ p) (hy : y ≤ p) (ha : |a| ≤ p) (hb : |b| ≤ p) :
    ∀ value ∈ equationFootprint p a b x y, |value| ≤ (magnitudeBudget p : Nat) := by
  have envelope := polynomial_envelope p
  have squareX : (x : Int) ^ 2 ≤ (p : Int) ^ 2 :=
    pow_le_pow_left₀ (by positivity) (by exact_mod_cast hx) 2
  have squareY : (y : Int) ^ 2 ≤ (p : Int) ^ 2 :=
    pow_le_pow_left₀ (by positivity) (by exact_mod_cast hy) 2
  have cubeX : (x : Int) ^ 3 ≤ (p : Int) ^ 3 :=
    pow_le_pow_left₀ (by positivity) (by exact_mod_cast hx) 3
  have product : |a * (x : Int)| ≤ (p : Int) ^ 2 := by
    rw [abs_mul, abs_of_nonneg (by positivity : 0 ≤ (x : Int))]
    have bound : (x : Int) ≤ p := by exact_mod_cast hx
    simpa only [pow_two] using mul_le_mul ha bound (by positivity) (by positivity)
  have partialSum := abs_add_le ((x : Int) * x * x) (a * x)
  have fullSum := abs_add_le ((x : Int) * x * x + a * x) b
  have result := curve_equation_expression p x y a b hx hy ha hb
  have nonzero : (p : Int) ≠ 0 := by omega
  have remainderPositive := Int.emod_nonneg (residual a b x y) nonzero
  have positiveInt : (0 : Int) < p := by exact_mod_cast positive
  have remainderSmall := Int.emod_lt_of_pos (residual a b x y) positiveInt
  have remainder : |residual a b x y % (p : Int)| ≤ p := by
    rw [abs_of_nonneg remainderPositive]
    omega
  have xBound : (x : Int) ≤ p := by exact_mod_cast hx
  have yBound : (y : Int) ≤ p := by exact_mod_cast hy
  have cubePositive : 0 ≤ (p : Int) ^ 3 := by positivity
  have squarePositive : 0 ≤ (p : Int) ^ 2 := by positivity
  norm_num [abs_mul, ← pow_two, ← pow_succ, residual] at partialSum fullSum result remainder product
  simp only [equationFootprint, List.forall_mem_cons]
  repeat' constructor
  all_goals norm_num [abs_mul, ← pow_two, ← pow_succ, residual]
  all_goals linarith

def equationCost (p : Nat) (a b : Int) (x y : Nat) : Nat :=
  ((equationOperations p a b x y).map (fun pair => charge pair.1 pair.2)).sum

theorem equation_cost_bound (p bits : Nat) (a b : Int) (x y : Nat)
    (positive : 0 < p) (within : p < 2 ^ bits)
    (hx : x ≤ p) (hy : y ≤ p) (ha : |a| ≤ p) (hb : |b| ≤ p) :
    equationCost p a b x y ≤ 9 * (6 * bits + 9) ^ 2 := by
  have each : ∀ pair ∈ equationOperations p a b x y, charge pair.1 pair.2 ≤ (6 * bits + 9) ^ 2 := by
    intro pair member
    obtain ⟨hl, hr⟩ := equation_operand_membership p a b x y pair member
    exact charge_bound _ _ bits
      (expression_binary_size p bits within _ (equation_operand_height p a b x y positive hx hy ha hb _ hl))
      (expression_binary_size p bits within _ (equation_operand_height p a b x y positive hx hy ha hb _ hr))
  exact sum_charge_bound (equationOperations p a b x y) ((6 * bits + 9) ^ 2) each

def comparisonCost (p : Nat) (x y : Int) : Nat :=
  charge x 0 + charge x p + charge y 0 + charge y p + 6

def comparisonBudget (bits : Nat) : Nat := 4 * (2 * bits + 1) ^ 2 + 6

theorem comparison_cost_bound (p bits : Nat) (x y : Int)
    (hp : p.size ≤ bits) (hx : x.natAbs.size ≤ bits) (hy : y.natAbs.size ≤ bits) :
    comparisonCost p x y ≤ comparisonBudget bits := by
  have bound (left right : Int) (hl : left.natAbs.size ≤ bits) (hr : right.natAbs.size ≤ bits) :
      charge left right ≤ (2 * bits + 1) ^ 2 := by
    unfold charge
    exact Nat.pow_le_pow_left (by omega) 2
  have zero : (0 : Int).natAbs.size ≤ bits := by simp
  have modulus : (p : Int).natAbs.size ≤ bits := by simpa using hp
  have first := bound x 0 hx zero
  have second := bound x p hx modulus
  have third := bound y 0 hy zero
  have fourth := bound y p hy modulus
  unfold comparisonCost comparisonBudget
  omega

def membership (p : Nat) (a b : Int) : Raw Int → Nat
  | none => 1
  | some (x, y) => comparisonCost p x y +
      (if 0 ≤ x ∧ x < p ∧ 0 ≤ y ∧ y < p then equationCost p a b x.toNat y.toNat else 0) + 1

def membershipBudget (bits : Nat) : Nat := comparisonBudget bits + 9 * (6 * bits + 9) ^ 2 + 1

def inputBudget (fieldBits inputBits : Nat) : Nat :=
  comparisonBudget inputBits + 9 * (6 * fieldBits + 9) ^ 2 + 1

theorem arbitrary_input_bound (p fieldBits inputBits : Nat) (a b x y : Int)
    (positive : 0 < p) (within : p < 2 ^ fieldBits)
    (hp : p.size ≤ inputBits) (hx : x.natAbs.size ≤ inputBits) (hy : y.natAbs.size ≤ inputBits)
    (ha : |a| ≤ p) (hb : |b| ≤ p) :
    membership p a b (some (x, y)) ≤ inputBudget fieldBits inputBits := by
  have comparisons := comparison_cost_bound p inputBits x y hp hx hy
  change comparisonCost p x y +
    (if 0 ≤ x ∧ x < p ∧ 0 ≤ y ∧ y < p then equationCost p a b x.toNat y.toNat else 0) + 1 ≤ _
  split
  next accepted =>
    have xBound : x.toNat ≤ p := by omega
    have yBound : y.toNat ≤ p := by omega
    have equation := equation_cost_bound p fieldBits a b x.toNat y.toNat positive within xBound yBound ha hb
    unfold inputBudget
    omega
  · unfold inputBudget; omega

theorem range_rejected_cost (p : Nat) (a b x y : Int)
    (outside : ¬ (0 ≤ x ∧ x < p ∧ 0 ≤ y ∧ y < p)) :
    membership p a b (some (x, y)) = comparisonCost p x y + 1 := by
  simp only [membership, outside, ↓reduceIte, Nat.add_zero]

variable (p : Nat) [Fact (Nat.Prime p)]

theorem point_membership_bound (a b : Int) (bits : Nat) (within : p < 2 ^ bits)
    (ha : |a| ≤ p) (hb : |b| ≤ p) (point : (curve (a : ZMod p) (b : ZMod p)).Point) :
    membership p a b (AffineSignedValidation.pointCoordinates p point) ≤ membershipBudget bits := by
  cases point with
  | zero => exact Nat.le_add_left 1 _
  | some x y onCurve =>
    have hp := Nat.size_le.2 within
    have hx : (x.val : Int).natAbs.size ≤ bits := by
      simpa only [Int.natAbs_natCast] using Nat.size_le.2 ((ZMod.val_lt x).trans within)
    have hy : (y.val : Int).natAbs.size ≤ bits := by
      simpa only [Int.natAbs_natCast] using Nat.size_le.2 ((ZMod.val_lt y).trans within)
    exact arbitrary_input_bound p bits bits a b x.val y.val (Fact.out : Nat.Prime p).pos within hp hx hy ha hb

def validatedScalar (a b : Int) (point : (curve (a : ZMod p) (b : ZMod p)).Point) (scalar : Int) : Nat :=
  membership p a b (AffineSignedValidation.pointCoordinates p point) +
    (if scalar < 0 then membership p a b (AffineSignedValidation.pointCoordinates p (-point)) else 0) +
    AffineScalarWork.signed p a (b : ZMod p) point scalar

def validatedScalarBudget (bits scalarBits : Nat) : Nat :=
  2 * membershipBudget bits + AffineScalarWork.signedBudget bits scalarBits

theorem validated_scalar_bound (a b : Int) (bits : Nat) (scalar : Int)
    (within : p < 2 ^ bits) (ha : |a| ≤ p) (hb : |b| ≤ p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) :
    validatedScalar p a b point scalar ≤ validatedScalarBudget bits scalar.natAbs.size := by
  have first := point_membership_bound p a b bits within ha hb point
  have second : (if scalar < 0 then membership p a b (AffineSignedValidation.pointCoordinates p (-point)) else 0) ≤
      membershipBudget bits := by
    split
    · exact point_membership_bound p a b bits within ha hb (-point)
    · exact Nat.zero_le _
  have core := AffineScalarWork.signed_cost_bound p a (b : ZMod p) bits scalar within ha point
  unfold validatedScalar validatedScalarBudget
  omega

def validatedAddition (a b : Int) (left right : (curve (a : ZMod p) (b : ZMod p)).Point) : Nat :=
  membership p a b (AffineSignedValidation.pointCoordinates p left) +
    membership p a b (AffineSignedValidation.pointCoordinates p right) +
    AffinePointWork.addition p a (b : ZMod p) left right +
    membership p a b (AffineSignedValidation.pointCoordinates p (left + right))

def validatedAdditionBudget (bits : Nat) : Nat := 3 * membershipBudget bits + additionBudget bits

theorem validated_addition_bound (a b : Int) (bits : Nat)
    (within : p < 2 ^ bits) (ha : |a| ≤ p) (hb : |b| ≤ p)
    (left right : (curve (a : ZMod p) (b : ZMod p)).Point) :
    validatedAddition p a b left right ≤ validatedAdditionBudget bits := by
  have first := point_membership_bound p a b bits within ha hb left
  have second := point_membership_bound p a b bits within ha hb right
  have result := point_membership_bound p a b bits within ha hb (left + right)
  have core := AffinePointWork.addition_bound p a (b : ZMod p) bits within ha left right
  unfold validatedAddition validatedAdditionBudget
  omega

omit p [Fact (Nat.Prime p)] in
theorem membership_budget_polynomial (bits : Nat) :
    membershipBudget bits = 340 * bits ^ 2 + 988 * bits + 740 := by
  unfold membershipBudget comparisonBudget
  ring

omit p [Fact (Nat.Prime p)] in
theorem validated_scalar_budget_polynomial (bits scalarBits : Nat) :
    validatedScalarBudget bits scalarBits = AffineScalarWork.signedBudget bits scalarBits +
      680 * bits ^ 2 + 1976 * bits + 1480 := by
  unfold validatedScalarBudget
  rw [membership_budget_polynomial]
  ring

omit p [Fact (Nat.Prime p)] in
theorem validated_addition_budget_polynomial (bits : Nat) :
    validatedAdditionBudget bits = 48 * bits ^ 3 + 1896 * bits ^ 2 + 5423 * bits + 4075 := by
  unfold validatedAdditionBudget
  rw [membership_budget_polynomial, addition_budget_polynomial]
  ring

end Cryptopals.AffineMembershipWork
