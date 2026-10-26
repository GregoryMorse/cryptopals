import SchoofKaratsubaRecursiveWork
import SchoofKaratsubaReachable
import SchoofCoefficientBitBudget

set_option autoImplicit false

/-! Constant-free complete fast-convolution arithmetic budgets. The global
quadratic bound covers unbalanced schoolbook fallbacks; the three-branch
bound is specialized to equal lengths. Final normalization is included. -/
namespace Cryptopals.SchoofKaratsubaBitBudget

open IntegerCoefficientMass SchoofSchoolbookWork SchoofKaratsubaSource SchoofKaratsubaEnvelope
open SchoofKaratsubaNodeWork SchoofKaratsubaRecursiveWork SchoofKaratsubaRecurrence
open SchoofCoefficientBitBudget SchoofKaratsubaReachable

theorem height_binary (depth leftBits rightBits : Nat) (left right : List Int)
    (leftBound : mass left < 2 ^ leftBits) (rightBound : mass right < 2 ^ rightBits) :
    height depth left right < 2 ^ (leftBits + rightBits + 3 * (depth+1) + 1) := by
  have powers := Nat.pow_le_pow_left (by decide : 5 ≤ 8) (depth+1)
  have product := Nat.mul_le_mul (show mass left+1 ≤ 2^leftBits by omega)
    (show mass right+1 ≤ 2^rightBits by omega)
  have combined := Nat.mul_le_mul powers product
  have exactPower : (8:Nat)^(depth+1) * (2^leftBits * 2^rightBits) =
      2 ^ (leftBits + rightBits + 3*(depth+1)) := by
    rw [show (8:Nat)=2^3 by decide,← pow_mul,← pow_add,← pow_add]
    congr 1
    omega
  rw [exactPower] at combined
  exact combined.trans_lt (Nat.pow_lt_pow_right (by decide) (by omega))

def depth (left right : List Int) : Nat := (max left.length right.length).size

def bits (left right : List Int) (leftBits rightBits : Nat) : Nat :=
  left.length.size + right.length.size + leftBits + rightBits + 3 * (depth left right + 1) + 1

theorem source_envelope (left right : List Int) (leftBits rightBits : Nat)
    (leftBound : ∀ value ∈ left, value.natAbs < 2^leftBits)
    (rightBound : ∀ value ∈ right, value.natAbs < 2^rightBits) :
    height (depth left right) left right < 2 ^ bits left right leftBits rightBits := by
  have bound := height_binary (depth left right) _ _ left right
    (mass_binary left leftBits leftBound) (mass_binary right rightBits rightBound)
  simpa only [bits,Nat.add_assoc,Nat.add_left_comm,Nat.add_comm] using bound

theorem source_depth (left right : List Int) : max left.length right.length ≤ 2 ^ depth left right :=
  (Nat.lt_size_self _).le

theorem output_coefficient_bits (left right : List Int) (leftBits rightBits : Nat)
    (leftBound : ∀ value ∈ left, value.natAbs < 2^leftBits)
    (rightBound : ∀ value ∈ right, value.natAbs < 2^rightBits)
    (value : Int) (member : value ∈ run left right) : value.natAbs.size ≤ bits left right leftBits rightBits :=
  coefficient_binary_bound _ _ ((result_height _ _ _ (source_depth left right)).trans
    (source_envelope left right leftBits rightBits leftBound rightBound)) value member

def normalizedCost (skip : Bool) (p : Nat) (left right : List Int) : Nat :=
  cost skip left right + normalizationCost p (run left right)

def quadraticBudget (p : Nat) (left right : List Int) (leftBits rightBits : Nat) : Nat :=
  let b := bits left right leftBits rightBits
  64 * (max left.length right.length + 1)^2 * unit b +
    (left.length + right.length) * ((b + p.size + 1)^2 + 2) + 1

def equalBudget (p : Nat) (left right : List Int) (leftBits rightBits : Nat) : Nat :=
  let b := bits left right leftBits rightBits
  5104 * 3 ^ depth left right * unit b +
    (left.length + right.length) * ((b + p.size + 1)^2 + 2) + 1

theorem normalization_bound (p : Nat) (left right : List Int) (leftBits rightBits : Nat)
    (leftBound : ∀ value ∈ left, value.natAbs < 2^leftBits)
    (rightBound : ∀ value ∈ right, value.natAbs < 2^rightBits) :
    normalizationCost p (run left right) ≤
      (left.length + right.length) * ((bits left right leftBits rightBits + p.size + 1)^2 + 2) + 1 := by
  have result := (result_height _ _ _ (source_depth left right)).trans
    (source_envelope left right leftBits rightBits leftBound rightBound)
  have normalized := normalization_cost_bound p _ (run left right) result
  have lengthBound := SchoofKaratsubaShape.span_bound left.length right.length
  rw [← run_length] at lengthBound
  have multiplied := Nat.mul_le_mul_right ((bits left right leftBits rightBits + p.size + 1)^2+2) lengthBound
  omega

theorem complete_quadratic_budget (skip : Bool) (p : Nat) (left right : List Int) (leftBits rightBits : Nat)
    (leftBound : ∀ value ∈ left, value.natAbs < 2^leftBits)
    (rightBound : ∀ value ∈ right, value.natAbs < 2^rightBits) :
    normalizedCost skip p left right ≤ quadraticBudget p left right leftBits rightBits := by
  have raw := cost_quadratic skip _ left right _ (source_depth left right)
    (source_envelope left right leftBits rightBits leftBound rightBound)
  have normalize := normalization_bound p left right leftBits rightBits leftBound rightBound
  unfold normalizedCost quadraticBudget
  dsimp only
  omega

theorem complete_equal_budget (skip : Bool) (p : Nat) (left right : List Int) (leftBits rightBits : Nat)
    (equal : left.length=right.length)
    (leftBound : ∀ value ∈ left, value.natAbs < 2^leftBits)
    (rightBound : ∀ value ∈ right, value.natAbs < 2^rightBits) :
    normalizedCost skip p left right ≤ equalBudget p left right leftBits rightBits := by
  have raw := cost_equal_geometric skip _ left right _ equal (source_depth left right)
    (source_envelope left right leftBits rightBits leftBound rightBound)
  have normalize := normalization_bound p left right leftBits rightBits leftBound rightBound
  unfold normalizedCost equalBudget
  dsimp only
  omega

theorem reachable_output_bits (rootLeft rootRight left right : List Int) (leftBits rightBits : Nat)
    (leftBound : ∀ value ∈ rootLeft, value.natAbs < 2^leftBits)
    (rightBound : ∀ value ∈ rootRight, value.natAbs < 2^rightBits)
    (reached : Reached rootLeft rootRight left right) (value : Int) (member : value ∈ run left right) :
    value.natAbs.size ≤ bits rootLeft rootRight leftBits rightBits := by
  have output := reached_result_mass rootLeft rootRight left right (depth rootLeft rootRight) reached (source_depth _ _)
  have strict := root_factor_height (depth rootLeft rootRight) rootLeft rootRight
  have massBound : mass (run left right) < height (depth rootLeft rootRight) rootLeft rootRight := by omega
  exact coefficient_binary_bound _ _ (massBound.trans (source_envelope rootLeft rootRight leftBits rightBits leftBound rightBound)) value member

end Cryptopals.SchoofKaratsubaBitBudget
