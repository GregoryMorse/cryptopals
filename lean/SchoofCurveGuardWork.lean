import SchoofDivisionBaseExpressions
import SchoofCrtStepWork
import QuadraticTwistCount

set_option autoImplicit false

/-! Raw signed short-Weierstrass discriminant arithmetic and post-primality
input guards. Fixed powers use the explicit repeated-product math route.
The source primality predicate's work is a separate counter/search term;
no theorem about a platform's arbitrary-precision power implementation is
claimed. Accepted guards derive the geometric ellipticity instance. -/
namespace Cryptopals.SchoofCurveGuardWork

open SchoofSchoolbookWork SchoofDivisionBaseExpressions

def discriminant (a b : Int) : Int := 4 * a ^ 3 + 27 * b ^ 2

def operations (a b : Int) : List (Int × Int) :=
  [(a, a), (a * a, a), (4, a ^ 3), (b, b), (27, b ^ 2), (4 * a ^ 3, 27 * b ^ 2)]

def reachedValues (a b : Int) : List Int :=
  [a, b, 0, 4, 5, 27, a * a, a ^ 3, 4 * a ^ 3, b ^ 2, 27 * b ^ 2, discriminant a b]

def height (inputHeight fieldHeight : Nat) : Nat := 3 * inputHeight + fieldHeight + 6

theorem discriminant_manual (a b : Int) :
    discriminant a b = 4 * ((a * a) * a) + 27 * (b * b) := by
  unfold discriminant
  ring

theorem raw_bounds (a b : Int) (inputHeight : Nat)
    (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    ∀ value ∈ reachedValues a b, value.natAbs.size ≤ 3 * inputHeight + 6 := by
  have aa := mixed_product_bits a a inputHeight inputHeight ha ha
  have aaa := cube_bits a inputHeight ha
  have first := mixed_product_bits 4 (a ^ 3) 3 (3 * inputHeight) (by decide) aaa
  have bb : (b ^ 2).natAbs.size ≤ 2 * inputHeight := by
    simpa only [pow_two, two_mul] using mixed_product_bits b b inputHeight inputHeight hb hb
  have second := mixed_product_bits 27 (b ^ 2) 5 (2 * inputHeight) (by decide) bb
  have total := signed_sum_bits (4 * a ^ 3) (27 * b ^ 2) (3 + 3 * inputHeight) (5 + 2 * inputHeight) first second
  intro value member
  simp only [reachedValues, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    (try change 0 ≤ 3 * inputHeight + 6) <;>
    (try change 3 ≤ 3 * inputHeight + 6) <;>
    (try change 5 ≤ 3 * inputHeight + 6) <;>
    (try change (4 * a ^ 3 + 27 * b ^ 2).natAbs.size ≤ 3 * inputHeight + 6) <;> omega

theorem operation_bounds (a b : Int) (inputHeight : Nat)
    (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    ∀ op ∈ operations a b, op.1.natAbs.size ≤ 3 * inputHeight + 6 ∧
      op.2.natAbs.size ≤ 3 * inputHeight + 6 := by
  have all := raw_bounds a b inputHeight ha hb
  intro op member
  simp only [operations, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl <;>
    constructor <;> apply all <;> simp [reachedValues]

def discriminantCost (p : Nat) (a b : Int) : Nat :=
  SchoofDivisionBaseExpressions.cost (operations a b) 16 + charge (discriminant a b) p +
    charge p p + charge (discriminant a b % (p : Int)) 0 + 8

def discriminantBudget (inputHeight fieldHeight : Nat) : Nat :=
  9 * (2 * height inputHeight fieldHeight + 1) ^ 2 + 24

theorem discriminant_cost_bound (p inputHeight fieldHeight : Nat) (positive : 0 < p)
    (within : p < 2 ^ fieldHeight) (a b : Int)
    (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    discriminantCost p a b ≤ discriminantBudget inputHeight fieldHeight := by
  have reached := operation_bounds a b inputHeight ha hb
  have summed := SchoofSubtractionRowWork.sum_map_bound (operations a b)
    (fun op => charge op.1 op.2) ((2 * height inputHeight fieldHeight + 1) ^ 2) (by
      intro op member
      exact SchoofCrtStepWork.charge_bound _ _ _ (by have := (reached op member).1; unfold height; omega)
        (by have := (reached op member).2; unfold height; omega))
  have raw := raw_bounds a b inputHeight ha hb (discriminant a b) (by simp [reachedValues])
  have pBits : (p : Int).natAbs.size ≤ fieldHeight := by simpa only [Int.natAbs_natCast] using Nat.size_le.mpr within
  have canonical : 0 ≤ discriminant a b % (p : Int) ∧ discriminant a b % (p : Int) < (p : Int) :=
    ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ (by omega)⟩
  have residue := SchoofCrtStepWork.canonical_bits _ p fieldHeight canonical (Nat.size_le.mpr within)
  have c1 := SchoofCrtStepWork.charge_bound (discriminant a b) p (height inputHeight fieldHeight)
    (by unfold height; omega) (by unfold height; omega)
  have c2 := SchoofCrtStepWork.charge_bound p p (height inputHeight fieldHeight)
    (by unfold height; omega) (by unfold height; omega)
  have c3 := SchoofCrtStepWork.charge_bound (discriminant a b % (p : Int)) 0 (height inputHeight fieldHeight)
    (by unfold height; omega) (by simp)
  change charge (discriminant a b) p ≤ (2 * height inputHeight fieldHeight + 1) ^ 2 at c1
  change charge (p : Int) p ≤ (2 * height inputHeight fieldHeight + 1) ^ 2 at c2
  change charge (discriminant a b % (p : Int)) 0 ≤ (2 * height inputHeight fieldHeight + 1) ^ 2 at c3
  rw [show (operations a b).length = 6 from rfl] at summed
  unfold discriminantCost discriminantBudget SchoofDivisionBaseExpressions.cost
  change _ ≤ _ at summed
  omega

def accepts (p : Nat) (a b : Int) : Bool :=
  if p < 5 then false else decide (discriminant a b % (p : Int) ≠ 0)

theorem accepted_conditions (p : Nat) (a b : Int) (accepted : accepts p a b = true) :
    5 ≤ p ∧ discriminant a b % (p : Int) ≠ 0 := by
  unfold accepts at accepted
  split at accepted
  · contradiction
  next large => simpa only [decide_eq_true_eq] using And.intro (by omega : 5 ≤ p) accepted

def cost (p : Nat) (a b : Int) : Nat :=
  charge p 5 + 3 + if p < 5 then 0 else discriminantCost p a b

def budget (inputHeight fieldHeight : Nat) : Nat :=
  (fieldHeight + 4) ^ 2 + 3 + discriminantBudget inputHeight fieldHeight

theorem cost_bound (p inputHeight fieldHeight : Nat) (within : p < 2 ^ fieldHeight)
    (a b : Int) (ha : a.natAbs.size ≤ inputHeight) (hb : b.natAbs.size ≤ inputHeight) :
    cost p a b ≤ budget inputHeight fieldHeight := by
  have check := SchoofSubtractionRowWork.charge_of_sizes (p : Int) 5 fieldHeight 3
    (by simpa only [Int.natAbs_natCast] using Nat.size_le.mpr within) (by decide)
  simp only [show fieldHeight + 3 + 1 = fieldHeight + 4 by omega] at check
  unfold cost budget
  split
  · omega
  next large =>
    have actual := discriminant_cost_bound p inputHeight fieldHeight (by omega) within a b ha hb
    omega

theorem curve_discriminant {K : Type*} [Field K] (a b : K) :
    (QuadraticTwistCount.shortCurve a b).Δ = -16 * (4 * a ^ 3 + 27 * b ^ 2) := by
  simp [QuadraticTwistCount.shortCurve, WeierstrassCurve.Δ, WeierstrassCurve.b₂,
    WeierstrassCurve.b₄, WeierstrassCurve.b₆, WeierstrassCurve.b₈]
  ring

theorem accepted_isElliptic (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (accepted : accepts p a b = true) :
    (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic := by
  obtain ⟨large, nonzero⟩ := accepted_conditions p a b accepted
  have two : (2 : ZMod p) ≠ 0 := by
    intro zero
    have divides := (ZMod.natCast_eq_zero_iff 2 p).mp zero
    have bound := Nat.le_of_dvd (by decide : 0 < 2) divides
    omega
  have sixteen : (-16 : ZMod p) ≠ 0 := by
    have positive := pow_ne_zero 4 two
    norm_num at positive ⊢
    exact positive
  have castNonzero : (discriminant a b : ZMod p) ≠ 0 := by
    intro zero
    have divides := (ZMod.intCast_zmod_eq_zero_iff_dvd (discriminant a b) p).mp zero
    exact nonzero (Int.emod_eq_zero_of_dvd divides)
  rw [WeierstrassCurve.isElliptic_iff, isUnit_iff_ne_zero, curve_discriminant]
  apply mul_ne_zero sixteen
  simpa only [discriminant, Int.cast_add, Int.cast_mul, Int.cast_ofNat, Int.cast_pow] using castNonzero

theorem elliptic_accepted (p : Nat) [Fact (Nat.Prime p)] (large : 5 ≤ p) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic] :
    accepts p a b = true := by
  have deltaNonzero := (WeierstrassCurve.isUnit_Δ
    (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p))).ne_zero
  have nonzero : discriminant a b % (p : Int) ≠ 0 := by
    intro zero
    have castZero : (discriminant a b : ZMod p) = 0 := by
      rw [← SchoofIntBridge.cast_mod p (discriminant a b), zero, Int.cast_zero]
    have cubicZero : 4 * (a : ZMod p) ^ 3 + 27 * (b : ZMod p) ^ 2 = 0 := by
      simpa only [discriminant, Int.cast_add, Int.cast_mul, Int.cast_ofNat, Int.cast_pow] using castZero
    apply deltaNonzero
    rw [curve_discriminant, cubicZero, mul_zero]
  simp only [accepts, show ¬p < 5 by omega, ↓reduceIte, decide_eq_true_eq]
  exact nonzero

theorem acceptance_iff_elliptic (p : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    accepts p a b = true ↔ 5 ≤ p ∧
      (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic := by
  constructor
  · intro accepted
    exact ⟨(accepted_conditions p a b accepted).1, accepted_isElliptic p a b accepted⟩
  · rintro ⟨large, elliptic⟩
    let := elliptic
    exact elliptic_accepted p large a b

end Cryptopals.SchoofCurveGuardWork
