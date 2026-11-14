import Mathlib.Analysis.Asymptotics.Defs
import Mathlib.Data.Nat.Size
import Mathlib.Tactic.GCongr
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Positivity

set_option autoImplicit false
set_option Elab.async false

/-! Explicit polynomial majorants for the existing manual arithmetic
work model. Size is an original operand-bit/count envelope; it is never
an observed running time. The shifted base handles every zero input.
Constants, degrees and the unshifted threshold are retained in theorems. -/
namespace Cryptopals.CurveArithmeticPowerModel

def price (size coefficient degree : Nat) : Nat := coefficient*(size+1)^degree

def Bounded (cost size coefficient degree : Nat) : Prop := cost ≤ price size coefficient degree

theorem base_positive (size : Nat) : 1 ≤ size+1 := by omega

theorem power_degree_mono (size small large : Nat) (within : small ≤ large) :
    (size+1)^small ≤ (size+1)^large := pow_le_pow_right' (base_positive size) within

theorem price_mono (small large coefficient cap degree exponent : Nat)
    (size : small ≤ large) (constant : coefficient ≤ cap) (power : degree ≤ exponent) :
    price small coefficient degree ≤ price large cap exponent := by
  have samePower := Nat.pow_le_pow_left (Nat.add_le_add_right size 1) degree
  have morePower := power_degree_mono large degree exponent power
  unfold price
  exact Nat.mul_le_mul constant (samePower.trans morePower)

theorem constant_bound (size value : Nat) : Bounded value size value 0 := by
  simp only [Bounded,price,pow_zero,Nat.mul_one,le_refl]

theorem size_bound (size : Nat) : Bounded size size 1 1 := by
  simp only [Bounded,price,pow_one,Nat.one_mul]
  omega

theorem weaken (cost size coefficient degree cap exponent : Nat) (bounded : Bounded cost size coefficient degree)
    (constant : coefficient ≤ cap) (power : degree ≤ exponent) : Bounded cost size cap exponent :=
  bounded.trans (price_mono size size coefficient cap degree exponent (Nat.le_refl _) constant power)

theorem add (left right size a b d e : Nat) (first : Bounded left size a d) (second : Bounded right size b e) :
    Bounded (left+right) size (a+b) (max d e) := by
  have l := weaken left size a d a (max d e) first (Nat.le_refl _) (Nat.le_max_left _ _)
  have r := weaken right size b e b (max d e) second (Nat.le_refl _) (Nat.le_max_right _ _)
  unfold Bounded price at *
  calc
    left+right ≤ a*(size+1)^max d e+b*(size+1)^max d e := Nat.add_le_add l r
    _ = (a+b)*(size+1)^max d e := (Nat.add_mul _ _ _).symm

theorem multiply (left right size a b d e : Nat) (first : Bounded left size a d) (second : Bounded right size b e) :
    Bounded (left*right) size (a*b) (d+e) := by
  unfold Bounded price at *
  calc
    left*right ≤ (a*(size+1)^d)*(b*(size+1)^e) := Nat.mul_le_mul first second
    _ = (a*b)*(size+1)^(d+e) := by rw [pow_add]; ac_rfl

theorem power (cost size coefficient degree exponent : Nat) (bounded : Bounded cost size coefficient degree) :
    Bounded (cost^exponent) size (coefficient^exponent) (degree*exponent) := by
  unfold Bounded price at *
  calc
    cost^exponent ≤ (coefficient*(size+1)^degree)^exponent := Nat.pow_le_pow_left bounded exponent
    _ = coefficient^exponent*(size+1)^(degree*exponent) := by rw [mul_pow,pow_mul]

theorem subtract (left right size coefficient degree : Nat) (bounded : Bounded left size coefficient degree) :
    Bounded (left-right) size coefficient degree := (Nat.sub_le left right).trans bounded

theorem divide (cost divisor size coefficient degree : Nat) (bounded : Bounded cost size coefficient degree) :
    Bounded (cost/divisor) size coefficient degree := (Nat.div_le_self cost divisor).trans bounded

theorem bit_size (cost size coefficient degree : Nat) (bounded : Bounded cost size coefficient degree) :
    Bounded cost.size size coefficient degree :=
  (Nat.size_le.mpr (Nat.lt_two_pow_self : cost < 2^cost)).trans bounded

theorem choose (condition : Prop) [Decidable condition] (left right size coefficient degree : Nat)
    (first : Bounded left size coefficient degree) (second : Bounded right size coefficient degree) :
    Bounded (if condition then left else right) size coefficient degree := by
  split <;> assumption

theorem sum_bound {α : Type} (values : List α) (cost : α → Nat) (unit : Nat)
    (bounded : ∀ value ∈ values, cost value ≤ unit) : (values.map cost).sum ≤ values.length*unit := by
  induction values with
  | nil => simp only [List.map_nil,List.sum_nil,List.length_nil,Nat.zero_mul,le_refl]
  | cons value rest ih =>
      have first := bounded value List.mem_cons_self
      have later := ih (fun item member => bounded item (List.mem_cons_of_mem _ member))
      simp only [List.map_cons,List.sum_cons,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem loop_bound {α : Type} (values : List α) (cost : α → Nat) (size a b d e : Nat)
    (count : Bounded values.length size a d) (unit : ∀ value ∈ values, Bounded (cost value) size b e) :
    Bounded (values.map cost).sum size (a*b) (d+e) :=
  (sum_bound values cost (price size b e) unit).trans
    (multiply values.length (price size b e) size a b d e count (Nat.le_refl _))

theorem unshifted_bound (cost size coefficient degree : Nat) (bounded : Bounded cost size coefficient degree)
    (positive : 1 ≤ size) : cost ≤ (coefficient*2^degree)*size^degree := by
  have base : size+1 ≤ 2*size := by omega
  have powered := Nat.pow_le_pow_left base degree
  unfold Bounded price at bounded
  calc
    cost ≤ coefficient*(size+1)^degree := bounded
    _ ≤ coefficient*(2*size)^degree := Nat.mul_le_mul_left _ powered
    _ = (coefficient*2^degree)*size^degree := by rw [mul_pow,Nat.mul_assoc]

theorem isBigO (cost : Nat → Nat) (coefficient degree : Nat)
    (bounded : ∀ size, Bounded (cost size) size coefficient degree) :
    (fun size : Nat => (cost size : ℝ)) =O[Filter.atTop] (fun size => ((size+1 : Nat) : ℝ)^degree) := by
  apply Asymptotics.IsBigO.of_bound (coefficient : ℝ)
  apply Filter.Eventually.of_forall
  intro size
  have bound := bounded size
  unfold Bounded price at bound
  have cast : (cost size : ℝ) ≤ (coefficient : ℝ)*((size+1 : Nat) : ℝ)^degree := by exact_mod_cast bound
  simpa only [Real.norm_eq_abs,abs_of_nonneg (show (0 : Real) ≤ (cost size : Real) by positivity),
    abs_of_nonneg (show (0 : Real) ≤ ((size+1 : Nat) : Real)^degree by positivity)] using cast

end Cryptopals.CurveArithmeticPowerModel
