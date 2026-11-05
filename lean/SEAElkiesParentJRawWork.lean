import SEAFieldScalarWork
import SchoofDivisionBaseExpressions

set_option autoImplicit false
set_option Elab.async false

/-! Literal unreduced multiplication schedules for the parent's j value.
Python forms the cube first; C# associates the coefficient products to the
left. Heights and complete work follow from the original curve coefficient
and computed inverse size, before the one signed field normalization. -/
namespace Cryptopals.SEAElkiesParentJRawWork

open SchoofCrtStepWork SEAFieldScalarWork SchoofDivisionBaseExpressions

def raw (csharp : Bool) (a inverse : Int) : Int :=
  if csharp then 6912*a*a*a*inverse else 6912*a^3*inverse

def operations (csharp : Bool) (a inverse : Int) : List (Int × Int) :=
  if csharp then [(1728,4),(6912,a),(6912*a,a),(6912*a*a,a),(6912*a*a*a,inverse)]
  else [(a,a),(a*a,a),(1728,4),(6912,a^3),(6912*a^3,inverse)]

structure Report where
  value : Int
  work : Nat

def compute (csharp : Bool) (p : Nat) (a inverse : Int) : Report :=
  ⟨normalize csharp p (raw csharp a inverse),
    ((operations csharp a inverse).map (fun op => charge op.1 op.2)).sum+
      normalizeCost csharp p (raw csharp a inverse)+16⟩

def height (parameterBits inverseBits : Nat) : Nat := 13+3*parameterBits+inverseBits
def budget (p parameterBits inverseBits : Nat) : Nat :=
  5*(2*height parameterBits inverseBits+1)^2+normalizeBudget p (height parameterBits inverseBits)+16

theorem raw_formula (csharp : Bool) (a inverse : Int) : raw csharp a inverse=6912*a^3*inverse := by
  cases csharp
  · rfl
  · change 6912*a*a*a*inverse=6912*a^3*inverse
    ring

theorem operation_count (csharp : Bool) (a inverse : Int) : (operations csharp a inverse).length=5 := by
  cases csharp <;> rfl

theorem raw_bounded (csharp : Bool) (a inverse : Int) (parameterBits inverseBits : Nat)
    (ha : a.natAbs.size ≤ parameterBits) (hi : inverse.natAbs.size ≤ inverseBits) :
    (raw csharp a inverse).natAbs.size ≤ height parameterBits inverseBits := by
  rw [raw_formula]
  have cube := cube_bits a parameterBits ha
  have scaled := mixed_product_bits 6912 (a^3) 13 (3*parameterBits) (by decide) cube
  have result := mixed_product_bits (6912*a^3) inverse (13+3*parameterBits) inverseBits scaled hi
  exact result

theorem operations_bounded (csharp : Bool) (a inverse : Int) (parameterBits inverseBits : Nat)
    (ha : a.natAbs.size ≤ parameterBits) (hi : inverse.natAbs.size ≤ inverseBits) :
    ∀ op ∈ operations csharp a inverse,
      op.1.natAbs.size ≤ height parameterBits inverseBits ∧ op.2.natAbs.size ≤ height parameterBits inverseBits := by
  have aa := mixed_product_bits a a parameterBits parameterBits ha ha
  have cube := cube_bits a parameterBits ha
  have scaled := mixed_product_bits 6912 (a^3) 13 (3*parameterBits) (by decide) cube
  have first := mixed_product_bits 6912 a 13 parameterBits (by decide) ha
  have second := mixed_product_bits (6912*a) a (13+parameterBits) parameterBits first ha
  have third := mixed_product_bits (6912*a*a) a (13+parameterBits+parameterBits) parameterBits second ha
  intro op member
  cases csharp <;> simp only [operations,ite_true,ite_false,Bool.false_eq_true,List.mem_cons,List.not_mem_nil,or_false] at member <;>
    rcases member with rfl|rfl|rfl|rfl|rfl <;> constructor <;> dsimp only [Prod.fst,Prod.snd] <;>
    (try change 11 ≤ height parameterBits inverseBits) <;>
    (try change 3 ≤ height parameterBits inverseBits) <;>
    (try change 13 ≤ height parameterBits inverseBits) <;> unfold height <;> omega

theorem complete_cost (csharp : Bool) (p : Nat) (positive : 0 < p) (a inverse : Int)
    (parameterBits inverseBits : Nat) (ha : a.natAbs.size ≤ parameterBits) (hi : inverse.natAbs.size ≤ inverseBits) :
    (compute csharp p a inverse).work ≤ budget p parameterBits inverseBits := by
  have operands := operations_bounded csharp a inverse parameterBits inverseBits ha hi
  have rows := SchoofSubtractionRowWork.sum_map_bound (operations csharp a inverse)
    (fun op => charge op.1 op.2) ((2*height parameterBits inverseBits+1)^2)
    (fun op member => charge_bound _ _ _ (operands op member).1 (operands op member).2)
  rw [operation_count] at rows
  have normalization := normalize_complete_cost csharp p (height parameterBits inverseBits) positive _
    (raw_bounded csharp a inverse parameterBits inverseBits ha hi)
  unfold compute budget
  dsimp only
  omega

theorem canonical (csharp : Bool) (p : Nat) (positive : 0 < p) (a inverse : Int) :
    0 ≤ (compute csharp p a inverse).value ∧ (compute csharp p a inverse).value < (p : Int) :=
  normalize_canonical csharp p positive _

theorem output_bits (csharp : Bool) (p : Nat) (positive : 0 < p) (a inverse : Int) :
    (compute csharp p a inverse).value.natAbs.size ≤ p.size := normalize_bits csharp p positive _

theorem field_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a inverse : Int) :
    ((compute csharp p a inverse).value : ZMod p)=6912*(a : ZMod p)^3*(inverse : ZMod p) := by
  change (normalize csharp p (raw csharp a inverse) : ZMod p)=_
  rw [normalize_field csharp p (Fact.out : Nat.Prime p).pos,raw_formula]
  simp only [Int.cast_mul,Int.cast_pow,Int.cast_ofNat]

theorem host_value_agreement (p : Nat) (positive : 0 < p) (a inverse : Int) :
    (compute false p a inverse).value=(compute true p a inverse).value := by
  change normalize false p (raw false a inverse)=normalize true p (raw true a inverse)
  rw [normalize_exact false p positive,normalize_exact true p positive,raw_formula,raw_formula]

end Cryptopals.SEAElkiesParentJRawWork
