import SchoofModulusConstructionWork

set_option autoImplicit false

/-! Literal raw base formulas and their elementary integer work. The cube
uses the explicit two-product arithmetic route; its equality with integer
power is proved. All temporary signed operands are bounded before modulo. -/
namespace Cryptopals.SchoofDivisionBaseExpressions

open SchoofSchoolbookWork

def bits (height : Nat) : Nat := 3*height+7

def rawThree (a b : Int) : List Int := [-a*a,12*b,6*a,0,3]

def rawFour (a b : Int) : List Int :=
  [-8*b*b-a^3,-4*a*b,-5*a*a,20*b,5*a,0,1]

def prefixThree (a b : Int) : List Int :=
  [a,b,-1,-a,-a*a,12,12*b,6,6*a,0,3]

def prefixFour (a b : Int) : List Int :=
  [a,b,-8,-8*b,-8*b*b,a*a,a^3,-8*b*b-a^3,
    -4,-4*a,-4*a*b,-5,-5*a,-5*a*a,20,20*b,5,5*a,0,1]

def operationsThree (a b : Int) : List (Int×Int) :=
  [(-1,a),(-a,a),(12,b),(6,a)]

def operationsFour (a b : Int) : List (Int×Int) :=
  [(-8,b),(-8*b,b),(a,a),(a*a,a),(-8*b*b,a^3),
    (-4,a),(-4*a,b),(-5,a),(-5*a,a),(20,b),(5,a)]

def cost (operations : List (Int×Int)) (administration : Nat) : Nat :=
  (operations.map (fun op => charge op.1 op.2)).sum+administration

theorem mixed_product_bits (left right : Int) (lh rh : Nat)
    (hl : left.natAbs.size ≤ lh) (hr : right.natAbs.size ≤ rh) :
    (left*right).natAbs.size ≤ lh+rh := by
  have l := Nat.size_le.mp hl
  have r := Nat.size_le.mp hr
  have product := (Nat.mul_le_mul_left left.natAbs r.le).trans_lt
    (Nat.mul_lt_mul_of_pos_right l (by positivity : 0 < 2^rh))
  apply Nat.size_le.mpr
  simpa only [Int.natAbs_mul,pow_add] using product

theorem signed_sum_bits (left right : Int) (lh rh : Nat)
    (hl : left.natAbs.size ≤ lh) (hr : right.natAbs.size ≤ rh) :
    (left+right).natAbs.size ≤ max lh rh+1 := by
  have l := (Nat.size_le.mp hl).trans_le (Nat.pow_le_pow_right (by decide) (Nat.le_max_left lh rh))
  have r := (Nat.size_le.mp hr).trans_le (Nat.pow_le_pow_right (by decide) (Nat.le_max_right lh rh))
  have triangle := Int.natAbs_add_le left right
  apply Nat.size_le.mpr
  rw [pow_succ]
  omega

theorem signed_difference_bits (left right : Int) (lh rh : Nat)
    (hl : left.natAbs.size ≤ lh) (hr : right.natAbs.size ≤ rh) :
    (left-right).natAbs.size ≤ max lh rh+1 := by
  have negated : (-right).natAbs.size ≤ rh := by simpa only [Int.natAbs_neg] using hr
  simpa only [sub_eq_add_neg] using signed_sum_bits left (-right) lh rh hl negated

theorem cube_manual_eq (value : Int) : value^3=(value*value)*value := by ring

theorem cube_bits (value : Int) (height : Nat) (bounded : value.natAbs.size ≤ height) :
    (value^3).natAbs.size ≤ 3*height := by
  have square := mixed_product_bits value value height height bounded bounded
  have cube := mixed_product_bits (value*value) value (height+height) height square bounded
  rw [cube_manual_eq]
  omega

theorem three_prefix_bounds (a b : Int) (height : Nat)
    (ha : a.natAbs.size ≤ height) (hb : b.natAbs.size ≤ height) :
    ∀ value ∈ prefixThree a b, value.natAbs.size ≤ bits height := by
  have negative : (-a).natAbs.size ≤ height := by simpa only [Int.natAbs_neg] using ha
  have square := mixed_product_bits (-a) a height height negative ha
  have twelve := mixed_product_bits 12 b 4 height (by decide) hb
  have six := mixed_product_bits 6 a 3 height (by decide) ha
  have c0 : (0:Int).natAbs.size=0 := by decide
  have c1 : (-1:Int).natAbs.size=1 := by decide
  have c3 : (3:Int).natAbs.size=2 := by decide
  have c6 : (6:Int).natAbs.size=3 := by decide
  have c12 : (12:Int).natAbs.size=4 := by decide
  intro value member
  simp only [prefixThree,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals unfold bits; omega

theorem four_prefix_bounds (a b : Int) (height : Nat)
    (ha : a.natAbs.size ≤ height) (hb : b.natAbs.size ≤ height) :
    ∀ value ∈ prefixFour a b, value.natAbs.size ≤ bits height := by
  have eight := mixed_product_bits (-8) b 4 height (by decide) hb
  have eightSquared := mixed_product_bits (-8*b) b (4+height) height eight hb
  have square := mixed_product_bits a a height height ha ha
  have cube := cube_bits a height ha
  have subtraction := signed_difference_bits (-8*b*b) (a^3) ((4+height)+height) (3*height) eightSquared cube
  have four := mixed_product_bits (-4) a 3 height (by decide) ha
  have fourProduct := mixed_product_bits (-4*a) b (3+height) height four hb
  have five := mixed_product_bits (-5) a 3 height (by decide) ha
  have fiveSquared := mixed_product_bits (-5*a) a (3+height) height five ha
  have twenty := mixed_product_bits 20 b 5 height (by decide) hb
  have positiveFive := mixed_product_bits 5 a 3 height (by decide) ha
  have c0 : (0:Int).natAbs.size=0 := by decide
  have c1 : (1:Int).natAbs.size=1 := by decide
  have c4 : (-4:Int).natAbs.size=3 := by decide
  have c5 : (-5:Int).natAbs.size=3 := by decide
  have c5p : (5:Int).natAbs.size=3 := by decide
  have c8 : (-8:Int).natAbs.size=4 := by decide
  have c20 : (20:Int).natAbs.size=5 := by decide
  intro value member
  simp only [prefixFour,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals unfold bits; omega

theorem three_raw_bounds (a b : Int) (height : Nat)
    (ha : a.natAbs.size ≤ height) (hb : b.natAbs.size ≤ height) :
    ∀ value ∈ rawThree a b, value.natAbs.size ≤ bits height := by
  intro value member
  apply three_prefix_bounds a b height ha hb value
  simp only [rawThree,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl <;> simp [prefixThree]

theorem four_raw_bounds (a b : Int) (height : Nat)
    (ha : a.natAbs.size ≤ height) (hb : b.natAbs.size ≤ height) :
    ∀ value ∈ rawFour a b, value.natAbs.size ≤ bits height := by
  intro value member
  apply four_prefix_bounds a b height ha hb value
  simp only [rawFour,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp [prefixFour]

theorem three_operation_operands (a b : Int) (op : Int×Int) (member : op ∈ operationsThree a b) :
    op.1 ∈ prefixThree a b ∧ op.2 ∈ prefixThree a b := by
  simp only [operationsThree,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl | rfl <;> constructor <;> simp [prefixThree]

theorem four_operation_operands (a b : Int) (op : Int×Int) (member : op ∈ operationsFour a b) :
    op.1 ∈ prefixFour a b ∧ op.2 ∈ prefixFour a b := by
  simp only [operationsFour,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals constructor <;> simp [prefixFour]

theorem operations_cost_bound (operations : List (Int×Int)) (height administration : Nat)
    (bounded : ∀ op ∈ operations, op.1.natAbs.size ≤ height ∧ op.2.natAbs.size ≤ height) :
    cost operations administration ≤ operations.length*(2*height+1)^2+administration := by
  have sum := SchoofSubtractionRowWork.sum_map_bound operations (fun op => charge op.1 op.2)
    ((2*height+1)^2) (by
      intro op member
      have pair := bounded op member
      simpa only [two_mul] using SchoofSubtractionRowWork.charge_of_sizes op.1 op.2 height height pair.1 pair.2)
  exact Nat.add_le_add_right sum administration

theorem three_cost_bound (a b : Int) (height : Nat)
    (ha : a.natAbs.size ≤ height) (hb : b.natAbs.size ≤ height) :
    cost (operationsThree a b) 15 ≤ 4*(6*height+15)^2+15 := by
  have result := operations_cost_bound (operationsThree a b) (bits height) 15 (by
    intro op member
    have inside := three_operation_operands a b op member
    exact ⟨three_prefix_bounds a b height ha hb op.1 inside.1,
      three_prefix_bounds a b height ha hb op.2 inside.2⟩)
  have arithmetic : 2*bits height+1=6*height+15 := by unfold bits; omega
  simpa only [operationsThree,List.length_cons,List.length_nil,arithmetic] using result

theorem four_cost_bound (a b : Int) (height : Nat)
    (ha : a.natAbs.size ≤ height) (hb : b.natAbs.size ≤ height) :
    cost (operationsFour a b) 30 ≤ 11*(6*height+15)^2+30 := by
  have result := operations_cost_bound (operationsFour a b) (bits height) 30 (by
    intro op member
    have inside := four_operation_operands a b op member
    exact ⟨four_prefix_bounds a b height ha hb op.1 inside.1,
      four_prefix_bounds a b height ha hb op.2 inside.2⟩)
  have arithmetic : 2*bits height+1=6*height+15 := by unfold bits; omega
  simpa only [operationsFour,List.length_cons,List.length_nil,arithmetic] using result

end Cryptopals.SchoofDivisionBaseExpressions
