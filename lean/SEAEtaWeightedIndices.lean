import SEAEtaWeightedBounds

set_option autoImplicit false

/-! All signed index operands used by a weighted row, including the
negative exponent before the exceptional guard and its repeated product. -/
namespace Cryptopals.SEAEtaWeightedIndices

open SEAEtaWeightedBounds SchoofCrtStepWork

def cap (ell v stage precision : Nat) : Nat := ell*precision+stage*v+precision+v+ell+stage+1
def bits (ell v stage precision : Nat) : Nat := (cap ell v stage precision).size
def unit (ell v stage precision : Nat) : Nat := (4*bits ell v stage precision+1)^2

def operands (ell v stage precision n : Nat) : List Nat :=
  [ell,v,stage,precision,n,ell*n,stage*v,(stage*v)%ell,source ell v stage n,
    weight ell v stage,tailIndex ell v stage n,1]

theorem natural_operands (ell v stage precision n : Nat) (positive : 0<ell) (inside : n<precision) :
    ∀ value∈operands ell v stage precision n,value≤cap ell v stage precision := by
  have product := Nat.mul_le_mul_left ell (show n≤precision by omega)
  have remainder := Nat.mod_lt (stage*v) positive
  have sourceBound := ordinary_read_inside ell v stage precision n positive inside
  have weightBound := Nat.div_le_self (stage*v) ell
  have tailBound := Nat.sub_le n (weight ell v stage+stage*v)
  intro value member
  simp only [operands,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;>
    unfold cap <;> dsimp only [weight,tailIndex] at * <;> omega

theorem natural_bits (ell v stage precision n value : Nat) (positive : 0<ell) (inside : n<precision)
    (member : value∈operands ell v stage precision n) : value.size≤bits ell v stage precision :=
  Nat.size_le_size (natural_operands ell v stage precision n positive inside value member)

theorem exponent_bits (ell v stage precision n : Nat) (positive : 0<ell) (inside : n<precision) :
    ((n : Int)-(weight ell v stage : Int)).natAbs.size≤2*bits ell v stage precision := by
  have a := natural_bits ell v stage precision n n positive inside (by simp only [operands,List.mem_cons,List.not_mem_nil,or_false]; tauto)
  have b := natural_bits ell v stage precision n (weight ell v stage) positive inside (by simp only [operands,List.mem_cons,List.not_mem_nil,or_false]; tauto)
  simpa only [two_mul] using natural_difference_bits n (weight ell v stage) _ _ a b

def pairs (ell v stage precision n : Nat) : List (Int×Int) :=
  [((n : Int),weight ell v stage),((ell : Int),n),((ell*n : Nat),(stage*v)%ell),
    ((stage : Int),v),((n : Int)-(weight ell v stage : Int),(stage*v : Nat)),
    ((n : Int),1),((n : Int),precision)]

def indexCost (ell v stage precision n : Nat) : Nat :=
  ((pairs ell v stage precision n).map (fun pair => charge pair.1 pair.2)).sum
def branchCost (ell v stage n : Nat) : Nat :=
  charge (stage : Int) (v : Int)+charge ((n : Int)-(weight ell v stage : Int)) (stage*v : Nat)

theorem pair_bounds (ell v stage precision n : Nat) (positive : 0<ell) (inside : n<precision) :
    ∀ pair∈pairs ell v stage precision n,
      pair.1.natAbs.size≤2*bits ell v stage precision ∧ pair.2.natAbs.size≤2*bits ell v stage precision := by
  have natural : ∀ value∈operands ell v stage precision n,(value : Int).natAbs.size≤2*bits ell v stage precision := by
    intro value member
    have := natural_bits ell v stage precision n value positive inside member
    simp only [Int.natAbs_natCast]
    omega
  have exp := exponent_bits ell v stage precision n positive inside
  intro pair member
  simp only [pairs,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> dsimp only <;> constructor <;>
    first | exact exp | apply natural; simp only [operands,List.mem_cons,List.not_mem_nil,or_false]; tauto

theorem list_cost (values : List (Int×Int)) (width : Nat)
    (bounded : ∀ pair∈values,pair.1.natAbs.size≤width ∧ pair.2.natAbs.size≤width) :
    (values.map (fun pair => charge pair.1 pair.2)).sum≤values.length*(2*width+1)^2 := by
  induction values with
  | nil => simp only [List.map_nil,List.sum_nil,List.length_nil,Nat.zero_mul,le_refl]
  | cons pair rest ih =>
      have head := bounded pair List.mem_cons_self
      have first := charge_bound pair.1 pair.2 width head.1 head.2
      have later := ih (fun value member => bounded value (List.mem_cons_of_mem pair member))
      simp only [List.map_cons,List.sum_cons,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem index_cost (ell v stage precision n : Nat) (positive : 0<ell) (inside : n<precision) :
    indexCost ell v stage precision n≤7*unit ell v stage precision := by
  simpa only [pairs,List.length_cons,List.length_nil,indexCost,unit,show 2*(2*bits ell v stage precision)=4*bits ell v stage precision by omega] using
    list_cost (pairs ell v stage precision n) _ (pair_bounds ell v stage precision n positive inside)

theorem branch_cost (ell v stage precision n : Nat) (positive : 0<ell) (inside : n<precision) :
    branchCost ell v stage n≤2*unit ell v stage precision := by
  have bounded := pair_bounds ell v stage precision n positive inside
  have first := bounded ((stage : Int),(v : Int)) (by simp only [pairs,List.mem_cons,List.not_mem_nil,or_false]; tauto)
  have second := bounded ((n : Int)-(weight ell v stage : Int),(stage*v : Nat)) (by simp only [pairs,List.mem_cons,List.not_mem_nil,or_false]; tauto)
  have a := charge_bound _ _ _ first.1 first.2
  have b := charge_bound _ _ _ second.1 second.2
  unfold branchCost unit
  nlinarith

theorem source_guard (ell v stage n : Nat) :
    (stage*v : Nat)≤(n : Int)-(weight ell v stage : Int) ↔ entered ell v stage n := by unfold entered; omega

theorem exceptional_index_cast (ell v stage n : Nat) (present : entered ell v stage n) :
    (n : Int)-(weight ell v stage : Int)-(stage*v : Nat)=(tailIndex ell v stage n : Int) := by
  unfold entered at present
  unfold tailIndex
  omega

end Cryptopals.SEAEtaWeightedIndices
