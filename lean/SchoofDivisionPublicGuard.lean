import SchoofDivisionIndexWork

set_option autoImplicit false

/-! Literal public guard order: sign, parity, field size. Rejection reaches
no memo evaluator or polynomial preparation. Signed modulo after a passed
sign guard agrees with both hosts' nonnegative remainder. -/
namespace Cryptopals.SchoofDivisionPublicGuard

open SchoofSchoolbookWork

def rejects (p : Nat) (index : Int) : Prop := index < 1 ∨ index%2=0 ∨ p ≤ 3

instance (p : Nat) (index : Int) : Decidable (rejects p index) :=
  inferInstanceAs (Decidable (index < 1 ∨ index%2=0 ∨ p ≤ 3))

def cost (p : Nat) (index : Int) : Nat :=
  charge index 1+3+
    (if index < 1 then 0 else
      charge index 2+charge (index%2) 0+3+
        if index%2=0 then 0 else charge (p:Int) 3+3)

def budget (fieldBits indexBits : Nat) : Nat :=
  (indexBits+2)^2+(indexBits+3)^2+(fieldBits+3)^2+13

theorem remainder_bits (index : Int) : (index%2).natAbs.size ≤ 1 := by
  have lower := Int.emod_nonneg index (by decide : (2:Int)≠0)
  have upper := Int.emod_lt_of_pos index (by decide : (0:Int)<2)
  by_cases zero : index%2=0
  · rw [zero]
    decide
  · have one : index%2=1 := by omega
    rw [one]
    decide

theorem accepted_conditions (p : Nat) (index : Int) (accepted : ¬ rejects p index) :
    3 < p ∧ 0 < index ∧ index%2=1 := by
  have lower := Int.emod_nonneg index (by decide : (2:Int)≠0)
  have upper := Int.emod_lt_of_pos index (by decide : (0:Int)<2)
  unfold rejects at accepted
  omega

theorem conditions_accepted (p : Nat) (index : Int) (large : 3 < p)
    (positive : 0 < index) (odd : index%2=1) : ¬ rejects p index := by
  unfold rejects
  omega

theorem accepted_natural (p : Nat) (index : Int) (accepted : ¬ rejects p index) :
    0 < index.toNat ∧ index.toNat%2=1 ∧ (index.toNat:Int)=index := by
  have conditions := accepted_conditions p index accepted
  cases index with
  | ofNat n =>
      constructor
      · omega
      · constructor
        · omega
        · rfl
  | negSucc n => omega

theorem natural_index_accepted (p n : Nat) (large : 3 < p) (positive : 0 < n) (odd : n%2=1) :
    ¬ rejects p (n:Int) := by
  apply conditions_accepted p (n:Int) large (by exact_mod_cast positive)
  omega

theorem cost_bound (p fieldBits indexBits : Nat) (field : p.size ≤ fieldBits)
    (index : Int) (bounded : index.natAbs.size ≤ indexBits) :
    cost p index ≤ budget fieldBits indexBits := by
  have sign := SchoofSubtractionRowWork.charge_of_sizes index 1 indexBits 1 bounded (by decide)
  have parity := SchoofSubtractionRowWork.charge_of_sizes index 2 indexBits 2 bounded (by decide)
  have comparison := SchoofSubtractionRowWork.charge_of_sizes (index%2) 0 1 0 (remainder_bits index) (by decide)
  have fieldSize : (p:Int).natAbs.size ≤ fieldBits := by simpa only [Int.natAbs_natCast] using field
  have smallField := SchoofSubtractionRowWork.charge_of_sizes (p:Int) 3 fieldBits 2 fieldSize (by decide)
  have signArithmetic : indexBits+1+1=indexBits+2 := by omega
  have parityArithmetic : indexBits+2+1=indexBits+3 := by omega
  have fieldArithmetic : fieldBits+2+1=fieldBits+3 := by omega
  rw [signArithmetic] at sign
  rw [parityArithmetic] at parity
  rw [fieldArithmetic] at smallField
  norm_num only at comparison
  unfold cost budget
  by_cases negative : index < 1
  · rw [ite_eq_left negative]
    omega
  · rw [ite_eq_right negative]
    by_cases even : index%2=0
    · rw [ite_eq_left even]
      omega
    · rw [ite_eq_right even]
      omega

theorem sign_reject_cost (p : Nat) (index : Int) (negative : index < 1) :
    cost p index=charge index 1+3 := by
  simp only [cost,ite_eq_left negative,Nat.add_zero]

theorem parity_reject_cost (p : Nat) (index : Int) (nonnegative : 1 ≤ index) (even : index%2=0) :
    cost p index=charge index 1+3+(charge index 2+charge (index%2) 0+3) := by
  simp only [cost,ite_eq_right (by omega : ¬ index < 1),ite_eq_left even,Nat.add_zero]

end Cryptopals.SchoofDivisionPublicGuard
