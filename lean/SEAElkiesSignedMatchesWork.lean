import SchoofPointBranchRules

set_option autoImplicit false

/-! Ordered source match appends, including a safe capacity/copy envelope.
The negative label subtraction is paid only when that match is appended.
Bookkeeping preserves the complete arithmetic and unit-cache state. -/
namespace Cryptopals.SEAElkiesSignedMatchesWork

open SchoofPointRuntime SchoofReachedWork SchoofPointBranchRules

def Good (bits count : Nat) (values : List Nat) : Prop :=
  values.length ≤ count ∧ ∀ value ∈ values, value.size ≤ bits

def append (flag : Bool) (value : Nat) (values : List Nat) : List Nat :=
  if flag then values++[value] else values

def copyFee (values : List Nat) : Nat := (values.map (fun value => value.size+2)).sum

def appendFee (value : Nat) (values : List Nat) : Nat :=
  copyFee values+value.size+SchoofSchoolbookWork.charge values.length 1+values.length+8

def appendBudget (bits count counterBits : Nat) : Nat :=
  count*(bits+3)+bits+(counterBits+2)^2+8

theorem copy_fee_bound (bits : Nat) (values : List Nat)
    (bounded : ∀ value ∈ values, value.size ≤ bits) : copyFee values ≤ values.length*(bits+2) := by
  induction values with
  | nil => simp [copyFee]
  | cons value rest ih =>
      have head := bounded value List.mem_cons_self
      have tail := ih (fun entry member => bounded entry (List.mem_cons_of_mem value member))
      simp only [copyFee,List.map_cons,List.sum_cons,List.length_cons,Nat.add_mul,Nat.one_mul] at *
      omega

theorem append_fee_bound (bits count counterBits : Nat) (value : Nat) (valueBound : value.size ≤ bits)
    (values : List Nat) (good : Good bits count values) (counterBound : count.size ≤ counterBits) :
    appendFee value values ≤ appendBudget bits count counterBits := by
  have copied := copy_fee_bound bits values good.2
  have scaled := Nat.mul_le_mul_right (bits+2) good.1
  have length := good.1
  have size : values.length.size ≤ counterBits := (Nat.size_le_size good.1).trans counterBound
  have charged := SchoofSubtractionRowWork.charge_of_sizes (values.length:Int) 1 counterBits 1 size (by decide)
  unfold appendFee appendBudget
  norm_num only [Nat.add_assoc] at charged
  simp only [Nat.mul_add] at copied scaled ⊢
  omega

theorem append_good (bits count : Nat) (flag : Bool) (value : Nat) (valueBound : value.size ≤ bits)
    (values : List Nat) (good : Good bits count values) : Good bits (count+1) (append flag value values) := by
  have length := good.1
  cases flag with
  | false => exact ⟨by have := good.1; change values.length ≤ count+1; omega,good.2⟩
  | true =>
      refine ⟨by change (values++[value]).length ≤ count+1; simp only [List.length_append,List.length_singleton]; omega,?_⟩
      intro entry member
      rcases List.mem_append.mp member with old|new
      · exact good.2 entry old
      · simpa only [List.mem_singleton.mp new] using valueBound

def remember (flag : Bool) (value : Nat) (values : List Nat) : Run Runtime SchoofUnitCacheLookupWork.Value (List Nat) :=
  returnRun (append flag value values) (if flag then appendFee value values+2 else 4)

def negative (flag : Bool) (ell scalar : Nat) (values : List Nat) : Run Runtime SchoofUnitCacheLookupWork.Value (List Nat) :=
  returnRun (append flag (ell-scalar) values)
    (if flag then appendFee (ell-scalar) values+SchoofSchoolbookWork.charge ell scalar+4 else 4)

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem remember_checked (ctx : Context p height width) (bits count counterBits : Nat)
    (flag : Bool) (value : Nat) (valueBound : value.size ≤ bits) (values : List Nat)
    (good : Good bits count values) (counterBound : count.size ≤ counterBits) :
    Checked ctx 0 (appendBudget bits count counterBits+4) (remember flag value values)
      (.ok (append flag value values)) (Good bits (count+1)) := by
  have cost := append_fee_bound bits count counterBits value valueBound values good counterBound
  have direct := return_checked ctx (append flag value values)
    (if flag then appendFee value values+2 else 4) (Good bits (count+1))
    (append_good bits count flag value valueBound values good)
  apply checked_weaken ctx 0 _ 0 _ _ _ _ direct (Nat.le_refl _)
  cases flag <;> simp only [Bool.false_eq_true,↓reduceIte] <;> omega

theorem negative_checked (ctx : Context p height width) (bits count counterBits : Nat)
    (flag : Bool) (ell scalar : Nat) (ellBound : ell.size ≤ bits) (scalarBound : scalar.size ≤ bits)
    (values : List Nat) (good : Good bits count values) (counterBound : count.size ≤ counterBits) :
    Checked ctx 0 (appendBudget bits count counterBits+(2*bits+1)^2+4)
      (negative flag ell scalar values) (.ok (append flag (ell-scalar) values)) (Good bits (count+1)) := by
  have labelBound : (ell-scalar).size ≤ bits := (Nat.size_le_size (Nat.sub_le ell scalar)).trans ellBound
  have cost := append_fee_bound bits count counterBits (ell-scalar) labelBound values good counterBound
  have subtract := SchoofSubtractionRowWork.charge_of_sizes (ell:Int) scalar bits bits ellBound scalarBound
  have same : bits+bits+1=2*bits+1 := by omega
  rw [same] at subtract
  have direct := return_checked ctx (append flag (ell-scalar) values)
    (if flag then appendFee (ell-scalar) values+SchoofSchoolbookWork.charge ell scalar+4 else 4)
    (Good bits (count+1)) (append_good bits count flag (ell-scalar) labelBound values good)
  apply checked_weaken ctx 0 _ 0 _ _ _ _ direct (Nat.le_refl _)
  cases flag <;> simp only [Bool.false_eq_true,↓reduceIte] <;> omega

theorem half_scan_domain (ell scalar : Nat) :
    (0 < scalar ∧ scalar ≤ (ell-1)/2) ↔ 0 < scalar ∧ 2*scalar < ell := by omega

theorem signed_labels (ell scalar : Nat) (positive : 0 < scalar) (half : 2*scalar < ell) :
    0 < scalar ∧ scalar < ell-scalar ∧ ell-scalar < ell ∧
      scalar.size ≤ ell.size ∧ (ell-scalar).size ≤ ell.size := by
  exact ⟨positive,by omega,by omega,Nat.size_le_size (by omega),Nat.size_le_size (Nat.sub_le ell scalar)⟩

theorem append_length (flag : Bool) (value : Nat) (values : List Nat) :
    (append flag value values).length=values.length+(if flag then 1 else 0) := by
  cases flag <;> simp [append]

theorem append_range (ell : Nat) (flag : Bool) (value : Nat) (inside : 0 < value ∧ value < ell)
    (values : List Nat) (bounded : ∀ entry ∈ values, 0 < entry ∧ entry < ell) :
    ∀ entry ∈ append flag value values, 0 < entry ∧ entry < ell := by
  cases flag with
  | false => exact bounded
  | true =>
      intro entry member
      rcases List.mem_append.mp member with old|new
      · exact bounded entry old
      · simpa only [List.mem_singleton.mp new] using inside

end Cryptopals.SEAElkiesSignedMatchesWork
