import PythonSquareRootPolicyWork
import SchoofCrtStepWork

set_option autoImplicit false

/-! Actual root lifetimes in the classical counters. Python computes one
initial root even for the elementary bound and reuses it at the end.
C# skips both roots for elementary mode and recomputes the root for the
non-elementary final check. The normal Python library reference has the
existing value-start manual alternate; the odd route is integer_root(.,2).
The final check-bound getter remains a separate, later operation. -/
namespace Cryptopals.SchoofCounterRootPolicyWork

open ManualSquareRootBitWork SchoofCrtStepWork

structure Policy where
  csharp : Bool
  elementary : Bool
  oddOnly : Bool

structure Root where
  value : Nat
  work : Nat

def root (policy : Policy) (value : Nat) : Root :=
  if policy.csharp then ⟨(shifted value).1,shiftedEntryCost value⟩ else
    if policy.oddOnly then
      ⟨(PythonSquareRootPolicyWork.compute value).value,(PythonSquareRootPolicyWork.compute value).work⟩
    else ⟨(ManualIntegerSquareRoot.manual value).1,entryCost value value⟩

def rootBudget (policy : Policy) (bits : Nat) : Nat :=
  if policy.csharp then shiftedEntryBudget bits else
    if policy.oddOnly then PythonSquareRootPolicyWork.budget bits else entryBudget bits

theorem root_exact (policy : Policy) (value : Nat) : (root policy value).value=Nat.sqrt value := by
  unfold root
  split
  · exact shifted_exact value
  · split
    · exact PythonSquareRootPolicyWork.exact_root value
    · exact ManualIntegerSquareRoot.manual_exact value

theorem root_cost (policy : Policy) (value bits : Nat) (large : 2≤bits) (hv : value.size≤bits) :
    (root policy value).work≤rootBudget policy bits := by
  unfold root rootBudget
  split
  · exact shifted_complete_entry_cost value bits large hv
  · split
    · exact PythonSquareRootPolicyWork.complete_cost value bits large hv
    · exact manual_entry_cost value bits large hv

def constructionCost (r offset : Nat) : Nat := charge 2 r+charge (2*r : Nat) offset+8
def constructionBudget (bits : Nat) : Nat := 2*(2*(bits+3)+1)^2+8

theorem construction_cost (r offset bits : Nat) (large : 2≤bits) (hr : r.size≤bits) (small : offset≤2) :
    constructionCost r offset≤constructionBudget bits := by
  have rb : (r : Int).natAbs.size≤bits+3 := by simpa only [Int.natAbs_natCast] using (show r.size≤bits+3 by omega)
  have product := product_bits 2 r 2 bits (by decide) hr
  have ob : offset.size≤2 := (Nat.size_le_size small).trans (by decide)
  have first := charge_bound 2 r (bits+3) (by change 2≤bits+3; omega) rb
  have second := charge_bound (2*r : Nat) offset (bits+3)
    (by simpa only [Int.natAbs_natCast] using (show (2*r).size≤bits+3 by omega))
    (by simpa only [Int.natAbs_natCast] using (show offset.size≤bits+3 by omega))
  unfold constructionCost constructionBudget
  omega

structure Begin where
  bound : Nat
  storedRoot : Nat
  rootCalls : Nat
  work : Nat

def begin (policy : Policy) (value : Nat) : Begin :=
  if policy.csharp && policy.elementary then ⟨value,0,0,3⟩ else
    let r := root policy value
    ⟨if policy.elementary then value else 2*r.value+2,r.value,1,
      r.work+(if policy.elementary then 0 else constructionCost r.value 2)+3⟩

def beginBudget (policy : Policy) (bits : Nat) : Nat :=
  if policy.csharp && policy.elementary then 3 else
    rootBudget policy bits+(if policy.elementary then 0 else constructionBudget bits)+3

theorem begin_bound (policy : Policy) (value : Nat) :
    (begin policy value).bound=if policy.elementary then value else 2*Nat.sqrt value+2 := by
  unfold begin
  split
  · rename_i both
    have conditions : policy.csharp=true ∧ policy.elementary=true := by simpa only [Bool.and_eq_true] using both
    have e := conditions.2
    simp only [e,↓reduceIte]
  · simp only [root_exact]

theorem begin_calls (policy : Policy) (value : Nat) :
    (begin policy value).rootCalls=if policy.csharp && policy.elementary then 0 else 1 := by
  unfold begin
  split <;> rfl

theorem begin_cost (policy : Policy) (value bits : Nat) (large : 2≤bits) (hv : value.size≤bits) :
    (begin policy value).work≤beginBudget policy bits := by
  have paid := root_cost policy value bits large hv
  have rb : (root policy value).value.size≤bits := by
    rw [root_exact]
    exact (Nat.size_le_size (Nat.sqrt_le_self value)).trans hv
  have constructed := construction_cost (root policy value).value 2 bits large rb (by decide)
  unfold begin beginBudget
  split
  · exact Nat.le_refl _
  · split <;> dsimp only <;> omega

structure Finish where
  checkBound : Nat
  rootCalls : Nat
  work : Nat

def finish (policy : Policy) (value storedRoot : Nat) : Finish :=
  if policy.elementary then ⟨value,0,3⟩ else
    if policy.csharp then
      let r := root policy value
      ⟨2*r.value+1,1,r.work+constructionCost r.value 1+3⟩
    else ⟨2*storedRoot+1,0,constructionCost storedRoot 1+3⟩

def finishBudget (policy : Policy) (bits : Nat) : Nat :=
  if policy.elementary then 3 else
    (if policy.csharp then rootBudget policy bits else 0)+constructionBudget bits+3

theorem finish_bound (policy : Policy) (value : Nat) :
    (finish policy value (begin policy value).storedRoot).checkBound=
      if policy.elementary then value else 2*Nat.sqrt value+1 := by
  rcases policy with ⟨csharp,elementary,oddOnly⟩
  cases csharp <;> cases elementary <;> simp only [finish,begin,Bool.false_eq_true,
    Bool.false_and,↓reduceIte,root_exact]

theorem finish_calls (policy : Policy) (value storedRoot : Nat) :
    (finish policy value storedRoot).rootCalls=if policy.elementary then 0 else if policy.csharp then 1 else 0 := by
  unfold finish
  split <;> (try split) <;> rfl

theorem finish_cost (policy : Policy) (value bits : Nat) (large : 2≤bits) (hv : value.size≤bits) :
    (finish policy value (begin policy value).storedRoot).work≤finishBudget policy bits := by
  have paid := root_cost policy value bits large hv
  have rb : (root policy value).value.size≤bits := by
    rw [root_exact]
    exact (Nat.size_le_size (Nat.sqrt_le_self value)).trans hv
  have constructed := construction_cost (root policy value).value 1 bits large rb (by decide)
  rcases policy with ⟨csharp,elementary,oddOnly⟩
  cases csharp <;> cases elementary <;>
    simp only [finish,begin,finishBudget,Bool.false_eq_true,Bool.false_and,↓reduceIte] at * <;> omega

theorem total_calls (policy : Policy) (value : Nat) :
    (begin policy value).rootCalls+(finish policy value (begin policy value).storedRoot).rootCalls=
      if policy.csharp then (if policy.elementary then 0 else 2) else 1 := by
  rw [begin_calls,finish_calls]
  rcases policy with ⟨csharp,elementary,oddOnly⟩
  cases csharp <;> cases elementary <;> rfl

theorem begin_bits (policy : Policy) (value bits : Nat) (hv : value.size≤bits) :
    (begin policy value).bound.size≤bits+3 := by
  have within := Nat.size_le.mp hv
  have rootSmall := Nat.sqrt_le_self value
  rw [begin_bound]
  split
  · omega
  · apply Nat.size_le.mpr
    rw [pow_add]
    norm_num
    have := Nat.two_pow_pos bits
    nlinarith

theorem finish_bits (policy : Policy) (value bits : Nat) (hv : value.size≤bits) :
    (finish policy value (begin policy value).storedRoot).checkBound.size≤bits+3 := by
  have within := Nat.size_le.mp hv
  have rootSmall := Nat.sqrt_le_self value
  rw [finish_bound]
  split
  · omega
  · apply Nat.size_le.mpr
    rw [pow_add]
    norm_num
    have := Nat.two_pow_pos bits
    nlinarith

end Cryptopals.SchoofCounterRootPolicyWork
