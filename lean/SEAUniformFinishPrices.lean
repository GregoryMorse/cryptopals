import SEAUniformRows
import SEAUniformScalarPrices
import SEAControllerFinishWork

set_option autoImplicit false
set_option Elab.async false

/-! All-outcome literal restriction, modulus-product and finish prices
from public row-count/auxiliary/trace-width envelopes. Original p/root
arithmetic remains explicit; no actual candidate or accepted trace enters
the price as a value parameter. -/
namespace Cryptopals.SEAUniformFinishPrices

open SEAUniformRows SEAUniformScalarPrices SEAControllerFallback SchoofCrtStepWork

def rowPrice (maximum inputBits : Nat) : Nat :=
  normalizePrice maximum.size inputBits+SEAIntegerSetWork.memberBudget (2*maximum.size+2) maximum+4

def restrictionPrice (count maximum inputBits : Nat) : Nat := count*(rowPrice maximum inputBits+3)+1

def productPrice (count maximum modulusBits : Nat) : Nat :=
  SEARestrictionProductWork.rowsBudget (modulusBits+count*maximum.size) count

def guardPrice (root inputBits : Nat) : Nat :=
  charge (root : Int) 2+charge (2*(root : Int)) 1+
    2*(2*(inputBits+(2*root+1).size+1)+1)^2+9

def orderPrice (p inputBits : Nat) : Nat :=
  charge (p : Int) 1+(2*((p+1).size+inputBits+1)+1)^2+4

def finishPrice (p root count maximum inputBits : Nat) : Nat :=
  guardPrice root inputBits+restrictionPrice count maximum inputBits+productPrice count maximum 1+
    orderPrice p inputBits+count+8

theorem restriction_row_budget (inputBits maximum room : Nat) (item : Observation)
    (bounded : Row maximum item) (inputWidth : inputBits ≤ room) :
    SEAMatchRestrictionWork.rowBudget inputBits item ≤ rowPrice maximum room := by
  have modulus := Nat.size_le_size bounded.modulus
  have values := value_fold item.candidates maximum.size bounded.values
  have candidates := bounded.candidates
  have rowWidth : SEAMatchRestrictionWork.rowBits item ≤ 2*maximum.size+2 := by
    unfold SEAMatchRestrictionWork.rowBits
    omega
  have normalized := normalize_budget item.ell.toNat inputBits maximum.size room modulus inputWidth
  have members : SEAIntegerSetWork.memberBudget (SEAMatchRestrictionWork.rowBits item) item.candidates.length ≤
      SEAIntegerSetWork.memberBudget (2*maximum.size+2) maximum := by
    unfold SEAIntegerSetWork.memberBudget
    gcongr
  unfold SEAMatchRestrictionWork.rowBudget rowPrice
  omega

theorem restriction_rows (inputBits maximum room : Nat) (observations : List Observation)
    (bounded : ∀ item ∈ observations, Row maximum item) (inputWidth : inputBits ≤ room) :
    SEAMatchRestrictionWork.budget inputBits observations ≤ observations.length*(rowPrice maximum room+3)+1 := by
  induction observations with
  | nil => simp only [SEAMatchRestrictionWork.budget, List.length_nil, Nat.zero_mul, Nat.zero_add, le_refl]
  | cons item rest ih =>
      have first := restriction_row_budget inputBits maximum room item (bounded item List.mem_cons_self) inputWidth
      have later := ih (fun row member => bounded row (List.mem_cons_of_mem _ member))
      simp only [SEAMatchRestrictionWork.budget, List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem restriction_budget (inputBits count maximum room : Nat) (observations : List Observation)
    (bounded : Bounded count maximum observations) (inputWidth : inputBits ≤ room) :
    SEAMatchRestrictionWork.budget inputBits observations ≤ restrictionPrice count maximum room := by
  apply (restriction_rows inputBits maximum room observations bounded.rows inputWidth).trans
  exact Nat.add_le_add_right (Nat.mul_le_mul_right _ bounded.length) 1

theorem product_budget (modulus modulusBits count maximum : Nat) (observations : List Observation)
    (bounded : Bounded count maximum observations) (width : modulus.size ≤ modulusBits) :
    SEARestrictionProductWork.budget modulus observations ≤ productPrice count maximum modulusBits := by
  have rows := (ell_sum observations maximum bounded.rows).trans (Nat.mul_le_mul_right _ bounded.length)
  have room : modulus.size+SEARestrictionProductWork.ellBits observations ≤ modulusBits+count*maximum.size := by omega
  have length := bounded.length
  unfold SEARestrictionProductWork.budget productPrice SEARestrictionProductWork.rowsBudget
  gcongr

theorem guard_budget (root inputBits : Nat) (trace : Int) (bounded : trace.natAbs.size ≤ inputBits) :
    SEAControllerFinishWork.guardCost root trace ≤ guardPrice root inputBits := by
  let room := inputBits+(2*root+1).size+1
  have copied := charge_bound trace 0 room (by dsimp only [room]; omega) (by simp)
  have ceiling : SEAControllerFinishWork.ceiling root = ((2*root+1 : Nat) : Int) := by
    unfold SEAControllerFinishWork.ceiling
    push_cast
    rfl
  have absolute : |trace|.natAbs.size ≤ room := by simpa only [Int.natAbs_abs] using bounded.trans (by dsimp only [room]; omega)
  have ceilingBits : (SEAControllerFinishWork.ceiling root).natAbs.size ≤ room := by
    rw [ceiling, Int.natAbs_natCast]
    dsimp only [room]
    omega
  have tested := charge_bound |trace| (SEAControllerFinishWork.ceiling root) room absolute ceilingBits
  unfold SEAControllerFinishWork.guardCost guardPrice
  dsimp only [room] at copied tested
  omega

theorem order_budget (p inputBits : Nat) (trace : Int) (bounded : trace.natAbs.size ≤ inputBits) :
    SEAControllerFinishWork.orderCost p trace ≤ orderPrice p inputBits := by
  have plus : (p : Int)+1 = ((p+1 : Nat) : Int) := by push_cast; rfl
  have plusBits : ((p : Int)+1).natAbs.size ≤ (p+1).size+inputBits+1 := by
    rw [plus, Int.natAbs_natCast]
    omega
  have subtracted := charge_bound ((p : Int)+1) trace ((p+1).size+inputBits+1) plusBits (by omega)
  unfold SEAControllerFinishWork.orderCost orderPrice
  omega

theorem finish_budget (p root count maximum inputBits : Nat) (trace : Int) (observations : List Observation)
    (bounded : Bounded count maximum observations) (traceWidth : trace.natAbs.size ≤ inputBits) :
    SEAControllerFinishWork.budget p root trace observations ≤ finishPrice p root count maximum inputBits := by
  have guard := guard_budget root inputBits trace traceWidth
  have order := order_budget p inputBits trace traceWidth
  have checked := restriction_budget trace.natAbs.size count maximum inputBits observations bounded traceWidth
  have product := product_budget 1 1 count maximum observations bounded (Nat.le_refl _)
  have length := bounded.length
  unfold SEAControllerFinishWork.budget finishPrice
  omega

theorem finish_complete_cost (csharp : Bool) (p root count maximum inputBits : Nat) (trace : Int) (observations : List Observation)
    (bounded : Bounded count maximum observations) (traceWidth : trace.natAbs.size ≤ inputBits)
    (positive : ∀ item ∈ observations, 0 < item.ell) :
    (SEAControllerFinishWork.compute csharp p root trace observations).work ≤ finishPrice p root count maximum inputBits :=
  (SEAControllerFinishWork.complete_cost csharp p root trace observations positive).trans
    (finish_budget p root count maximum inputBits trace observations bounded traceWidth)

end Cryptopals.SEAUniformFinishPrices
