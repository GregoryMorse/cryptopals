import SEAMatchRightLookupWork
import SEAFilteredSelectionWork

set_option autoImplicit false
set_option Elab.async false

/-! Monotone prices for the implemented scalar/table/filter schedules.
No group callback or ideal hash-table price is supplied. Field-dependent
prices remain the already proved manual affine arithmetic budgets. -/
namespace Cryptopals.SEAUniformGroupPrices

def setupBits (p traceBits baseBits groupBits : Nat) : Nat := 2*(p.size+traceBits+baseBits+2*groupBits+2)+4

def setupPrice (p traceBits baseBits groupBits : Nat) : Nat :=
  4*(2*setupBits p traceBits baseBits groupBits+1)^2+
    3*SEAGroupArithmeticWork.scaleBudget p (setupBits p traceBits baseBits groupBits)+6

theorem scale_budget_mono (p bits room : Nat) (bounded : bits ≤ room) :
    SEAGroupArithmeticWork.scaleBudget p bits ≤ SEAGroupArithmeticWork.scaleBudget p room := by
  unfold SEAGroupArithmeticWork.scaleBudget AffineMembershipWork.validatedScalarBudget
    AffineScalarWork.signedBudget AffineScalarWork.naturalBudget
  gcongr

attribute [local irreducible] SEAGroupArithmeticWork.scaleBudget
  SEAGroupArithmeticWork.negationBudget SEAGroupArithmeticWork.additionBudget
  SEAGroupPointKeyWork.encodingBudget

theorem setup_budget (p : Nat) (trace : Int) (base left right traceBits baseBits groupBits : Nat)
    (traceWidth : trace.natAbs.size ≤ traceBits) (baseWidth : base.size ≤ baseBits)
    (leftWidth : left.size ≤ groupBits) (rightWidth : right.size ≤ groupBits) :
    SEAMatchingSetupWork.budget p trace base left right ≤ setupPrice p traceBits baseBits groupBits := by
  have width : SEAMatchingSetupWork.bits p trace base left right ≤ setupBits p traceBits baseBits groupBits := by
    unfold SEAMatchingSetupWork.bits SEAMatchingSetupWork.operandBits setupBits
    omega
  have scalar := scale_budget_mono p _ _ width
  have arithmetic : 4*(2*SEAMatchingSetupWork.bits p trace base left right+1)^2 ≤
      4*(2*setupBits p traceBits baseBits groupBits+1)^2 := by gcongr
  unfold SEAMatchingSetupWork.budget setupPrice
  exact Nat.add_le_add_right (Nat.add_le_add arithmetic (Nat.mul_le_mul_left 3 scalar)) 6

theorem left_row_budget_mono (p bits room : Nat) (bounded : bits ≤ room) :
    SEAMatchingTableWork.leftRowBudget p bits ≤ SEAMatchingTableWork.leftRowBudget p room := by
  have scaled := scale_budget_mono p bits room bounded
  unfold SEAMatchingTableWork.leftRowBudget
  omega

theorem table_budget (p bits room limit count : Nat) (width : bits ≤ room) (length : count ≤ limit) :
    SEAMatchingTableWork.buildBudget p bits limit count ≤ SEAMatchingTableWork.buildBudget p room limit limit := by
  have row := left_row_budget_mono p bits room width
  unfold SEAMatchingTableWork.buildBudget
  gcongr

theorem right_budget_mono (p bits room limit : Nat) (width : bits ≤ room) :
    SEAMatchRightLookupWork.budget p bits limit ≤ SEAMatchRightLookupWork.budget p room limit := by
  have scaled := scale_budget_mono p bits room width
  unfold SEAMatchRightLookupWork.budget SEAMatchingTableWork.rightRowBudget
  omega

theorem filtered_budget (p bits capacity pointCount count : Nat) (points : pointCount ≤ count) :
    SEAFilteredSelectionWork.budget p bits capacity pointCount ≤ SEAFilteredSelectionWork.budget p bits capacity count := by
  have maximum := Nat.mul_le_mul_right capacity (Nat.succ_le_succ points)
  have maximumBits := Nat.size_le_size maximum
  dsimp only [SEAFilteredSelectionWork.budget, SEAFilteredSelectionWork.maximum,
    SEAAdditionalPointScanWork.budget, SEAAdditionalPointScanWork.overhead]
  gcongr

end Cryptopals.SEAUniformGroupPrices
