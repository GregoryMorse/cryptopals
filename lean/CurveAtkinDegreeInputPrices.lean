import CurveAtkinQuotientInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Original-level prices for the complete guarded equal-factor-degree
scan. Actual cache growth, all rejected orders, proper-suborder tests and
factorization are paid; the source's once-only growth accounting is kept. -/
namespace Cryptopals.CurveAtkinDegreeInputPrices

theorem nat_unit_mono (n cap : Nat) (within : n ≤ cap) :
    SEAAtkinDegreePrices.natUnit n ≤ SEAAtkinDegreePrices.natUnit cap := by
  have indices := Nat.size_le_size (show n+2 ≤ cap+2 by omega)
  unfold SEAAtkinDegreePrices.natUnit
  gcongr

theorem comparison_mono (p n cap : Nat) (within : n ≤ cap) :
    SEAAtkinDegreePrices.comparisonBudget p n ≤ SEAAtkinDegreePrices.comparisonBudget p cap := by
  have integer := nat_unit_mono n cap within
  unfold SEAAtkinDegreePrices.comparisonBudget
  gcongr

theorem shape_mono (p ell count level countCap : Nat) (selected : ell ≤ level) (length : count ≤ countCap) :
    SEAAtkinDegreeShapeWork.budget p ell count ≤ SEAAtkinDegreeShapeWork.budget p level countCap := by
  have integer := nat_unit_mono (count+ell+2) (countCap+level+2) (by omega)
  unfold SEAAtkinDegreeShapeWork.budget
  omega

theorem squarefree_mono (p ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinDegreeSquarefreeWork.budget p ell ≤ SEAAtkinDegreeSquarefreeWork.budget p level := by
  have derivative := CurveKernelScreenInputPrices.derivative_mono p p.size (ell+2) p.size (level+2) (Nat.le_refl _) (by omega)
  have gcd := CurveResiduePolynomialPrices.fixed_gcd_mono p (ell+2) (level+2) (by omega)
  have integer := nat_unit_mono (ell+1) (level+1) (by omega)
  unfold SEAAtkinDegreeSquarefreeWork.budget
  omega

theorem fixed_mono (p ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinDegreeFixedWork.budget p ell ≤ SEAAtkinDegreeFixedWork.budget p level := by
  have added := CurveResiduePolynomialPrices.fixed_add_mono p (ell+1) (level+1) (by omega)
  have gcd := CurveResiduePolynomialPrices.fixed_gcd_mono p (ell+2) (level+2) (by omega)
  have integer := nat_unit_mono (ell+1) (level+1) (by omega)
  unfold SEAAtkinDegreeFixedWork.budget
  omega

theorem control_mono (count cap : Nat) (within : count ≤ cap) :
    SEAAtkinFrobeniusStepWork.controlBudget count ≤ SEAAtkinFrobeniusStepWork.controlBudget cap := by
  have indices := Nat.size_le_size within
  unfold SEAAtkinFrobeniusStepWork.controlBudget
  gcongr

theorem round_mono (count cap : Nat) (within : count ≤ cap) :
    SEAAtkinFrobeniusScanBounds.roundBudget count ≤ SEAAtkinFrobeniusScanBounds.roundBudget cap := by
  have control := control_mono count cap within
  have bits := CurveResiduePolynomialPrices.binary_control_mono count cap within
  unfold SEAAtkinFrobeniusScanBounds.roundBudget
  omega

theorem cap_mono (ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinDegreeCacheWork.cap ell ≤ SEAAtkinDegreeCacheWork.cap level :=
  Nat.size_le_size (show ell+1 ≤ level+1 by omega)

def composePrice (p level : Nat) : Nat := CurveAtkinQuotientInputPrices.composePrice p.size (level+1) (level+1)

theorem compose_bound (host : Bool) (p ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinFrobeniusStepWork.composeBudget host p (ell+1) ≤ composePrice p level := by
  exact CurveAtkinQuotientInputPrices.compose_bound host p.size (ell+1) (ell+1) (ell+1)
    p.size (level+1) (level+1) (Nat.le_refl _) (by omega) (by omega) (by omega)

def growthPrice (p level : Nat) : Nat :=
  composePrice p level+2*SEAAtkinFrobeniusStepWork.controlBudget (SEAAtkinDegreeCacheWork.cap level)+
    SEAAtkinDegreeCacheWork.cap level+9

theorem growth_bound (host : Bool) (p ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinDegreeCacheWork.growthBudget host p ell ≤ growthPrice p level := by
  have caps := cap_mono ell level selected
  have compose := compose_bound host p ell level selected
  have controls := control_mono _ _ caps
  unfold SEAAtkinDegreeCacheWork.growthBudget SEAAtkinFrobeniusStepWork.growthBudget growthPrice
  omega

def callPrice (p level : Nat) : Nat :=
  SEAAtkinDegreeCacheWork.cap level*
    (SEAAtkinFrobeniusStepWork.controlBudget (SEAAtkinDegreeCacheWork.cap level)+composePrice p level+
      SEAAtkinFrobeniusScanBounds.roundBudget (SEAAtkinDegreeCacheWork.cap level))+1

theorem call_bound (host : Bool) (p ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinDegreeCacheWork.callBudget host p ell ≤ callPrice p level := by
  have caps := cap_mono ell level selected
  have compose := compose_bound host p ell level selected
  have controls := control_mono _ _ caps
  have rounds := round_mono _ _ caps
  unfold SEAAtkinDegreeCacheWork.callBudget SEAAtkinFrobeniusStepWork.selectionBudget callPrice
  gcongr

theorem divisor_mono (n cap : Nat) (within : n ≤ cap) :
    SEAAtkinDivisorWork.budget n ≤ SEAAtkinDivisorWork.budget cap := by
  have indices := Nat.size_le_size within
  have roots := Nat.sqrt_le_sqrt within
  unfold SEAAtkinDivisorWork.budget SEAAtkinDivisorBounds.height
    SEAAtkinDivisorPrices.outerUnit SEAAtkinDivisorPrices.stripUnit SEAAtkinDivisorPrices.guardBudget
    SEAAtkinDivisorPrices.checkBudget SEAAtkinDivisorPrices.divideBudget SEAAtkinDivisorPrices.incrementBudget
    SEAAtkinDivisorPrices.finishBudget SEAAtkinDivisorPrices.appendBudget SEAAtkinDivisorPrices.unit
  gcongr

def properPrice (p level : Nat) : Nat :=
  callPrice p level+SEAAtkinDegreeFixedWork.budget p level+3*SEAAtkinDegreePrices.natUnit (level+1)+10

theorem proper_bound (host : Bool) (p ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinDegreeProperWork.checkBudget host p ell ≤ properPrice p level := by
  have called := call_bound host p ell level selected
  have fixed := fixed_mono p ell level selected
  have integer := nat_unit_mono (ell+1) (level+1) (by omega)
  unfold SEAAtkinDegreeProperWork.checkBudget properPrice
  omega

def outerPrice (p level : Nat) : Nat :=
  5*SEAAtkinDegreePrices.natUnit (level+1)+callPrice p level+SEAAtkinDegreePrices.comparisonBudget p (level+1)+17

theorem outer_bound (host : Bool) (p ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinDegreeOrdersWork.outerBudget host p ell ≤ outerPrice p level := by
  have called := call_bound host p ell level selected
  have integer := nat_unit_mono (ell+1) (level+1) (by omega)
  have compared := comparison_mono p (ell+1) (level+1) (by omega)
  unfold SEAAtkinDegreeOrdersWork.outerBudget outerPrice
  omega

def extraPrice (p level : Nat) : Nat :=
  SEAAtkinDivisorWork.budget (level+1)+(SEAAtkinDegreeCacheWork.cap level-1)*properPrice p level+1

theorem extra_bound (host : Bool) (p ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinDegreeOrdersWork.extraBudget host p ell ≤ extraPrice p level := by
  have caps := cap_mono ell level selected
  have count : SEAAtkinDegreeCacheWork.cap ell-1 ≤ SEAAtkinDegreeCacheWork.cap level-1 := by omega
  have proper := proper_bound host p ell level selected
  have factored := divisor_mono (ell+1) (level+1) (by omega)
  have product := Nat.mul_le_mul count proper
  unfold SEAAtkinDegreeOrdersWork.extraBudget extraPrice
  omega

theorem terminal_mono (ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinDegreeOrdersWork.terminalBudget ell ≤ SEAAtkinDegreeOrdersWork.terminalBudget level := by
  have integer := nat_unit_mono (ell+1) (level+1) (by omega)
  unfold SEAAtkinDegreeOrdersWork.terminalBudget
  omega

theorem setup_mono (ell count level countCap : Nat) (selected : ell ≤ level) (length : count ≤ countCap) :
    SEAAtkinDegreePreludeWork.setupBudget ell count ≤ SEAAtkinDegreePreludeWork.setupBudget level countCap := by
  have integer := nat_unit_mono (ell+1) (level+1) (by omega)
  unfold SEAAtkinDegreePreludeWork.setupBudget
  omega

def preludePrice (p level count : Nat) : Nat :=
  CurveAtkinQuotientInputPrices.seedPrice p.size (level+1)+SEAAtkinDegreeFixedWork.budget p level+
    SEAAtkinDegreePreludeWork.setupBudget level count+6

theorem prelude_bound (host : Bool) (p ell count level countCap : Nat) (selected : ell ≤ level) (length : count ≤ countCap) :
    SEAAtkinDegreePreludeWork.budget host p ell count ≤ preludePrice p level countCap := by
  have seed := CurveAtkinQuotientInputPrices.seed_bound host p (ell+1) (level+1) (by omega)
  have fixed := fixed_mono p ell level selected
  have setup := setup_mono ell count level countCap selected length
  unfold SEAAtkinDegreePreludeWork.budget preludePrice
  omega

def degreePrice (p level count : Nat) : Nat :=
  SEAAtkinDegreeShapeWork.budget p level count+SEAAtkinDegreeSquarefreeWork.budget p level+
    preludePrice p level count+(SEAAtkinDegreeCacheWork.cap level-1)*growthPrice p level+
    level*outerPrice p level+extraPrice p level+SEAAtkinDegreeOrdersWork.terminalBudget level+6

theorem budget_bound (host : Bool) (p ell count level countCap : Nat) (selected : ell ≤ level) (length : count ≤ countCap) :
    SEAAtkinDegreeWork.budget host p ell count ≤ degreePrice p level countCap := by
  have shape := shape_mono p ell count level countCap selected length
  have square := squarefree_mono p ell level selected
  have prelude := prelude_bound host p ell count level countCap selected length
  have caps := cap_mono ell level selected
  have count : SEAAtkinDegreeCacheWork.cap ell-1 ≤ SEAAtkinDegreeCacheWork.cap level-1 := by omega
  have growth := growth_bound host p ell level selected
  have grown := Nat.mul_le_mul count growth
  have outer := outer_bound host p ell level selected
  have scanned := Nat.mul_le_mul selected outer
  have extra := extra_bound host p ell level selected
  have terminal := terminal_mono ell level selected
  unfold SEAAtkinDegreeWork.budget degreePrice
  omega

theorem complete_cost (host : Bool) (p ell level countCap : Nat) [Fact (Nat.Prime p)]
    (input : SEAAtkinDegreeInput.Input p) (one : 1 ≤ ell) (selected : ell ≤ level) (length : input.cells.length ≤ countCap) :
    (SEAAtkinDegreeWork.compute host p ell input one).cost ≤ degreePrice p level countCap :=
  (SEAAtkinDegreeWork.complete_cost host p ell input one).trans
    (budget_bound host p ell input.cells.length level countCap selected length)

theorem parent_degree_bound (host : Bool) (p ell level : Nat) (selected : ell ≤ level) :
    SEAAtkinDegreeWork.budget host p ell (ell+2) ≤ degreePrice p level (level+2) :=
  budget_bound host p ell (ell+2) level (level+2) selected (by omega)

end Cryptopals.CurveAtkinDegreeInputPrices
