import CurveArithmeticPowerModel
import CurveAuxiliaryAdministrationPrice
import EuclideanWorkBound
import ManualSquareRootBitWork
import PythonSquareRootPolicyWork
import SchoofCoefficientBitBudget
import SchoofCounterBoundaryWork
import SchoofCounterRootPolicyWork
import SchoofCounterSelectionWork
import SchoofCrtRecoveryWork
import SchoofCrtStepWork
import SchoofCurveGuardWork
import SchoofDerivativeWork
import SchoofDivisionIndexWork
import SchoofDivisionPublicGuard
import SchoofDivisionWeightedPublicTagged
import SchoofFrobeniusWork
import SchoofMemoLookupWork
import SchoofModularSumWork
import SchoofModulusConstructionWork
import SchoofNextAuxiliaryWork
import SchoofNextPrimeProgram
import SchoofOddSelectorProgram
import SchoofPointScanWork
import SchoofPolynomialInverseWork
import SchoofPreparedInitializationWork
import SchoofPreparedTraceBody
import SchoofRetryResultWork
import SchoofTrialPrimeProgram
import SchoofTrialPrimeWork

set_option autoImplicit false
set_option Elab.async false

/-! Uniform source-specific control-price conversions. Generated proof terms
are checked against the original definitions; no execution or sampling. -/
namespace Cryptopals.CurveArithmeticClassicalControls

open CurveArithmeticPowerModel

theorem auxiliary_administration_price_read_price_bound (count : Nat) (size : Nat) (operand0 : (count).size ≤ size) :
    CurveAuxiliaryAdministrationPrice.readPrice count ≤ 22*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded (count).size size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*(count).size) size 2 1 := multiply 2 (count).size size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((2*(count).size)+1) size 3 1 := add (2*(count).size) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded (((2*(count).size)+1)^2) size 9 2 := power ((2*(count).size)+1) size 3 1 2 bound4
  have bound6 : Bounded (2*(((2*(count).size)+1)^2)) size 18 2 := multiply 2 (((2*(count).size)+1)^2) size 2 9 0 2 bound0 bound5
  have bound7 : Bounded 4 size 4 0 := constant_bound size 4
  have bound8 : Bounded ((2*(((2*(count).size)+1)^2))+4) size 22 2 := add (2*(((2*(count).size)+1)^2)) 4 size 18 4 2 0 bound6 bound7
  exact bound8

theorem auxiliary_administration_price_refinement_counter_price_bound (count : Nat) (size : Nat) (operand0 : (count).size ≤ size) :
    CurveAuxiliaryAdministrationPrice.refinementCounterPrice count ≤ 25*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded (count).size size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded 1 size 1 0 := constant_bound size 1
  have bound3 : Bounded ((count).size+1) size 2 1 := add (count).size 1 size 1 1 1 0 bound1 bound2
  have bound4 : Bounded (2*((count).size+1)) size 4 1 := multiply 2 ((count).size+1) size 2 2 0 1 bound0 bound3
  have bound5 : Bounded ((2*((count).size+1))+1) size 5 1 := add (2*((count).size+1)) 1 size 4 1 1 0 bound4 bound2
  have bound6 : Bounded (((2*((count).size+1))+1)^2) size 25 2 := power ((2*((count).size+1))+1) size 5 1 2 bound5
  exact bound6

theorem euclidean_work_bound_division_charge_bound (left right : Nat) (size : Nat) (operand0 : (left).size ≤ size) (operand1 : (right).size ≤ size) :
    EuclideanWorkBound.divisionCharge left right ≤ 9*(size+1)^2 := by
  have bound0 : Bounded (left).size size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded (right).size size 1 1 := operand1.trans (size_bound size)
  have bound2 : Bounded ((left).size+(right).size) size 2 1 := add (left).size (right).size size 1 1 1 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded (((left).size+(right).size)+1) size 3 1 := add ((left).size+(right).size) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded ((((left).size+(right).size)+1)^2) size 9 2 := power (((left).size+(right).size)+1) size 3 1 2 bound4
  exact bound5

theorem manual_square_root_bit_round_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    ManualSquareRootBitWork.roundBudget bits ≤ 112*(size+1)^2 := by
  have bound0 : Bounded 4 size 4 0 := constant_bound size 4
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded (bits+1) size 2 1 := add bits 1 size 1 1 1 0 bound2 bound3
  have bound5 : Bounded (2*(bits+1)) size 4 1 := multiply 2 (bits+1) size 2 2 0 1 bound1 bound4
  have bound6 : Bounded ((2*(bits+1))+1) size 5 1 := add (2*(bits+1)) 1 size 4 1 1 0 bound5 bound3
  have bound7 : Bounded (((2*(bits+1))+1)^2) size 25 2 := power ((2*(bits+1))+1) size 5 1 2 bound6
  have bound8 : Bounded (4*(((2*(bits+1))+1)^2)) size 100 2 := multiply 4 (((2*(bits+1))+1)^2) size 4 25 0 2 bound0 bound7
  have bound9 : Bounded 12 size 12 0 := constant_bound size 12
  have bound10 : Bounded ((4*(((2*(bits+1))+1)^2))+12) size 112 2 := add (4*(((2*(bits+1))+1)^2)) 12 size 100 12 2 0 bound8 bound9
  exact bound10

theorem python_square_root_policy_guard_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    PythonSquareRootPolicyWork.guardBudget bits ≤ 140*(size+1)^2 := by
  have bound0 : Bounded 5 size 5 0 := constant_bound size 5
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound1 bound2
  have bound4 : Bounded 3 size 3 0 := constant_bound size 3
  have bound5 : Bounded ((2*bits)+3) size 5 1 := add (2*bits) 3 size 2 3 1 0 bound3 bound4
  have bound6 : Bounded (((2*bits)+3)^2) size 25 2 := power ((2*bits)+3) size 5 1 2 bound5
  have bound7 : Bounded (5*(((2*bits)+3)^2)) size 125 2 := multiply 5 (((2*bits)+3)^2) size 5 25 0 2 bound0 bound6
  have bound8 : Bounded ((5*(((2*bits)+3)^2))+bits) size 126 2 := add (5*(((2*bits)+3)^2)) bits size 125 1 2 1 bound7 bound2
  have bound9 : Bounded 14 size 14 0 := constant_bound size 14
  have bound10 : Bounded (((5*(((2*bits)+3)^2))+bits)+14) size 140 2 := add ((5*(((2*bits)+3)^2))+bits) 14 size 126 14 2 0 bound8 bound9
  exact bound10

theorem python_square_root_policy_initialization_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    PythonSquareRootPolicyWork.initializationBudget bits ≤ 163*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 3 size 3 0 := constant_bound size 3
  have bound4 : Bounded 5 size 5 0 := constant_bound size 5
  have bound5 : Bounded ((2*bits)+5) size 7 1 := add (2*bits) 5 size 2 5 1 0 bound2 bound4
  have bound6 : Bounded (((2*bits)+5)^2) size 49 2 := power ((2*bits)+5) size 7 1 2 bound5
  have bound7 : Bounded (3*(((2*bits)+5)^2)) size 147 2 := multiply 3 (((2*bits)+5)^2) size 3 49 0 2 bound3 bound6
  have bound8 : Bounded ((2*bits)+(3*(((2*bits)+5)^2))) size 149 2 := add (2*bits) (3*(((2*bits)+5)^2)) size 2 147 1 2 bound2 bound7
  have bound9 : Bounded 14 size 14 0 := constant_bound size 14
  have bound10 : Bounded (((2*bits)+(3*(((2*bits)+5)^2)))+14) size 163 2 := add ((2*bits)+(3*(((2*bits)+5)^2))) 14 size 149 14 2 0 bound8 bound9
  exact bound10

theorem coefficient_bit_budget_budget_bound (leftLength rightLength leftBits rightBits primeBits : Nat) (size : Nat) (operand0 : leftBits ≤ size) (operand1 : leftLength ≤ size) (operand2 : primeBits ≤ size) (operand3 : rightBits ≤ size) (operand4 : rightLength ≤ size) :
    SchoofCoefficientBitBudget.budget leftLength rightLength leftBits rightBits primeBits ≤ 355*(size+1)^4 := by
  have bound0 : Bounded leftLength size 1 1 := operand1.trans (size_bound size)
  have bound1 : Bounded rightLength size 1 1 := operand4.trans (size_bound size)
  have bound2 : Bounded 2 size 2 0 := constant_bound size 2
  have bound3 : Bounded (leftLength).size size 1 1 := bit_size leftLength size 1 1 bound0
  have bound4 : Bounded (rightLength).size size 1 1 := bit_size rightLength size 1 1 bound1
  have bound5 : Bounded ((leftLength).size+(rightLength).size) size 2 1 := add (leftLength).size (rightLength).size size 1 1 1 1 bound3 bound4
  have bound6 : Bounded leftBits size 1 1 := operand0.trans (size_bound size)
  have bound7 : Bounded (((leftLength).size+(rightLength).size)+leftBits) size 3 1 := add ((leftLength).size+(rightLength).size) leftBits size 2 1 1 1 bound5 bound6
  have bound8 : Bounded rightBits size 1 1 := operand3.trans (size_bound size)
  have bound9 : Bounded ((((leftLength).size+(rightLength).size)+leftBits)+rightBits) size 4 1 := add (((leftLength).size+(rightLength).size)+leftBits) rightBits size 3 1 1 1 bound7 bound8
  have bound10 : Bounded 1 size 1 0 := constant_bound size 1
  have bound11 : Bounded (((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1) size 5 1 := add ((((leftLength).size+(rightLength).size)+leftBits)+rightBits) 1 size 4 1 1 0 bound9 bound10
  have bound12 : Bounded (2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)) size 10 1 := multiply 2 (((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1) size 2 5 0 1 bound2 bound11
  have bound13 : Bounded ((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1) size 11 1 := add (2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)) 1 size 10 1 1 0 bound12 bound10
  have bound14 : Bounded (((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2) size 121 2 := power ((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1) size 11 1 2 bound13
  have bound15 : Bounded (2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2)) size 242 2 := multiply 2 (((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2) size 2 121 0 2 bound2 bound14
  have bound16 : Bounded 5 size 5 0 := constant_bound size 5
  have bound17 : Bounded ((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5) size 247 2 := add (2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2)) 5 size 242 5 2 0 bound15 bound16
  have bound18 : Bounded (rightLength*((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5)) size 247 3 := multiply rightLength ((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5) size 1 247 1 2 bound1 bound17
  have bound19 : Bounded 4 size 4 0 := constant_bound size 4
  have bound20 : Bounded ((rightLength*((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5))+4) size 251 3 := add (rightLength*((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5)) 4 size 247 4 3 0 bound18 bound19
  have bound21 : Bounded (leftLength*((rightLength*((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5))+4)) size 251 4 := multiply leftLength ((rightLength*((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5))+4) size 1 251 1 3 bound0 bound20
  have bound22 : Bounded (leftLength+rightLength) size 2 1 := add leftLength rightLength size 1 1 1 1 bound0 bound1
  have bound23 : Bounded primeBits size 1 1 := operand2.trans (size_bound size)
  have bound24 : Bounded ((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits) size 6 1 := add (((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1) primeBits size 5 1 1 1 bound11 bound23
  have bound25 : Bounded (((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1) size 7 1 := add ((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits) 1 size 6 1 1 0 bound24 bound10
  have bound26 : Bounded ((((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1)^2) size 49 2 := power (((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1) size 7 1 2 bound25
  have bound27 : Bounded (((((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1)^2)+2) size 51 2 := add ((((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1)^2) 2 size 49 2 2 0 bound26 bound2
  have bound28 : Bounded ((leftLength+rightLength)*(((((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1)^2)+2)) size 102 3 := multiply (leftLength+rightLength) (((((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1)^2)+2) size 2 51 1 2 bound22 bound27
  have bound29 : Bounded ((leftLength*((rightLength*((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5))+4))+((leftLength+rightLength)*(((((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1)^2)+2))) size 353 4 := add (leftLength*((rightLength*((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5))+4)) ((leftLength+rightLength)*(((((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1)^2)+2)) size 251 102 4 3 bound21 bound28
  have bound30 : Bounded (((leftLength*((rightLength*((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5))+4))+((leftLength+rightLength)*(((((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1)^2)+2)))+2) size 355 4 := add ((leftLength*((rightLength*((2*(((2*(((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1))+1)^2))+5))+4))+((leftLength+rightLength)*(((((((((leftLength).size+(rightLength).size)+leftBits)+rightBits)+1)+primeBits)+1)^2)+2))) 2 size 353 2 4 0 bound29 bound2
  exact bound30

theorem counter_boundary_order_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SchoofCounterBoundaryWork.orderBudget bits ≤ 350*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded 5 size 5 0 := constant_bound size 5
  have bound3 : Bounded (bits+5) size 6 1 := add bits 5 size 1 5 1 0 bound1 bound2
  have bound4 : Bounded (2*(bits+5)) size 12 1 := multiply 2 (bits+5) size 2 6 0 1 bound0 bound3
  have bound5 : Bounded 1 size 1 0 := constant_bound size 1
  have bound6 : Bounded ((2*(bits+5))+1) size 13 1 := add (2*(bits+5)) 1 size 12 1 1 0 bound4 bound5
  have bound7 : Bounded (((2*(bits+5))+1)^2) size 169 2 := power ((2*(bits+5))+1) size 13 1 2 bound6
  have bound8 : Bounded (2*(((2*(bits+5))+1)^2)) size 338 2 := multiply 2 (((2*(bits+5))+1)^2) size 2 169 0 2 bound0 bound7
  have bound9 : Bounded 12 size 12 0 := constant_bound size 12
  have bound10 : Bounded ((2*(((2*(bits+5))+1)^2))+12) size 350 2 := add (2*(((2*(bits+5))+1)^2)) 12 size 338 12 2 0 bound8 bound9
  exact bound10

theorem counter_root_policy_construction_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SchoofCounterRootPolicyWork.constructionBudget bits ≤ 170*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded 3 size 3 0 := constant_bound size 3
  have bound3 : Bounded (bits+3) size 4 1 := add bits 3 size 1 3 1 0 bound1 bound2
  have bound4 : Bounded (2*(bits+3)) size 8 1 := multiply 2 (bits+3) size 2 4 0 1 bound0 bound3
  have bound5 : Bounded 1 size 1 0 := constant_bound size 1
  have bound6 : Bounded ((2*(bits+3))+1) size 9 1 := add (2*(bits+3)) 1 size 8 1 1 0 bound4 bound5
  have bound7 : Bounded (((2*(bits+3))+1)^2) size 81 2 := power ((2*(bits+3))+1) size 9 1 2 bound6
  have bound8 : Bounded (2*(((2*(bits+3))+1)^2)) size 162 2 := multiply 2 (((2*(bits+3))+1)^2) size 2 81 0 2 bound0 bound7
  have bound9 : Bounded 8 size 8 0 := constant_bound size 8
  have bound10 : Bounded ((2*(((2*(bits+3))+1)^2))+8) size 170 2 := add (2*(((2*(bits+3))+1)^2)) 8 size 162 8 2 0 bound8 bound9
  exact bound10

theorem counter_selection_candidate_budget_bound (fieldBits valueBits : Nat) (preselected : Bool) (count available : Nat) (size : Nat) (operand0 : (count).size ≤ size) (operand1 : available ≤ size) (operand2 : fieldBits ≤ size) (operand3 : valueBits ≤ size) :
    SchoofCounterSelectionWork.candidateBudget fieldBits valueBits preselected count available ≤ 30*(size+1)^2 := by
  have bound0 : Bounded valueBits size 1 1 := operand3.trans (size_bound size)
  have bound1 : Bounded fieldBits size 1 1 := operand2.trans (size_bound size)
  have bound2 : Bounded (valueBits+fieldBits) size 2 1 := add valueBits fieldBits size 1 1 1 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((valueBits+fieldBits)+1) size 3 1 := add (valueBits+fieldBits) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded (((valueBits+fieldBits)+1)^2) size 9 2 := power ((valueBits+fieldBits)+1) size 3 1 2 bound4
  have bound6 : Bounded 4 size 4 0 := constant_bound size 4
  have bound7 : Bounded ((((valueBits+fieldBits)+1)^2)+4) size 13 2 := add (((valueBits+fieldBits)+1)^2) 4 size 9 4 2 0 bound5 bound6
  have bound8 : Bounded (count).size size 1 1 := operand0.trans (size_bound size)
  have bound9 : Bounded available size 1 1 := operand1.trans (size_bound size)
  have bound10 : Bounded (available).size size 1 1 := bit_size available size 1 1 bound9
  have bound11 : Bounded ((count).size+(available).size) size 2 1 := add (count).size (available).size size 1 1 1 1 bound8 bound10
  have bound12 : Bounded (((count).size+(available).size)+1) size 3 1 := add ((count).size+(available).size) 1 size 2 1 1 0 bound11 bound3
  have bound13 : Bounded ((((count).size+(available).size)+1)^2) size 9 2 := power (((count).size+(available).size)+1) size 3 1 2 bound12
  have bound14 : Bounded (((((count).size+(available).size)+1)^2)+available) size 10 2 := add ((((count).size+(available).size)+1)^2) available size 9 1 2 1 bound13 bound9
  have bound15 : Bounded 7 size 7 0 := constant_bound size 7
  have bound16 : Bounded ((((((count).size+(available).size)+1)^2)+available)+7) size 17 2 := add (((((count).size+(available).size)+1)^2)+available) 7 size 10 7 2 0 bound14 bound15
  have bound17 : Bounded 0 size 0 0 := constant_bound size 0
  have bound18 : Bounded (if preselected then ((((((count).size+(available).size)+1)^2)+available)+7) else 0) size 17 2 := choose (preselected = true) ((((((count).size+(available).size)+1)^2)+available)+7) 0 size 17 2 (weaken ((((((count).size+(available).size)+1)^2)+available)+7) size 17 2 17 2 bound16 (by decide) (by decide)) (weaken 0 size 0 0 17 2 bound17 (by decide) (by decide))
  have bound19 : Bounded (((((valueBits+fieldBits)+1)^2)+4)+(if preselected then ((((((count).size+(available).size)+1)^2)+available)+7) else 0)) size 30 2 := add ((((valueBits+fieldBits)+1)^2)+4) (if preselected then ((((((count).size+(available).size)+1)^2)+available)+7) else 0) size 13 17 2 2 bound7 bound18
  exact bound19

theorem counter_selection_increment_budget_bound (count : Nat) (size : Nat) (operand0 : (count).size ≤ size) :
    SchoofCounterSelectionWork.incrementBudget count ≤ 12*(size+1)^2 := by
  have bound0 : Bounded (count).size size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded ((count).size+2) size 3 1 := add (count).size 2 size 1 2 1 0 bound0 bound1
  have bound3 : Bounded (((count).size+2)^2) size 9 2 := power ((count).size+2) size 3 1 2 bound2
  have bound4 : Bounded 3 size 3 0 := constant_bound size 3
  have bound5 : Bounded ((((count).size+2)^2)+3) size 12 2 := add (((count).size+2)^2) 3 size 9 3 2 0 bound3 bound4
  exact bound5

theorem counter_selection_test_budget_bound (modulusBits boundBits : Nat) (size : Nat) (operand0 : boundBits ≤ size) (operand1 : modulusBits ≤ size) :
    SchoofCounterSelectionWork.testBudget modulusBits boundBits ≤ 46*(size+1)^2 := by
  have bound0 : Bounded boundBits size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded 3 size 3 0 := constant_bound size 3
  have bound2 : Bounded (boundBits+3) size 4 1 := add boundBits 3 size 1 3 1 0 bound0 bound1
  have bound3 : Bounded ((boundBits+3)^2) size 16 2 := power (boundBits+3) size 4 1 2 bound2
  have bound4 : Bounded modulusBits size 1 1 := operand1.trans (size_bound size)
  have bound5 : Bounded (modulusBits+boundBits) size 2 1 := add modulusBits boundBits size 1 1 1 1 bound4 bound0
  have bound6 : Bounded ((modulusBits+boundBits)+3) size 5 1 := add (modulusBits+boundBits) 3 size 2 3 1 0 bound5 bound1
  have bound7 : Bounded (((modulusBits+boundBits)+3)^2) size 25 2 := power ((modulusBits+boundBits)+3) size 5 1 2 bound6
  have bound8 : Bounded (((boundBits+3)^2)+(((modulusBits+boundBits)+3)^2)) size 41 2 := add ((boundBits+3)^2) (((modulusBits+boundBits)+3)^2) size 16 25 2 2 bound3 bound7
  have bound9 : Bounded 5 size 5 0 := constant_bound size 5
  have bound10 : Bounded ((((boundBits+3)^2)+(((modulusBits+boundBits)+3)^2))+5) size 46 2 := add (((boundBits+3)^2)+(((modulusBits+boundBits)+3)^2)) 5 size 41 5 2 0 bound8 bound9
  exact bound10

theorem crt_recovery_finish_budget_bound (modulusBits stopBits checkBits : Nat) (size : Nat) (operand0 : checkBits ≤ size) (operand1 : modulusBits ≤ size) (operand2 : stopBits ≤ size) :
    SchoofCrtRecoveryWork.finishBudget modulusBits stopBits checkBits ≤ 626*(size+1)^2 := by
  have bound0 : Bounded 5 size 5 0 := constant_bound size 5
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded modulusBits size 1 1 := operand1.trans (size_bound size)
  have bound3 : Bounded stopBits size 1 1 := operand2.trans (size_bound size)
  have bound4 : Bounded (modulusBits+stopBits) size 2 1 := add modulusBits stopBits size 1 1 1 1 bound2 bound3
  have bound5 : Bounded checkBits size 1 1 := operand0.trans (size_bound size)
  have bound6 : Bounded ((modulusBits+stopBits)+checkBits) size 3 1 := add (modulusBits+stopBits) checkBits size 2 1 1 1 bound4 bound5
  have bound7 : Bounded (((modulusBits+stopBits)+checkBits)+2) size 5 1 := add ((modulusBits+stopBits)+checkBits) 2 size 3 2 1 0 bound6 bound1
  have bound8 : Bounded (2*(((modulusBits+stopBits)+checkBits)+2)) size 10 1 := multiply 2 (((modulusBits+stopBits)+checkBits)+2) size 2 5 0 1 bound1 bound7
  have bound9 : Bounded 1 size 1 0 := constant_bound size 1
  have bound10 : Bounded ((2*(((modulusBits+stopBits)+checkBits)+2))+1) size 11 1 := add (2*(((modulusBits+stopBits)+checkBits)+2)) 1 size 10 1 1 0 bound8 bound9
  have bound11 : Bounded (((2*(((modulusBits+stopBits)+checkBits)+2))+1)^2) size 121 2 := power ((2*(((modulusBits+stopBits)+checkBits)+2))+1) size 11 1 2 bound10
  have bound12 : Bounded (5*(((2*(((modulusBits+stopBits)+checkBits)+2))+1)^2)) size 605 2 := multiply 5 (((2*(((modulusBits+stopBits)+checkBits)+2))+1)^2) size 5 121 0 2 bound0 bound11
  have bound13 : Bounded ((5*(((2*(((modulusBits+stopBits)+checkBits)+2))+1)^2))+(((modulusBits+stopBits)+checkBits)+2)) size 610 2 := add (5*(((2*(((modulusBits+stopBits)+checkBits)+2))+1)^2)) (((modulusBits+stopBits)+checkBits)+2) size 605 5 2 1 bound12 bound7
  have bound14 : Bounded 16 size 16 0 := constant_bound size 16
  have bound15 : Bounded (((5*(((2*(((modulusBits+stopBits)+checkBits)+2))+1)^2))+(((modulusBits+stopBits)+checkBits)+2))+16) size 626 2 := add ((5*(((2*(((modulusBits+stopBits)+checkBits)+2))+1)^2))+(((modulusBits+stopBits)+checkBits)+2)) 16 size 610 16 2 0 bound13 bound14
  exact bound15

theorem crt_step_budget_bound (modulusBits ellBits : Nat) (size : Nat) (operand0 : ellBits ≤ size) (operand1 : modulusBits ≤ size) :
    SchoofCrtStepWork.budget modulusBits ellBits ≤ 554*(size+1)^2 := by
  have bound0 : Bounded 10 size 10 0 := constant_bound size 10
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded modulusBits size 1 1 := operand1.trans (size_bound size)
  have bound3 : Bounded ellBits size 1 1 := operand0.trans (size_bound size)
  have bound4 : Bounded (2*ellBits) size 2 1 := multiply 2 ellBits size 2 1 0 1 bound1 bound3
  have bound5 : Bounded (modulusBits+(2*ellBits)) size 3 1 := add modulusBits (2*ellBits) size 1 2 1 1 bound2 bound4
  have bound6 : Bounded (2*(modulusBits+(2*ellBits))) size 6 1 := multiply 2 (modulusBits+(2*ellBits)) size 2 3 0 1 bound1 bound5
  have bound7 : Bounded 1 size 1 0 := constant_bound size 1
  have bound8 : Bounded ((2*(modulusBits+(2*ellBits)))+1) size 7 1 := add (2*(modulusBits+(2*ellBits))) 1 size 6 1 1 0 bound6 bound7
  have bound9 : Bounded (((2*(modulusBits+(2*ellBits)))+1)^2) size 49 2 := power ((2*(modulusBits+(2*ellBits)))+1) size 7 1 2 bound8
  have bound10 : Bounded (10*(((2*(modulusBits+(2*ellBits)))+1)^2)) size 490 2 := multiply 10 (((2*(modulusBits+(2*ellBits)))+1)^2) size 10 49 0 2 bound0 bound9
  have bound11 : Bounded 8 size 8 0 := constant_bound size 8
  have bound12 : Bounded (modulusBits+ellBits) size 2 1 := add modulusBits ellBits size 1 1 1 1 bound2 bound3
  have bound13 : Bounded ((modulusBits+ellBits)+1) size 3 1 := add (modulusBits+ellBits) 1 size 2 1 1 0 bound12 bound7
  have bound14 : Bounded (8*((modulusBits+ellBits)+1)) size 24 1 := multiply 8 ((modulusBits+ellBits)+1) size 8 3 0 1 bound11 bound13
  have bound15 : Bounded ((10*(((2*(modulusBits+(2*ellBits)))+1)^2))+(8*((modulusBits+ellBits)+1))) size 514 2 := add (10*(((2*(modulusBits+(2*ellBits)))+1)^2)) (8*((modulusBits+ellBits)+1)) size 490 24 2 1 bound10 bound14
  have bound16 : Bounded 40 size 40 0 := constant_bound size 40
  have bound17 : Bounded (((10*(((2*(modulusBits+(2*ellBits)))+1)^2))+(8*((modulusBits+ellBits)+1)))+40) size 554 2 := add ((10*(((2*(modulusBits+(2*ellBits)))+1)^2))+(8*((modulusBits+ellBits)+1))) 40 size 514 40 2 0 bound15 bound16
  exact bound17

theorem curve_guard_discriminant_budget_bound (inputHeight fieldHeight : Nat) (size : Nat) (operand0 : fieldHeight ≤ size) (operand1 : inputHeight ≤ size) :
    SchoofCurveGuardWork.discriminantBudget inputHeight fieldHeight ≤ 3993*(size+1)^2 := by
  have bound0 : Bounded 9 size 9 0 := constant_bound size 9
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded 3 size 3 0 := constant_bound size 3
  have bound3 : Bounded inputHeight size 1 1 := operand1.trans (size_bound size)
  have bound4 : Bounded (3*inputHeight) size 3 1 := multiply 3 inputHeight size 3 1 0 1 bound2 bound3
  have bound5 : Bounded fieldHeight size 1 1 := operand0.trans (size_bound size)
  have bound6 : Bounded ((3*inputHeight)+fieldHeight) size 4 1 := add (3*inputHeight) fieldHeight size 3 1 1 1 bound4 bound5
  have bound7 : Bounded 6 size 6 0 := constant_bound size 6
  have bound8 : Bounded (((3*inputHeight)+fieldHeight)+6) size 10 1 := add ((3*inputHeight)+fieldHeight) 6 size 4 6 1 0 bound6 bound7
  have bound9 : Bounded (2*(((3*inputHeight)+fieldHeight)+6)) size 20 1 := multiply 2 (((3*inputHeight)+fieldHeight)+6) size 2 10 0 1 bound1 bound8
  have bound10 : Bounded 1 size 1 0 := constant_bound size 1
  have bound11 : Bounded ((2*(((3*inputHeight)+fieldHeight)+6))+1) size 21 1 := add (2*(((3*inputHeight)+fieldHeight)+6)) 1 size 20 1 1 0 bound9 bound10
  have bound12 : Bounded (((2*(((3*inputHeight)+fieldHeight)+6))+1)^2) size 441 2 := power ((2*(((3*inputHeight)+fieldHeight)+6))+1) size 21 1 2 bound11
  have bound13 : Bounded (9*(((2*(((3*inputHeight)+fieldHeight)+6))+1)^2)) size 3969 2 := multiply 9 (((2*(((3*inputHeight)+fieldHeight)+6))+1)^2) size 9 441 0 2 bound0 bound12
  have bound14 : Bounded 24 size 24 0 := constant_bound size 24
  have bound15 : Bounded ((9*(((2*(((3*inputHeight)+fieldHeight)+6))+1)^2))+24) size 3993 2 := add (9*(((2*(((3*inputHeight)+fieldHeight)+6))+1)^2)) 24 size 3969 24 2 0 bound13 bound14
  exact bound15

theorem derivative_budget_bound (height indexBits count : Nat) (size : Nat) (operand0 : count ≤ size) (operand1 : height ≤ size) (operand2 : indexBits ≤ size) :
    SchoofDerivativeWork.budget height indexBits count ≤ 42*(size+1)^3 := by
  have bound0 : Bounded count size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded indexBits size 1 1 := operand2.trans (size_bound size)
  have bound2 : Bounded height size 1 1 := operand1.trans (size_bound size)
  have bound3 : Bounded (indexBits+height) size 2 1 := add indexBits height size 1 1 1 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded ((indexBits+height)+1) size 3 1 := add (indexBits+height) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (((indexBits+height)+1)^2) size 9 2 := power ((indexBits+height)+1) size 3 1 2 bound5
  have bound7 : Bounded 2 size 2 0 := constant_bound size 2
  have bound8 : Bounded (2*height) size 2 1 := multiply 2 height size 2 1 0 1 bound7 bound2
  have bound9 : Bounded (indexBits+(2*height)) size 3 1 := add indexBits (2*height) size 1 2 1 1 bound1 bound8
  have bound10 : Bounded ((indexBits+(2*height))+1) size 4 1 := add (indexBits+(2*height)) 1 size 3 1 1 0 bound9 bound4
  have bound11 : Bounded (((indexBits+(2*height))+1)^2) size 16 2 := power ((indexBits+(2*height))+1) size 4 1 2 bound10
  have bound12 : Bounded ((((indexBits+height)+1)^2)+(((indexBits+(2*height))+1)^2)) size 25 2 := add (((indexBits+height)+1)^2) (((indexBits+(2*height))+1)^2) size 9 16 2 2 bound6 bound11
  have bound13 : Bounded 7 size 7 0 := constant_bound size 7
  have bound14 : Bounded (((((indexBits+height)+1)^2)+(((indexBits+(2*height))+1)^2))+7) size 32 2 := add ((((indexBits+height)+1)^2)+(((indexBits+(2*height))+1)^2)) 7 size 25 7 2 0 bound12 bound13
  have bound15 : Bounded (count*(((((indexBits+height)+1)^2)+(((indexBits+(2*height))+1)^2))+7)) size 32 3 := multiply count (((((indexBits+height)+1)^2)+(((indexBits+(2*height))+1)^2))+7) size 1 32 1 2 bound0 bound14
  have bound16 : Bounded 10 size 10 0 := constant_bound size 10
  have bound17 : Bounded ((count*(((((indexBits+height)+1)^2)+(((indexBits+(2*height))+1)^2))+7))+10) size 42 3 := add (count*(((((indexBits+height)+1)^2)+(((indexBits+(2*height))+1)^2))+7)) 10 size 32 10 3 0 bound15 bound16
  exact bound17

theorem division_index_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SchoofDivisionIndexWork.budget bits ≤ 570*(size+1)^2 := by
  have bound0 : Bounded 7 size 7 0 := constant_bound size 7
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded 4 size 4 0 := constant_bound size 4
  have bound3 : Bounded (bits+4) size 5 1 := add bits 4 size 1 4 1 0 bound1 bound2
  have bound4 : Bounded ((bits+4)^2) size 25 2 := power (bits+4) size 5 1 2 bound3
  have bound5 : Bounded (7*((bits+4)^2)) size 175 2 := multiply 7 ((bits+4)^2) size 7 25 0 2 bound0 bound4
  have bound6 : Bounded 10 size 10 0 := constant_bound size 10
  have bound7 : Bounded 3 size 3 0 := constant_bound size 3
  have bound8 : Bounded (bits+3) size 4 1 := add bits 3 size 1 3 1 0 bound1 bound7
  have bound9 : Bounded ((bits+3)^2) size 16 2 := power (bits+3) size 4 1 2 bound8
  have bound10 : Bounded (10*((bits+3)^2)) size 160 2 := multiply 10 ((bits+3)^2) size 10 16 0 2 bound6 bound9
  have bound11 : Bounded ((7*((bits+4)^2))+(10*((bits+3)^2))) size 335 2 := add (7*((bits+4)^2)) (10*((bits+3)^2)) size 175 160 2 2 bound5 bound10
  have bound12 : Bounded 19 size 19 0 := constant_bound size 19
  have bound13 : Bounded 8 size 8 0 := constant_bound size 8
  have bound14 : Bounded (bits+8) size 9 1 := add bits 8 size 1 8 1 0 bound1 bound13
  have bound15 : Bounded (19*(bits+8)) size 171 1 := multiply 19 (bits+8) size 19 9 0 1 bound12 bound14
  have bound16 : Bounded (((7*((bits+4)^2))+(10*((bits+3)^2)))+(19*(bits+8))) size 506 2 := add ((7*((bits+4)^2))+(10*((bits+3)^2))) (19*(bits+8)) size 335 171 2 1 bound11 bound15
  have bound17 : Bounded 64 size 64 0 := constant_bound size 64
  have bound18 : Bounded ((((7*((bits+4)^2))+(10*((bits+3)^2)))+(19*(bits+8)))+64) size 570 2 := add (((7*((bits+4)^2))+(10*((bits+3)^2)))+(19*(bits+8))) 64 size 506 64 2 0 bound16 bound17
  exact bound18

theorem division_public_guard_budget_bound (fieldBits indexBits : Nat) (size : Nat) (operand0 : fieldBits ≤ size) (operand1 : indexBits ≤ size) :
    SchoofDivisionPublicGuard.budget fieldBits indexBits ≤ 54*(size+1)^2 := by
  have bound0 : Bounded indexBits size 1 1 := operand1.trans (size_bound size)
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded (indexBits+2) size 3 1 := add indexBits 2 size 1 2 1 0 bound0 bound1
  have bound3 : Bounded ((indexBits+2)^2) size 9 2 := power (indexBits+2) size 3 1 2 bound2
  have bound4 : Bounded 3 size 3 0 := constant_bound size 3
  have bound5 : Bounded (indexBits+3) size 4 1 := add indexBits 3 size 1 3 1 0 bound0 bound4
  have bound6 : Bounded ((indexBits+3)^2) size 16 2 := power (indexBits+3) size 4 1 2 bound5
  have bound7 : Bounded (((indexBits+2)^2)+((indexBits+3)^2)) size 25 2 := add ((indexBits+2)^2) ((indexBits+3)^2) size 9 16 2 2 bound3 bound6
  have bound8 : Bounded fieldBits size 1 1 := operand0.trans (size_bound size)
  have bound9 : Bounded (fieldBits+3) size 4 1 := add fieldBits 3 size 1 3 1 0 bound8 bound4
  have bound10 : Bounded ((fieldBits+3)^2) size 16 2 := power (fieldBits+3) size 4 1 2 bound9
  have bound11 : Bounded ((((indexBits+2)^2)+((indexBits+3)^2))+((fieldBits+3)^2)) size 41 2 := add (((indexBits+2)^2)+((indexBits+3)^2)) ((fieldBits+3)^2) size 25 16 2 2 bound7 bound10
  have bound12 : Bounded 13 size 13 0 := constant_bound size 13
  have bound13 : Bounded (((((indexBits+2)^2)+((indexBits+3)^2))+((fieldBits+3)^2))+13) size 54 2 := add ((((indexBits+2)^2)+((indexBits+3)^2))+((fieldBits+3)^2)) 13 size 41 13 2 0 bound11 bound12
  exact bound13

theorem division_weighted_public_tagged_input_budget_bound (height inputHeight : Nat) (size : Nat) (operand0 : height ≤ size) (operand1 : inputHeight ≤ size) :
    SchoofDivisionWeightedPublicTagged.inputBudget height inputHeight ≤ 24*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded inputHeight size 1 1 := operand1.trans (size_bound size)
  have bound2 : Bounded height size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (inputHeight+height) size 2 1 := add inputHeight height size 1 1 1 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded ((inputHeight+height)+1) size 3 1 := add (inputHeight+height) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (((inputHeight+height)+1)^2) size 9 2 := power ((inputHeight+height)+1) size 3 1 2 bound5
  have bound7 : Bounded (2*(((inputHeight+height)+1)^2)) size 18 2 := multiply 2 (((inputHeight+height)+1)^2) size 2 9 0 2 bound0 bound6
  have bound8 : Bounded 6 size 6 0 := constant_bound size 6
  have bound9 : Bounded ((2*(((inputHeight+height)+1)^2))+6) size 24 2 := add (2*(((inputHeight+height)+1)^2)) 6 size 18 6 2 0 bound7 bound8
  exact bound9

theorem frobenius_scalar_budget_bound (exponentBits : Nat) (size : Nat) (operand0 : exponentBits ≤ size) :
    SchoofFrobeniusWork.scalarBudget exponentBits ≤ 50*(size+1)^2 := by
  have bound0 : Bounded exponentBits size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded (exponentBits+2) size 3 1 := add exponentBits 2 size 1 2 1 0 bound0 bound1
  have bound3 : Bounded ((exponentBits+2)^2) size 9 2 := power (exponentBits+2) size 3 1 2 bound2
  have bound4 : Bounded 3 size 3 0 := constant_bound size 3
  have bound5 : Bounded (exponentBits+3) size 4 1 := add exponentBits 3 size 1 3 1 0 bound0 bound4
  have bound6 : Bounded ((exponentBits+3)^2) size 16 2 := power (exponentBits+3) size 4 1 2 bound5
  have bound7 : Bounded (2*((exponentBits+3)^2)) size 32 2 := multiply 2 ((exponentBits+3)^2) size 2 16 0 2 bound1 bound6
  have bound8 : Bounded (((exponentBits+2)^2)+(2*((exponentBits+3)^2))) size 41 2 := add ((exponentBits+2)^2) (2*((exponentBits+3)^2)) size 9 32 2 2 bound3 bound7
  have bound9 : Bounded 9 size 9 0 := constant_bound size 9
  have bound10 : Bounded ((((exponentBits+2)^2)+(2*((exponentBits+3)^2)))+9) size 50 2 := add (((exponentBits+2)^2)+(2*((exponentBits+3)^2))) 9 size 41 9 2 0 bound8 bound9
  exact bound10

theorem memo_lookup_probe_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SchoofMemoLookupWork.probeBudget bits ≤ 11*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((2*bits)+1) size 3 1 := add (2*bits) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded (((2*bits)+1)^2) size 9 2 := power ((2*bits)+1) size 3 1 2 bound4
  have bound6 : Bounded ((((2*bits)+1)^2)+2) size 11 2 := add (((2*bits)+1)^2) 2 size 9 2 2 0 bound5 bound0
  exact bound6

theorem modular_sum_preparation_budget_bound (height width : Nat) (size : Nat) (operand0 : height ≤ size) (operand1 : width ≤ size) :
    SchoofModularSumWork.preparationBudget height width ≤ 36*(size+1)^3 := by
  have bound0 : Bounded width size 1 1 := operand1.trans (size_bound size)
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded height size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (2*height) size 2 1 := multiply 2 height size 2 1 0 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded ((2*height)+1) size 3 1 := add (2*height) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (((2*height)+1)^2) size 9 2 := power ((2*height)+1) size 3 1 2 bound5
  have bound7 : Bounded ((2*height)+2) size 4 1 := add (2*height) 2 size 2 2 1 0 bound3 bound1
  have bound8 : Bounded (((2*height)+2)^2) size 16 2 := power ((2*height)+2) size 4 1 2 bound7
  have bound9 : Bounded ((((2*height)+1)^2)+(((2*height)+2)^2)) size 25 2 := add (((2*height)+1)^2) (((2*height)+2)^2) size 9 16 2 2 bound6 bound8
  have bound10 : Bounded 8 size 8 0 := constant_bound size 8
  have bound11 : Bounded (((((2*height)+1)^2)+(((2*height)+2)^2))+8) size 33 2 := add ((((2*height)+1)^2)+(((2*height)+2)^2)) 8 size 25 8 2 0 bound9 bound10
  have bound12 : Bounded (width*(((((2*height)+1)^2)+(((2*height)+2)^2))+8)) size 33 3 := multiply width (((((2*height)+1)^2)+(((2*height)+2)^2))+8) size 1 33 1 2 bound0 bound11
  have bound13 : Bounded 3 size 3 0 := constant_bound size 3
  have bound14 : Bounded ((width*(((((2*height)+1)^2)+(((2*height)+2)^2))+8))+3) size 36 3 := add (width*(((((2*height)+1)^2)+(((2*height)+2)^2))+8)) 3 size 33 3 3 0 bound12 bound13
  exact bound14

theorem modulus_construction_map_budget_bound (height width : Nat) (size : Nat) (operand0 : height ≤ size) (operand1 : width ≤ size) :
    SchoofModulusConstructionWork.mapBudget height width ≤ 30*(size+1)^3 := by
  have bound0 : Bounded width size 1 1 := operand1.trans (size_bound size)
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded height size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (2*height) size 2 1 := multiply 2 height size 2 1 0 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded ((2*height)+1) size 3 1 := add (2*height) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (((2*height)+1)^2) size 9 2 := power ((2*height)+1) size 3 1 2 bound5
  have bound7 : Bounded 3 size 3 0 := constant_bound size 3
  have bound8 : Bounded (3*height) size 3 1 := multiply 3 height size 3 1 0 1 bound7 bound2
  have bound9 : Bounded ((3*height)+1) size 4 1 := add (3*height) 1 size 3 1 1 0 bound8 bound4
  have bound10 : Bounded (((3*height)+1)^2) size 16 2 := power ((3*height)+1) size 4 1 2 bound9
  have bound11 : Bounded ((((2*height)+1)^2)+(((3*height)+1)^2)) size 25 2 := add (((2*height)+1)^2) (((3*height)+1)^2) size 9 16 2 2 bound6 bound10
  have bound12 : Bounded 4 size 4 0 := constant_bound size 4
  have bound13 : Bounded (((((2*height)+1)^2)+(((3*height)+1)^2))+4) size 29 2 := add ((((2*height)+1)^2)+(((3*height)+1)^2)) 4 size 25 4 2 0 bound11 bound12
  have bound14 : Bounded (width*(((((2*height)+1)^2)+(((3*height)+1)^2))+4)) size 29 3 := multiply width (((((2*height)+1)^2)+(((3*height)+1)^2))+4) size 1 29 1 2 bound0 bound13
  have bound15 : Bounded ((width*(((((2*height)+1)^2)+(((3*height)+1)^2))+4))+1) size 30 3 := add (width*(((((2*height)+1)^2)+(((3*height)+1)^2))+4)) 1 size 29 1 3 0 bound14 bound4
  exact bound15

theorem next_auxiliary_comparison_budget_bound (field previous : Nat) (size : Nat) (operand0 : ((2*previous)).size ≤ size) (operand1 : (field).size ≤ size) :
    SchoofNextAuxiliaryWork.comparisonBudget field previous ≤ 13*(size+1)^2 := by
  have bound0 : Bounded ((2*previous)).size size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded (field).size size 1 1 := operand1.trans (size_bound size)
  have bound2 : Bounded (((2*previous)).size+(field).size) size 2 1 := add ((2*previous)).size (field).size size 1 1 1 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((((2*previous)).size+(field).size)+1) size 3 1 := add (((2*previous)).size+(field).size) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded (((((2*previous)).size+(field).size)+1)^2) size 9 2 := power ((((2*previous)).size+(field).size)+1) size 3 1 2 bound4
  have bound6 : Bounded 4 size 4 0 := constant_bound size 4
  have bound7 : Bounded ((((((2*previous)).size+(field).size)+1)^2)+4) size 13 2 := add (((((2*previous)).size+(field).size)+1)^2) 4 size 9 4 2 0 bound5 bound6
  exact bound7

theorem next_prime_raw_guard_cost_bound (previous : Int) (size : Nat) (operand0 : ((previous).natAbs).size ≤ size) :
    SchoofNextPrimeProgram.rawGuardCost previous ≤ 16*(size+1)^2 := by
  have bound0 : Bounded ((previous).natAbs).size size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded 3 size 3 0 := constant_bound size 3
  have bound2 : Bounded (((previous).natAbs).size+3) size 4 1 := add ((previous).natAbs).size 3 size 1 3 1 0 bound0 bound1
  have bound3 : Bounded ((((previous).natAbs).size+3)^2) size 16 2 := power (((previous).natAbs).size+3) size 4 1 2 bound2
  exact bound3

theorem odd_selector_append_cost_bound (count : Nat) (size : Nat) (operand0 : count ≤ size) :
    SchoofOddSelectorProgram.appendCost count ≤ 4*(size+1)^1 := by
  have bound0 : Bounded count size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded 3 size 3 0 := constant_bound size 3
  have bound2 : Bounded (count+3) size 4 1 := add count 3 size 1 3 1 0 bound0 bound1
  exact bound2

theorem odd_selector_copy_cost_bound (count : Nat) (size : Nat) (operand0 : count ≤ size) :
    SchoofOddSelectorProgram.copyCost count ≤ 3*(size+1)^1 := by
  have bound0 : Bounded count size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded (count+2) size 3 1 := add count 2 size 1 2 1 0 bound0 bound1
  exact bound2

theorem point_scan_finish_budget_bound (limit : Nat) (size : Nat) (operand0 : limit ≤ size) :
    SchoofPointScanWork.finishBudget limit ≤ 7*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded limit size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (limit).size size 1 1 := bit_size limit size 1 1 bound1
  have bound3 : Bounded 4 size 4 0 := constant_bound size 4
  have bound4 : Bounded ((limit).size+4) size 5 1 := add (limit).size 4 size 1 4 1 0 bound2 bound3
  have bound5 : Bounded (limit*((limit).size+4)) size 5 2 := multiply limit ((limit).size+4) size 1 5 1 1 bound1 bound4
  have bound6 : Bounded (2+(limit*((limit).size+4))) size 7 2 := add 2 (limit*((limit).size+4)) size 2 5 0 2 bound0 bound5
  exact bound6

theorem polynomial_inverse_comparison_budget_bound (bits limit : Nat) (size : Nat) (operand0 : bits ≤ size) (operand1 : limit ≤ size) :
    SchoofPolynomialInverseWork.comparisonBudget bits limit ≤ 19*(size+1)^3 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded limit size 1 1 := operand1.trans (size_bound size)
  have bound2 : Bounded (2*limit) size 2 1 := multiply 2 limit size 2 1 0 1 bound0 bound1
  have bound3 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded (bits+1) size 2 1 := add bits 1 size 1 1 1 0 bound3 bound4
  have bound6 : Bounded ((bits+1)^2) size 4 2 := power (bits+1) size 2 1 2 bound5
  have bound7 : Bounded (2*((bits+1)^2)) size 8 2 := multiply 2 ((bits+1)^2) size 2 4 0 2 bound0 bound6
  have bound8 : Bounded ((2*((bits+1)^2))+1) size 9 2 := add (2*((bits+1)^2)) 1 size 8 1 2 0 bound7 bound4
  have bound9 : Bounded ((2*limit)*((2*((bits+1)^2))+1)) size 18 3 := multiply (2*limit) ((2*((bits+1)^2))+1) size 2 9 1 2 bound2 bound8
  have bound10 : Bounded (((2*limit)*((2*((bits+1)^2))+1))+1) size 19 3 := add ((2*limit)*((2*((bits+1)^2))+1)) 1 size 18 1 3 0 bound9 bound4
  exact bound10

theorem prepared_initialization_comparison_budget_bound (height width : Nat) (size : Nat) (operand0 : height ≤ size) (operand1 : width ≤ size) :
    SchoofPreparedInitializationWork.comparisonBudget height width ≤ 18*(size+1)^3 := by
  have bound0 : Bounded width size 1 1 := operand1.trans (size_bound size)
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded height size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (2*height) size 2 1 := multiply 2 height size 2 1 0 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded ((2*height)+1) size 3 1 := add (2*height) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (((2*height)+1)^2) size 9 2 := power ((2*height)+1) size 3 1 2 bound5
  have bound7 : Bounded 5 size 5 0 := constant_bound size 5
  have bound8 : Bounded ((((2*height)+1)^2)+5) size 14 2 := add (((2*height)+1)^2) 5 size 9 5 2 0 bound6 bound7
  have bound9 : Bounded (width*((((2*height)+1)^2)+5)) size 14 3 := multiply width ((((2*height)+1)^2)+5) size 1 14 1 2 bound0 bound8
  have bound10 : Bounded 4 size 4 0 := constant_bound size 4
  have bound11 : Bounded ((width*((((2*height)+1)^2)+5))+4) size 18 3 := add (width*((((2*height)+1)^2)+5)) 4 size 14 4 3 0 bound9 bound10
  exact bound11

theorem prepared_trace_body_remainder_budget_bound (fieldBits indexBits : Nat) (size : Nat) (operand0 : fieldBits ≤ size) (operand1 : indexBits ≤ size) :
    SchoofPreparedTraceBody.remainderBudget fieldBits indexBits ≤ 15*(size+1)^2 := by
  have bound0 : Bounded fieldBits size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded indexBits size 1 1 := operand1.trans (size_bound size)
  have bound2 : Bounded (fieldBits+indexBits) size 2 1 := add fieldBits indexBits size 1 1 1 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((fieldBits+indexBits)+1) size 3 1 := add (fieldBits+indexBits) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded (((fieldBits+indexBits)+1)^2) size 9 2 := power ((fieldBits+indexBits)+1) size 3 1 2 bound4
  have bound6 : Bounded 6 size 6 0 := constant_bound size 6
  have bound7 : Bounded ((((fieldBits+indexBits)+1)^2)+6) size 15 2 := add (((fieldBits+indexBits)+1)^2) 6 size 9 6 2 0 bound5 bound6
  exact bound7

theorem retry_result_control_budget_bound (indexBits : Nat) (size : Nat) (operand0 : indexBits ≤ size) :
    SchoofRetryResultWork.controlBudget indexBits ≤ 18*(size+1)^1 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded indexBits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*indexBits) size 2 1 := multiply 2 indexBits size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 16 size 16 0 := constant_bound size 16
  have bound4 : Bounded ((2*indexBits)+16) size 18 1 := add (2*indexBits) 16 size 2 16 1 0 bound2 bound3
  exact bound4

theorem trial_prime_raw_guard_cost_bound (value : Int) (size : Nat) (operand0 : ((value).natAbs).size ≤ size) :
    SchoofTrialPrimeProgram.rawGuardCost value ≤ 16*(size+1)^2 := by
  have bound0 : Bounded ((value).natAbs).size size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded 3 size 3 0 := constant_bound size 3
  have bound2 : Bounded (((value).natAbs).size+3) size 4 1 := add ((value).natAbs).size 3 size 1 3 1 0 bound0 bound1
  have bound3 : Bounded ((((value).natAbs).size+3)^2) size 16 2 := power (((value).natAbs).size+3) size 4 1 2 bound2
  exact bound3

theorem trial_prime_guard_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SchoofTrialPrimeWork.guardBudget bits ≤ 64*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 3 size 3 0 := constant_bound size 3
  have bound4 : Bounded ((2*bits)+3) size 5 1 := add (2*bits) 3 size 2 3 1 0 bound2 bound3
  have bound5 : Bounded (((2*bits)+3)^2) size 25 2 := power ((2*bits)+3) size 5 1 2 bound4
  have bound6 : Bounded (3*bits) size 3 1 := multiply 3 bits size 3 1 0 1 bound3 bound1
  have bound7 : Bounded ((3*bits)+3) size 6 1 := add (3*bits) 3 size 3 3 1 0 bound6 bound3
  have bound8 : Bounded (((3*bits)+3)^2) size 36 2 := power ((3*bits)+3) size 6 1 2 bound7
  have bound9 : Bounded ((((2*bits)+3)^2)+(((3*bits)+3)^2)) size 61 2 := add (((2*bits)+3)^2) (((3*bits)+3)^2) size 25 36 2 2 bound5 bound8
  have bound10 : Bounded (((((2*bits)+3)^2)+(((3*bits)+3)^2))+3) size 64 2 := add ((((2*bits)+3)^2)+(((3*bits)+3)^2)) 3 size 61 3 2 0 bound9 bound3
  exact bound10

theorem trial_prime_increment_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SchoofTrialPrimeWork.incrementBudget bits ≤ 18*(size+1)^2 := by
  have bound0 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound1 : Bounded 3 size 3 0 := constant_bound size 3
  have bound2 : Bounded (bits+3) size 4 1 := add bits 3 size 1 3 1 0 bound0 bound1
  have bound3 : Bounded ((bits+3)^2) size 16 2 := power (bits+3) size 4 1 2 bound2
  have bound4 : Bounded 2 size 2 0 := constant_bound size 2
  have bound5 : Bounded (((bits+3)^2)+2) size 18 2 := add ((bits+3)^2) 2 size 16 2 2 0 bound3 bound4
  exact bound5

theorem trial_prime_remainder_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SchoofTrialPrimeWork.remainderBudget bits ≤ 28*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 3 size 3 0 := constant_bound size 3
  have bound4 : Bounded ((2*bits)+3) size 5 1 := add (2*bits) 3 size 2 3 1 0 bound2 bound3
  have bound5 : Bounded (((2*bits)+3)^2) size 25 2 := power ((2*bits)+3) size 5 1 2 bound4
  have bound6 : Bounded ((((2*bits)+3)^2)+3) size 28 2 := add (((2*bits)+3)^2) 3 size 25 3 2 0 bound5 bound3
  exact bound6

end Cryptopals.CurveArithmeticClassicalControls
