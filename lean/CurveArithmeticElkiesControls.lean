import CurveArithmeticPowerModel
import SEABezoutRawRowWork
import SEAElkiesCheckedGuards
import SEAElkiesEagerAgreementWork
import SEAElkiesFallingWork
import SEAElkiesFixedAddWork
import SEAElkiesKernelPointWork
import SEAElkiesKernelRowWork
import SEAElkiesParentBoundaryWork
import SEAElkiesParentSpecialJWork
import SEAElkiesPartialControl
import SEAElkiesPythonImageWork
import SEAElkiesRegularProposalWork
import SEAElkiesRootDiscriminantWork
import SEAElkiesRootExtractionWork
import SEAElkiesRootPairWork
import SEAElkiesScanControl
import SEAElkiesScanSelection
import SEAElkiesSignedMatchesWork
import SEAElkiesSpecializeHeader
import SEAElkiesSpecializeRowWork
import SEAElkiesTraceFinishWork
import SEAKernelDerivativeWork
import SEAKernelGcdScreens
import SEAKernelSeriesPrograms
import SEAKernelZeroScan
import SEAMembershipPolynomialWork
import SEAModularRootEntryWork
import SEAModularRootPowerWork
import SEARawIntegerPowerWork
import SEARegularScalarInstance
import SEARestrictionProductWork
import SEATangentWork
import SEATonelliHalvingWork
import SEATonelliUpdateWork
import SEAUnreducedTripleWork
import SEAVeluHeadWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete fixed batch of source-specific control/height conversions.
All generated proof terms and definition expansions are kernel checked. -/
namespace Cryptopals.CurveArithmeticElkiesControls

open CurveArithmeticPowerModel

theorem bezout_raw_row_update_budget_bound (fieldBits coefficientBits : Nat) (size : Nat) (operand0 : coefficientBits ≤ size) (operand1 : fieldBits ≤ size) :
    SEABezoutRawRowWork.updateBudget fieldBits coefficientBits ≤ 250*(size+1)^2 := by
  simp only [Cryptopals.SEABezoutRawRowWork.updateBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add fieldBits coefficientBits size 1 1 1 1 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (fieldBits+coefficientBits) 2 size 2 2 1 0 bound4 bound1
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((fieldBits+coefficientBits)+2) size 2 4 0 1 bound1 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*((fieldBits+coefficientBits)+2)) 1 size 8 1 1 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*((fieldBits+coefficientBits)+2))+1) size 9 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*((fieldBits+coefficientBits)+2))+1)^2) size 3 81 0 2 bound0 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 7
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*((fieldBits+coefficientBits)+2))+1)^2)) 7 size 243 7 2 0 bound10 bound11
  norm_num only [Nat.max_def] at bound12
  exact bound12

theorem elkies_checked_guards_shape_budget_bound (ell coefficientBits length : Nat) (size : Nat) (operand0 : coefficientBits ≤ size) (operand1 : ell ≤ size) (operand2 : length ≤ size) :
    SEAElkiesCheckedGuards.shapeBudget ell coefficientBits length ≤ 3189*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesCheckedGuards.shapeBudget, Cryptopals.SEAElkiesCheckedGuards.shapeBits]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 6
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := operand2.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add ell length size 1 1 1 1 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (ell+length) 4 size 2 4 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.bit_size ((ell+length)+4) size 6 1 bound6
  have bound8 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (((ell+length)+4)).size coefficientBits size 6 1 1 1 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add ((((ell+length)+4)).size+coefficientBits) 4 size 7 4 1 0 bound9 bound5
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((((ell+length)+4)).size+coefficientBits)+4) size 2 11 0 1 bound1 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound13 := Cryptopals.CurveArithmeticPowerModel.add (2*(((((ell+length)+4)).size+coefficientBits)+4)) 1 size 22 1 1 0 bound11 bound12
  norm_num only [Nat.max_def] at bound13
  have bound14 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((((ell+length)+4)).size+coefficientBits)+4))+1) size 23 1 2 bound13
  norm_num only [Nat.max_def] at bound14
  have bound15 := Cryptopals.CurveArithmeticPowerModel.multiply 6 (((2*(((((ell+length)+4)).size+coefficientBits)+4))+1)^2) size 6 529 0 2 bound0 bound14
  norm_num only [Nat.max_def] at bound15
  have bound16 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 15
  have bound17 := Cryptopals.CurveArithmeticPowerModel.add (6*(((2*(((((ell+length)+4)).size+coefficientBits)+4))+1)^2)) 15 size 3174 15 2 0 bound15 bound16
  norm_num only [Nat.max_def] at bound17
  exact bound17

theorem elkies_eager_agreement_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAElkiesEagerAgreementWork.budget bits ≤ 79*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesEagerAgreementWork.budget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 1 size 2 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+1) size 3 1 2 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 6 bits size 6 1 0 1 bound6 bound1
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (((2*bits)+1)^2) (6*bits) size 9 6 2 1 bound5 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 64
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add ((((2*bits)+1)^2)+(6*bits)) 64 size 15 64 2 0 bound8 bound9
  norm_num only [Nat.max_def] at bound10
  exact bound10

theorem elkies_falling_terminal_budget_bound (widthBits : Nat) (size : Nat) (operand0 : widthBits ≤ size) :
    SEAElkiesFallingWork.terminalBudget widthBits ≤ 10*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesFallingWork.terminalBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 widthBits size 2 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*widthBits) 1 size 2 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.power ((2*widthBits)+1) size 3 1 2 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (((2*widthBits)+1)^2) 1 size 9 1 2 0 bound5 bound3
  norm_num only [Nat.max_def] at bound6
  exact bound6

theorem elkies_falling_unit_budget_bound (widthBits valueBits : Nat) (size : Nat) (operand0 : valueBits ≤ size) (operand1 : widthBits ≤ size) :
    SEAElkiesFallingWork.unitBudget widthBits valueBits ≤ 330*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesFallingWork.unitBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add valueBits widthBits size 1 1 1 1 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (valueBits+widthBits) 2 size 2 2 1 0 bound4 bound1
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((valueBits+widthBits)+2) size 2 4 0 1 bound1 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*((valueBits+widthBits)+2)) 1 size 8 1 1 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*((valueBits+widthBits)+2))+1) size 9 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.multiply 4 (((2*((valueBits+widthBits)+2))+1)^2) size 4 81 0 2 bound0 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 6
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (4*(((2*((valueBits+widthBits)+2))+1)^2)) 6 size 324 6 2 0 bound10 bound11
  norm_num only [Nat.max_def] at bound12
  exact bound12

theorem elkies_fixed_add_index_unit_bound (width : Nat) (size : Nat) (operand0 : width ≤ size) :
    SEAElkiesFixedAddWork.indexUnit width ≤ 49*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesFixedAddWork.indexUnit]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.bit_size width size 1 1 bound1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add (width).size 2 size 1 2 1 0 bound2 bound0
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((width).size+2) size 2 3 0 1 bound0 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((width).size+2)) 1 size 6 1 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((width).size+2))+1) size 7 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem elkies_kernel_point_admin_budget_bound (counterBits count : Nat) (size : Nat) (operand0 : count ≤ size) (operand1 : counterBits ≤ size) :
    SEAElkiesKernelPointWork.adminBudget counterBits count ≤ 38*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesKernelPointWork.adminBudget]
  have bound0 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound2 := Cryptopals.CurveArithmeticPowerModel.add counterBits 3 size 1 3 1 0 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.power (counterBits+3) size 4 1 2 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add counterBits 2 size 1 2 1 0 bound0 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power (counterBits+2) size 3 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add ((counterBits+3)^2) ((counterBits+2)^2) size 16 9 2 2 bound3 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (((counterBits+3)^2)+((counterBits+2)^2)) count size 25 1 2 1 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 12
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add ((((counterBits+3)^2)+((counterBits+2)^2))+count) 12 size 26 12 2 0 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  exact bound11

theorem elkies_kernel_row_counter_budget_bound (counterBits : Nat) (size : Nat) (operand0 : counterBits ≤ size) :
    SEAElkiesKernelRowWork.counterBudget counterBits ≤ 21*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesKernelRowWork.counterBudget]
  have bound0 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound2 := Cryptopals.CurveArithmeticPowerModel.add counterBits 1 size 1 1 1 0 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.power (counterBits+1) size 2 1 2 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add counterBits 2 size 1 2 1 0 bound0 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power (counterBits+2) size 3 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add ((counterBits+1)^2) ((counterBits+2)^2) size 4 9 2 2 bound3 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (((counterBits+1)^2)+((counterBits+2)^2)) 8 size 13 8 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem elkies_parent_boundary_budget_bound (p ell : Nat) (size : Nat) (operand0 : (p).size ≤ size) (operand1 : ell ≤ size) :
    SEAElkiesParentBoundaryWork.budget p ell ≤ 682*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesParentBoundaryWork.budget, Cryptopals.SEAElkiesParentBoundaryWork.bits]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound4 := Cryptopals.CurveArithmeticPowerModel.bit_size ell size 1 1 bound3
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (p).size (ell).size size 1 1 1 1 bound2 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add ((p).size+(ell).size) 4 size 2 4 1 0 bound5 bound0
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((p).size+(ell).size)+4) size 2 6 0 1 bound1 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (2*(((p).size+(ell).size)+4)) 1 size 12 1 1 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((p).size+(ell).size)+4))+1) size 13 1 2 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.multiply 4 (((2*(((p).size+(ell).size)+4))+1)^2) size 4 169 0 2 bound0 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 6
  have bound13 := Cryptopals.CurveArithmeticPowerModel.add (4*(((2*(((p).size+(ell).size)+4))+1)^2)) 6 size 676 6 2 0 bound11 bound12
  norm_num only [Nat.max_def] at bound13
  exact bound13

theorem elkies_parent_special_j_budget_bound (p inputBits : Nat) (size : Nat) (operand0 : (p).size ≤ size) (operand1 : inputBits ≤ size) :
    SEAElkiesParentSpecialJWork.budget p inputBits ≤ 2531*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesParentSpecialJWork.budget, Cryptopals.SEAElkiesParentSpecialJWork.bits]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (p).size inputBits size 1 1 1 1 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 12
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add ((p).size+inputBits) 12 size 2 12 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((p).size+inputBits)+12) size 2 14 0 1 bound1 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (2*(((p).size+inputBits)+12)) 1 size 28 1 1 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((p).size+inputBits)+12))+1) size 29 1 2 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*(((p).size+inputBits)+12))+1)^2) size 3 841 0 2 bound0 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound13 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*(((p).size+inputBits)+12))+1)^2)) 8 size 2523 8 2 0 bound11 bound12
  norm_num only [Nat.max_def] at bound13
  exact bound13

theorem elkies_partial_control_price_bound (rows columns dx dy bits : Nat) (size : Nat) (operand0 : bits ≤ size) (operand1 : columns ≤ size) (operand2 : dx ≤ size) (operand3 : dy ≤ size) (operand4 : rows ≤ size) :
    SEAElkiesPartialControl.price rows columns dx dy bits ≤ 361*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesPartialControl.price, Cryptopals.SEAElkiesPartialControl.indexLimit]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand4.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add rows columns size 1 1 1 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := operand2.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (rows+columns) dx size 2 1 1 1 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := operand3.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add ((rows+columns)+dx) dy size 3 1 1 1 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (((rows+columns)+dx)+dy) 2 size 4 2 1 0 bound7 bound0
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.bit_size ((((rows+columns)+dx)+dy)+2) size 6 1 bound8
  have bound10 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add (((((rows+columns)+dx)+dy)+2)).size bits size 6 1 1 1 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add ((((((rows+columns)+dx)+dy)+2)).size+bits) 2 size 7 2 1 0 bound11 bound0
  norm_num only [Nat.max_def] at bound12
  have bound13 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((((((rows+columns)+dx)+dy)+2)).size+bits)+2) size 2 9 0 1 bound0 bound12
  norm_num only [Nat.max_def] at bound13
  have bound14 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound15 := Cryptopals.CurveArithmeticPowerModel.add (2*(((((((rows+columns)+dx)+dy)+2)).size+bits)+2)) 1 size 18 1 1 0 bound13 bound14
  norm_num only [Nat.max_def] at bound15
  have bound16 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((((((rows+columns)+dx)+dy)+2)).size+bits)+2))+1) size 19 1 2 bound15
  norm_num only [Nat.max_def] at bound16
  exact bound16

theorem elkies_partial_control_row_budget_bound (columns q : Nat) (size : Nat) (operand0 : columns ≤ size) (operand1 : q ≤ size) :
    SEAElkiesPartialControl.rowBudget columns q ≤ 16*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesPartialControl.rowBudget]
  have bound0 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 3 q size 3 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 6
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (3*q) 6 size 3 6 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply columns ((3*q)+6) size 1 9 1 1 bound0 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound8 := Cryptopals.CurveArithmeticPowerModel.multiply 2 q size 2 1 0 1 bound7 bound2
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (columns*((3*q)+6)) (2*q) size 9 2 2 1 bound6 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 5
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add ((columns*((3*q)+6))+(2*q)) 5 size 11 5 2 0 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  exact bound11

theorem elkies_python_image_scalar_budget_bound (exponentBits : Nat) (size : Nat) (operand0 : exponentBits ≤ size) :
    SEAElkiesPythonImageWork.scalarBudget exponentBits ≤ 33*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesPythonImageWork.scalarBudget]
  have bound0 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := Cryptopals.CurveArithmeticPowerModel.add exponentBits 2 size 1 2 1 0 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.power (exponentBits+2) size 3 1 2 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add exponentBits 3 size 1 3 1 0 bound0 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power (exponentBits+3) size 4 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add ((exponentBits+2)^2) ((exponentBits+3)^2) size 9 16 2 2 bound3 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (((exponentBits+2)^2)+((exponentBits+3)^2)) 8 size 25 8 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem elkies_regular_proposal_copy_budget_bound (p : Nat) (size : Nat) (operand0 : (p).size ≤ size) :
    SEAElkiesRegularProposalWork.copyBudget p ≤ 35*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesRegularProposalWork.copyBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (p).size size 2 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (2*(p).size) 1 size 2 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power ((2*(p).size)+1) size 3 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*(p).size)+1)^2) size 3 9 0 2 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*(p).size)+1)^2)) 8 size 27 8 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem elkies_root_discriminant_unit_budget_bound (p : Nat) (size : Nat) (operand0 : (p).size ≤ size) :
    SEAElkiesRootDiscriminantWork.unitBudget p ≤ 169*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesRootDiscriminantWork.unitBudget, Cryptopals.SEAElkiesRootDiscriminantWork.rawBits]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (p).size size 2 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*(p).size) 4 size 2 4 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((2*(p).size)+4) size 2 6 0 1 bound0 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (2*((2*(p).size)+4)) 1 size 12 1 1 0 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.power ((2*((2*(p).size)+4))+1) size 13 1 2 bound7
  norm_num only [Nat.max_def] at bound8
  exact bound8

theorem elkies_root_extraction_header_budget_bound (width : Nat) (size : Nat) (operand0 : width ≤ size) :
    SEAElkiesRootExtractionWork.headerBudget width ≤ 102*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesRootExtractionWork.headerBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.bit_size width size 1 1 bound1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add (width).size 2 size 1 2 1 0 bound2 bound0
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((width).size+2) size 2 3 0 1 bound0 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((width).size+2)) 1 size 6 1 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((width).size+2))+1) size 7 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((2*((width).size+2))+1)^2) size 2 49 0 2 bound0 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add (2*(((2*((width).size+2))+1)^2)) 4 size 98 4 2 0 bound8 bound9
  norm_num only [Nat.max_def] at bound10
  exact bound10

theorem elkies_root_pair_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAElkiesRootPairWork.budget bits ≤ 66*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesRootPairWork.budget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 6
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 1 size 2 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+1) size 3 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 6 (((2*bits)+1)^2) size 6 9 0 2 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 12
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (6*(((2*bits)+1)^2)) 12 size 54 12 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem elkies_scan_control_control_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAElkiesScanControl.controlBudget bits ≤ 162*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesScanControl.controlBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 4 size 2 4 1 0 bound3 bound0
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+4) size 6 1 2 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 4 (((2*bits)+4)^2) size 4 36 0 2 bound0 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (4*(((2*bits)+4)^2)) (2*bits) size 144 2 2 1 bound6 bound3
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 16
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add ((4*(((2*bits)+4)^2))+(2*bits)) 16 size 146 16 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem elkies_scan_selection_selection_budget_bound (ell : Nat) (size : Nat) (operand0 : ell ≤ size) :
    SEAElkiesScanSelection.selectionBudget ell ≤ 18*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesScanSelection.selectionBudget]
  have bound0 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound1 := Cryptopals.CurveArithmeticPowerModel.bit_size ell size 1 1 bound0
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add (ell).size 2 size 1 2 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.power ((ell).size+2) size 3 1 2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (((ell).size+2)^2) ell size 9 1 2 1 bound4 bound0
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add ((((ell).size+2)^2)+ell) 8 size 10 8 2 0 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem elkies_signed_matches_append_budget_bound (bits count counterBits : Nat) (size : Nat) (operand0 : bits ≤ size) (operand1 : count ≤ size) (operand2 : counterBits ≤ size) :
    SEAElkiesSignedMatchesWork.appendBudget bits count counterBits ≤ 22*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesSignedMatchesWork.appendBudget]
  have bound0 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add bits 3 size 1 3 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply count (bits+3) size 1 4 1 1 bound0 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (count*(bits+3)) bits size 4 1 2 1 bound4 bound1
  norm_num only [Nat.max_def] at bound5
  have bound6 := operand2.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add counterBits 2 size 1 2 1 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power (counterBits+2) size 3 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add ((count*(bits+3))+bits) ((counterBits+2)^2) size 5 9 2 2 bound5 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (((count*(bits+3))+bits)+((counterBits+2)^2)) 8 size 14 8 2 0 bound10 bound11
  norm_num only [Nat.max_def] at bound12
  exact bound12

theorem elkies_specialize_header_budget_bound (p metadataBits : Nat) (size : Nat) (operand0 : (p).size ≤ size) (operand1 : metadataBits ≤ size) :
    SEAElkiesSpecializeHeader.budget p metadataBits ≤ 249*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesSpecializeHeader.budget, Cryptopals.SEAElkiesSpecializeHeader.bits]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add (p).size metadataBits size 1 1 1 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add ((p).size+metadataBits) 3 size 2 3 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((p).size+metadataBits)+3) size 2 5 0 1 bound0 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*(((p).size+metadataBits)+3)) 1 size 10 1 1 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((p).size+metadataBits)+3))+1) size 11 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((2*(((p).size+metadataBits)+3))+1)^2) size 2 121 0 2 bound0 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 7
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (2*(((2*(((p).size+metadataBits)+3))+1)^2)) 7 size 242 7 2 0 bound10 bound11
  norm_num only [Nat.max_def] at bound12
  exact bound12

theorem elkies_specialize_row_index_unit_bound (width : Nat) (size : Nat) (operand0 : width ≤ size) :
    SEAElkiesSpecializeRowWork.indexUnit width ≤ 49*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesSpecializeRowWork.indexUnit]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.bit_size width size 1 1 bound1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add (width).size 2 size 1 2 1 0 bound2 bound0
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((width).size+2) size 2 3 0 1 bound0 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((width).size+2)) 1 size 6 1 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((width).size+2))+1) size 7 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem elkies_trace_finish_unit_budget_bound (p ell : Nat) (size : Nat) (operand0 : (p).size ≤ size) (operand1 : ell ≤ size) :
    SEAElkiesTraceFinishWork.unitBudget p ell ≤ 81*(size+1)^2 := by
  simp only [Cryptopals.SEAElkiesTraceFinishWork.unitBudget, Cryptopals.SEAElkiesTraceFinishWork.rawBits]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.bit_size ell size 1 1 bound2
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (p).size (ell).size size 1 1 1 1 bound1 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add ((p).size+(ell).size) 2 size 2 2 1 0 bound4 bound0
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((p).size+(ell).size)+2) size 2 4 0 1 bound0 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*(((p).size+(ell).size)+2)) 1 size 8 1 1 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((p).size+(ell).size)+2))+1) size 9 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem kernel_derivative_row_budget_bound (coefficientBits length count : Nat) (size : Nat) (operand0 : coefficientBits ≤ size) (operand1 : count ≤ size) (operand2 : length ≤ size) :
    SEAKernelDerivativeWork.rowBudget coefficientBits length count ≤ 1034*(size+1)^3 := by
  simp only [Cryptopals.SEAKernelDerivativeWork.rowBudget, Cryptopals.SEAKernelDerivativeWork.controlBits]
  have bound0 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound2 := Cryptopals.CurveArithmeticPowerModel.add count 1 size 1 1 1 0 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound5 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound6 := operand2.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add length 1 size 1 1 1 0 bound6 bound1
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.bit_size (length+1) size 2 1 bound7
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add coefficientBits ((length+1)).size size 1 2 1 1 bound5 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add (coefficientBits+((length+1)).size) 3 size 3 3 1 0 bound9 bound3
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((coefficientBits+((length+1)).size)+3) size 2 6 0 1 bound4 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (2*((coefficientBits+((length+1)).size)+3)) 1 size 12 1 1 0 bound11 bound1
  norm_num only [Nat.max_def] at bound12
  have bound13 := Cryptopals.CurveArithmeticPowerModel.power ((2*((coefficientBits+((length+1)).size)+3))+1) size 13 1 2 bound12
  norm_num only [Nat.max_def] at bound13
  have bound14 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*((coefficientBits+((length+1)).size)+3))+1)^2) size 3 169 0 2 bound3 bound13
  norm_num only [Nat.max_def] at bound14
  have bound15 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 10
  have bound16 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*((coefficientBits+((length+1)).size)+3))+1)^2)) 10 size 507 10 2 0 bound14 bound15
  norm_num only [Nat.max_def] at bound16
  have bound17 := Cryptopals.CurveArithmeticPowerModel.multiply (count+1) ((3*(((2*((coefficientBits+((length+1)).size)+3))+1)^2))+10) size 2 517 1 2 bound2 bound16
  norm_num only [Nat.max_def] at bound17
  exact bound17

theorem kernel_gcd_screens_comparison_budget_bound (length : Nat) (size : Nat) (operand0 : length ≤ size) :
    SEAKernelGcdScreens.comparisonBudget length ≤ 225*(size+1)^2 := by
  simp only [Cryptopals.SEAKernelGcdScreens.comparisonBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add length 4 size 1 4 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.bit_size (length+4) size 5 1 bound3
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add ((length+4)).size 2 size 5 2 1 0 bound4 bound0
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((length+4)).size+2) size 2 7 0 1 bound0 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*(((length+4)).size+2)) 1 size 14 1 1 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((length+4)).size+2))+1) size 15 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem kernel_series_programs_counter_budget_bound (capacity : Nat) (size : Nat) (operand0 : capacity ≤ size) :
    SEAKernelSeriesPrograms.counterBudget capacity ≤ 49*(size+1)^2 := by
  simp only [Cryptopals.SEAKernelSeriesPrograms.counterBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.bit_size capacity size 1 1 bound1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add (capacity).size 2 size 1 2 1 0 bound2 bound0
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((capacity).size+2) size 2 3 0 1 bound0 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((capacity).size+2)) 1 size 6 1 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((capacity).size+2))+1) size 7 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem kernel_zero_scan_step_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAKernelZeroScan.stepBudget bits ≤ 12*(size+1)^2 := by
  simp only [Cryptopals.SEAKernelZeroScan.stepBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 1 size 2 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+1) size 3 1 2 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (((2*bits)+1)^2) 3 size 9 3 2 0 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem membership_polynomial_empty_budget_bound (width : Nat) (size : Nat) (operand0 : width ≤ size) :
    SEAMembershipPolynomialWork.emptyBudget width ≤ 6*(size+1)^2 := by
  simp only [Cryptopals.SEAMembershipPolynomialWork.emptyBudget]
  have bound0 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound1 := Cryptopals.CurveArithmeticPowerModel.bit_size width size 1 1 bound0
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add (width).size 1 size 1 1 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.power ((width).size+1) size 2 1 2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (((width).size+1)^2) 2 size 4 2 2 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  exact bound6

theorem modular_root_entry_header_unit_bound (p : Nat) (size : Nat) (operand0 : (p).size ≤ size) :
    SEAModularRootEntryWork.headerUnit p ≤ 25*(size+1)^2 := by
  simp only [Cryptopals.SEAModularRootEntryWork.headerUnit]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add (p).size 1 size 1 1 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((p).size+1) size 2 2 0 1 bound0 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (2*((p).size+1)) 1 size 4 1 1 0 bound4 bound2
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power ((2*((p).size+1))+1) size 5 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  exact bound6

theorem modular_root_power_control_unit_bound (p : Nat) (size : Nat) (operand0 : (p).size ≤ size) :
    SEAModularRootPowerWork.controlUnit p ≤ 9*(size+1)^2 := by
  simp only [Cryptopals.SEAModularRootPowerWork.controlUnit]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (p).size size 2 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*(p).size) 1 size 2 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.power ((2*(p).size)+1) size 3 1 2 bound4
  norm_num only [Nat.max_def] at bound5
  exact bound5

theorem raw_integer_power_round_budget_bound (bits exponent : Nat) (size : Nat) (operand0 : bits ≤ size) (operand1 : exponent ≤ size) :
    SEARawIntegerPowerWork.roundBudget bits exponent ≤ 82*(size+1)^4 := by
  simp only [Cryptopals.SEARawIntegerPowerWork.roundBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add exponent 1 size 1 1 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add bits 1 size 1 1 1 0 bound4 bound2
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply (exponent+1) (bits+1) size 2 2 1 1 bound3 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((exponent+1)*(bits+1)) size 2 4 0 2 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*((exponent+1)*(bits+1))) 1 size 8 1 2 0 bound7 bound2
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*((exponent+1)*(bits+1)))+1) size 9 2 2 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add (((2*((exponent+1)*(bits+1)))+1)^2) 1 size 81 1 4 0 bound9 bound2
  norm_num only [Nat.max_def] at bound10
  exact bound10

theorem regular_scalar_instance_guard_budget_bound (p : Nat) (size : Nat) (operand0 : (p).size ≤ size) :
    SEARegularScalarInstance.guardBudget p ≤ 12*(size+1)^2 := by
  simp only [Cryptopals.SEARegularScalarInstance.guardBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (p).size size 2 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*(p).size) 1 size 2 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.power ((2*(p).size)+1) size 3 1 2 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (((2*(p).size)+1)^2) 3 size 9 3 2 0 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem restriction_product_rows_budget_bound (bits count : Nat) (size : Nat) (operand0 : bits ≤ size) (operand1 : count ≤ size) :
    SEARestrictionProductWork.rowsBudget bits count ≤ 14*(size+1)^3 := by
  simp only [Cryptopals.SEARestrictionProductWork.rowsBudget]
  have bound0 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 1 size 2 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+1) size 3 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (((2*bits)+1)^2) 4 size 9 4 2 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.multiply count ((((2*bits)+1)^2)+4) size 1 13 1 2 bound0 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add (count*((((2*bits)+1)^2)+4)) 1 size 13 1 3 0 bound9 bound4
  norm_num only [Nat.max_def] at bound10
  exact bound10

theorem tangent_exponent_control_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEATangentWork.exponentControlBudget bits ≤ 53*(size+1)^2 := by
  simp only [Cryptopals.SEATangentWork.exponentControlBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add bits 1 size 1 1 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (bits+1) size 2 2 0 1 bound0 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (2*(bits+1)) 1 size 4 1 1 0 bound4 bound2
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power ((2*(bits+1))+1) size 5 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((2*(bits+1))+1)^2) size 2 25 0 2 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (2*(((2*(bits+1))+1)^2)) 3 size 50 3 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem tonelli_halving_row_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEATonelliHalvingWork.rowBudget bits ≤ 51*(size+1)^2 := by
  simp only [Cryptopals.SEATonelliHalvingWork.rowBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 5
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 1 size 2 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+1) size 3 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 5 (((2*bits)+1)^2) size 5 9 0 2 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 6
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (5*(((2*bits)+1)^2)) 6 size 45 6 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem tonelli_update_triple_budget_bound (p : Nat) (size : Nat) (operand0 : (p).size ≤ size) :
    SEATonelliUpdateWork.tripleBudget p ≤ 54*(size+1)^2 := by
  simp only [Cryptopals.SEATonelliUpdateWork.tripleBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (p).size size 2 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*(p).size) 1 size 2 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.power ((2*(p).size)+1) size 3 1 2 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (p).size size 3 1 0 1 bound6 bound1
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (3*(p).size) 1 size 3 1 1 0 bound7 bound3
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((3*(p).size)+1) size 4 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add (((2*(p).size)+1)^2) (((3*(p).size)+1)^2) size 9 16 2 2 bound5 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound12 := Cryptopals.CurveArithmeticPowerModel.multiply 4 (p).size size 4 1 0 1 bound11 bound1
  norm_num only [Nat.max_def] at bound12
  have bound13 := Cryptopals.CurveArithmeticPowerModel.add (4*(p).size) 1 size 4 1 1 0 bound12 bound3
  norm_num only [Nat.max_def] at bound13
  have bound14 := Cryptopals.CurveArithmeticPowerModel.power ((4*(p).size)+1) size 5 1 2 bound13
  norm_num only [Nat.max_def] at bound14
  have bound15 := Cryptopals.CurveArithmeticPowerModel.add ((((2*(p).size)+1)^2)+(((3*(p).size)+1)^2)) (((4*(p).size)+1)^2) size 25 25 2 2 bound10 bound14
  norm_num only [Nat.max_def] at bound15
  have bound16 := Cryptopals.CurveArithmeticPowerModel.add (((((2*(p).size)+1)^2)+(((3*(p).size)+1)^2))+(((4*(p).size)+1)^2)) 4 size 50 4 2 0 bound15 bound11
  norm_num only [Nat.max_def] at bound16
  exact bound16

theorem unreduced_triple_step_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAUnreducedTripleWork.stepBudget bits ≤ 36*(size+1)^2 := by
  simp only [Cryptopals.SEAUnreducedTripleWork.stepBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 1 size 2 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+1) size 3 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*bits)+1)^2) size 3 9 0 2 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 9
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*bits)+1)^2)) 9 size 27 9 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem velu_head_control_budget_bound (length : Nat) (size : Nat) (operand0 : length ≤ size) :
    SEAVeluHeadWork.controlBudget length ≤ 169*(size+1)^2 := by
  simp only [Cryptopals.SEAVeluHeadWork.controlBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add length 3 size 1 3 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.bit_size (length+3) size 4 1 bound3
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add ((length+3)).size 2 size 4 2 1 0 bound4 bound0
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((length+3)).size+2) size 2 6 0 1 bound0 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*(((length+3)).size+2)) 1 size 12 1 1 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((length+3)).size+2))+1) size 13 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

end Cryptopals.CurveArithmeticElkiesControls
