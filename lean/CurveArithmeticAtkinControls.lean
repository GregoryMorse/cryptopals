import CurveArithmeticPowerModel
import SEAAtkinCandidateDiscriminantWork
import SEAAtkinCandidateProperWork
import SEAAtkinCandidateTraversalWork
import SEAAtkinDegreePrices
import SEAAtkinDivisorPrices
import SEAAtkinFrobeniusStepWork
import SEAAtkinMatrixGuardWork
import SEAAtkinParentProgram
import SEAAtkinWholeHeaderWork
import SEAAtkinWholeInput

set_option autoImplicit false
set_option Elab.async false

/-! Complete fixed batch of source-specific control/height conversions.
All generated proof terms and definition expansions are kernel checked. -/
namespace Cryptopals.CurveArithmeticAtkinControls

open CurveArithmeticPowerModel

theorem atkin_candidate_discriminant_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAAtkinCandidateDiscriminantWork.budget bits ≤ 512*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinCandidateDiscriminantWork.budget, Cryptopals.SEAAtkinCandidateDiscriminantWork.height]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 4 size 2 4 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((2*bits)+4) size 2 6 0 1 bound1 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*((2*bits)+4)) 1 size 12 1 1 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*((2*bits)+4))+1) size 13 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*((2*bits)+4))+1)^2) size 3 169 0 2 bound0 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 5
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*((2*bits)+4))+1)^2)) 5 size 507 5 2 0 bound10 bound11
  norm_num only [Nat.max_def] at bound12
  exact bound12

theorem atkin_candidate_proper_control_budget_bound (order : Nat) (size : Nat) (operand0 : ((order).size).size ≤ size) (operand1 : order ≤ size) :
    SEAAtkinCandidateProperWork.controlBudget order ≤ 515*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinCandidateProperWork.controlBudget, Cryptopals.SEAAtkinCandidateProperWork.controlHeight]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.bit_size order size 1 1 bound2
  have bound4 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (order).size ((order).size).size size 1 1 1 1 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add ((order).size+((order).size).size) 4 size 2 4 1 0 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((order).size+((order).size).size)+4) size 2 6 0 1 bound1 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add (2*(((order).size+((order).size).size)+4)) 1 size 12 1 1 0 bound8 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((order).size+((order).size).size)+4))+1) size 13 1 2 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*(((order).size+((order).size).size)+4))+1)^2) size 3 169 0 2 bound0 bound11
  norm_num only [Nat.max_def] at bound12
  have bound13 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound14 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*(((order).size+((order).size).size)+4))+1)^2)) 8 size 507 8 2 0 bound12 bound13
  norm_num only [Nat.max_def] at bound14
  exact bound14

theorem atkin_candidate_traversal_control_budget_bound (ell : Nat) (size : Nat) (operand0 : ell ≤ size) :
    SEAAtkinCandidateTraversalWork.controlBudget ell ≤ 85*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinCandidateTraversalWork.controlBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.bit_size ell size 1 1 bound2
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (ell).size 1 size 1 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((ell).size+1) size 2 2 0 1 bound1 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (2*((ell).size+1)) 1 size 4 1 1 0 bound6 bound4
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.power ((2*((ell).size+1))+1) size 5 1 2 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*((ell).size+1))+1)^2) size 3 25 0 2 bound0 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*((ell).size+1))+1)^2)) 10 size 75 10 2 0 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  exact bound11

theorem atkin_degree_prices_cell_unit_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAAtkinDegreePrices.cellUnit bits ≤ 13*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinDegreePrices.cellUnit]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 1 size 2 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+1) size 3 1 2 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (((2*bits)+1)^2) 4 size 9 4 2 0 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem atkin_degree_prices_nat_unit_bound (degree : Nat) (size : Nat) (operand0 : degree ≤ size) :
    SEAAtkinDegreePrices.natUnit degree ≤ 49*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinDegreePrices.natUnit]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.add degree 2 size 1 2 1 0 bound1 bound0
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.bit_size (degree+2) size 3 1 bound2
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((degree+2)).size size 2 3 0 1 bound0 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((degree+2)).size) 1 size 6 1 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((degree+2)).size)+1) size 7 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem atkin_divisor_prices_unit_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAAtkinDivisorPrices.unit bits ≤ 9*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinDivisorPrices.unit]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 1 size 2 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+1) size 3 1 2 bound4
  norm_num only [Nat.max_def] at bound5
  exact bound5

theorem atkin_frobenius_step_control_budget_bound (cap : Nat) (size : Nat) (operand0 : cap ≤ size) :
    SEAAtkinFrobeniusStepWork.controlBudget cap ≤ 13*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinFrobeniusStepWork.controlBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.bit_size cap size 1 1 bound1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (cap).size size 2 1 0 1 bound0 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (2*(cap).size) 1 size 2 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power ((2*(cap).size)+1) size 3 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (((2*(cap).size)+1)^2) 4 size 9 4 2 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  exact bound8

theorem atkin_matrix_guard_scalar_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAAtkinMatrixGuardWork.scalarBudget bits ≤ 48*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinMatrixGuardWork.scalarBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 1 size 2 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+1) size 3 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 4 (((2*bits)+1)^2) size 4 9 0 2 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 12
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (4*(((2*bits)+1)^2)) 12 size 36 12 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem atkin_parent_finish_budget_bound (ell : Nat) (size : Nat) (operand0 : ell ≤ size) :
    SEAAtkinParentProgram.finishBudget ell ≤ 157*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinParentProgram.finishBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add ell 1 size 1 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.bit_size (ell+1) size 2 1 bound4
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add ((ell+1)).size 1 size 2 1 1 0 bound5 bound3
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((ell+1)).size+1) size 2 3 0 1 bound1 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*(((ell+1)).size+1)) 1 size 6 1 1 0 bound7 bound3
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((ell+1)).size+1))+1) size 7 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*(((ell+1)).size+1))+1)^2) size 3 49 0 2 bound0 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 10
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*(((ell+1)).size+1))+1)^2)) 10 size 147 10 2 0 bound10 bound11
  norm_num only [Nat.max_def] at bound12
  exact bound12

theorem atkin_whole_header_boundary_budget_bound (p ell : Nat) (size : Nat) (operand0 : (p).size ≤ size) (operand1 : ell ≤ size) :
    SEAAtkinWholeHeaderWork.boundaryBudget p ell ≤ 346*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinWholeHeaderWork.boundaryBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.bit_size ell size 1 1 bound2
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (p).size (ell).size size 1 1 1 1 bound1 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add ((p).size+(ell).size) 4 size 2 4 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((p).size+(ell).size)+4) size 2 6 0 1 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (2*(((p).size+(ell).size)+4)) 1 size 12 1 1 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((p).size+(ell).size)+4))+1) size 13 1 2 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((2*(((p).size+(ell).size)+4))+1)^2) size 2 169 0 2 bound0 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound13 := Cryptopals.CurveArithmeticPowerModel.add (2*(((2*(((p).size+(ell).size)+4))+1)^2)) 8 size 338 8 2 0 bound11 bound12
  norm_num only [Nat.max_def] at bound13
  exact bound13

theorem atkin_whole_input_constant_budget_bound (p : Nat) (size : Nat) (operand0 : (p).size ≤ size) :
    SEAAtkinWholeInput.constantBudget p ≤ 170*(size+1)^2 := by
  simp only [Cryptopals.SEAAtkinWholeInput.constantBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add (p).size 3 size 1 3 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((p).size+3) size 2 4 0 1 bound0 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((p).size+3)) 1 size 8 1 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((p).size+3))+1) size 9 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((2*((p).size+3))+1)^2) size 2 81 0 2 bound0 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add (2*(((2*((p).size+3))+1)^2)) 8 size 162 8 2 0 bound8 bound9
  norm_num only [Nat.max_def] at bound10
  exact bound10

end Cryptopals.CurveArithmeticAtkinControls
