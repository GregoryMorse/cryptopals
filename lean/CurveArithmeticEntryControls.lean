import CurveArithmeticPowerModel
import SEAAdditionalPointScanWork
import SEAEntryByteWork
import SEAEntryScreenWork
import SEAEntrySplitWork
import SEAEntryWitnessWork
import SEAGroupPointKeyWork
import SEAMatchCandidateWork
import SEAPointRhsWork
import SEAPointScanWork
import SEASingleCandidateWork

set_option autoImplicit false
set_option Elab.async false

/-! Uniform source-specific control-price conversions. Generated proof terms
are checked against the original definitions; no execution or sampling. -/
namespace Cryptopals.CurveArithmeticEntryControls

open CurveArithmeticPowerModel

theorem additional_point_scan_overhead_bound (capacity maximum : Nat) (size : Nat) (operand0 : (capacity).size ≤ size) (operand1 : (maximum).size ≤ size) :
    SEAAdditionalPointScanWork.overhead capacity maximum ≤ 173*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded (maximum).size size 1 1 := operand1.trans (size_bound size)
  have bound2 : Bounded (capacity).size size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded ((maximum).size+(capacity).size) size 2 1 := add (maximum).size (capacity).size size 1 1 1 1 bound1 bound2
  have bound4 : Bounded (((maximum).size+(capacity).size)+2) size 4 1 := add ((maximum).size+(capacity).size) 2 size 2 2 1 0 bound3 bound0
  have bound5 : Bounded (2*(((maximum).size+(capacity).size)+2)) size 8 1 := multiply 2 (((maximum).size+(capacity).size)+2) size 2 4 0 1 bound0 bound4
  have bound6 : Bounded 1 size 1 0 := constant_bound size 1
  have bound7 : Bounded ((2*(((maximum).size+(capacity).size)+2))+1) size 9 1 := add (2*(((maximum).size+(capacity).size)+2)) 1 size 8 1 1 0 bound5 bound6
  have bound8 : Bounded (((2*(((maximum).size+(capacity).size)+2))+1)^2) size 81 2 := power ((2*(((maximum).size+(capacity).size)+2))+1) size 9 1 2 bound7
  have bound9 : Bounded (2*(((2*(((maximum).size+(capacity).size)+2))+1)^2)) size 162 2 := multiply 2 (((2*(((maximum).size+(capacity).size)+2))+1)^2) size 2 81 0 2 bound0 bound8
  have bound10 : Bounded 11 size 11 0 := constant_bound size 11
  have bound11 : Bounded ((2*(((2*(((maximum).size+(capacity).size)+2))+1)^2))+11) size 173 2 := add (2*(((2*(((maximum).size+(capacity).size)+2))+1)^2)) 11 size 162 11 2 0 bound9 bound10
  exact bound11

theorem entry_byte_unit_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAEntryByteWork.unitBudget bits ≤ 887*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded 9 size 9 0 := constant_bound size 9
  have bound3 : Bounded (bits+9) size 10 1 := add bits 9 size 1 9 1 0 bound1 bound2
  have bound4 : Bounded (2*(bits+9)) size 20 1 := multiply 2 (bits+9) size 2 10 0 1 bound0 bound3
  have bound5 : Bounded 1 size 1 0 := constant_bound size 1
  have bound6 : Bounded ((2*(bits+9))+1) size 21 1 := add (2*(bits+9)) 1 size 20 1 1 0 bound4 bound5
  have bound7 : Bounded (((2*(bits+9))+1)^2) size 441 2 := power ((2*(bits+9))+1) size 21 1 2 bound6
  have bound8 : Bounded (2*(((2*(bits+9))+1)^2)) size 882 2 := multiply 2 (((2*(bits+9))+1)^2) size 2 441 0 2 bound0 bound7
  have bound9 : Bounded 5 size 5 0 := constant_bound size 5
  have bound10 : Bounded ((2*(((2*(bits+9))+1)^2))+5) size 887 2 := add (2*(((2*(bits+9))+1)^2)) 5 size 882 5 2 0 bound8 bound9
  exact bound10

theorem entry_screen_unit_budget_bound (n : Nat) (size : Nat) (operand0 : (n).size ≤ size) :
    SEAEntryScreenWork.unitBudget n ≤ 456*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded (n).size size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded 6 size 6 0 := constant_bound size 6
  have bound3 : Bounded ((n).size+6) size 7 1 := add (n).size 6 size 1 6 1 0 bound1 bound2
  have bound4 : Bounded (2*((n).size+6)) size 14 1 := multiply 2 ((n).size+6) size 2 7 0 1 bound0 bound3
  have bound5 : Bounded 1 size 1 0 := constant_bound size 1
  have bound6 : Bounded ((2*((n).size+6))+1) size 15 1 := add (2*((n).size+6)) 1 size 14 1 1 0 bound4 bound5
  have bound7 : Bounded (((2*((n).size+6))+1)^2) size 225 2 := power ((2*((n).size+6))+1) size 15 1 2 bound6
  have bound8 : Bounded (2*(((2*((n).size+6))+1)^2)) size 450 2 := multiply 2 (((2*((n).size+6))+1)^2) size 2 225 0 2 bound0 bound7
  have bound9 : Bounded ((2*(((2*((n).size+6))+1)^2))+6) size 456 2 := add (2*(((2*((n).size+6))+1)^2)) 6 size 450 6 2 0 bound8 bound2
  exact bound9

theorem entry_split_unit_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAEntrySplitWork.unitBudget bits ≤ 155*(size+1)^2 := by
  have bound0 : Bounded 3 size 3 0 := constant_bound size 3
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (bits+2) size 3 1 := add bits 2 size 1 2 1 0 bound2 bound1
  have bound4 : Bounded (2*(bits+2)) size 6 1 := multiply 2 (bits+2) size 2 3 0 1 bound1 bound3
  have bound5 : Bounded 1 size 1 0 := constant_bound size 1
  have bound6 : Bounded ((2*(bits+2))+1) size 7 1 := add (2*(bits+2)) 1 size 6 1 1 0 bound4 bound5
  have bound7 : Bounded (((2*(bits+2))+1)^2) size 49 2 := power ((2*(bits+2))+1) size 7 1 2 bound6
  have bound8 : Bounded (3*(((2*(bits+2))+1)^2)) size 147 2 := multiply 3 (((2*(bits+2))+1)^2) size 3 49 0 2 bound0 bound7
  have bound9 : Bounded 8 size 8 0 := constant_bound size 8
  have bound10 : Bounded ((3*(((2*(bits+2))+1)^2))+8) size 155 2 := add (3*(((2*(bits+2))+1)^2)) 8 size 147 8 2 0 bound8 bound9
  exact bound10

theorem entry_witness_normalization_budget_bound (n : Nat) (size : Nat) (operand0 : (n).size ≤ size) :
    SEAEntryWitnessWork.normalizationBudget n ≤ 110*(size+1)^2 := by
  have bound0 : Bounded 4 size 4 0 := constant_bound size 4
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded (n).size size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((n).size+1) size 2 1 := add (n).size 1 size 1 1 1 0 bound2 bound3
  have bound5 : Bounded (2*((n).size+1)) size 4 1 := multiply 2 ((n).size+1) size 2 2 0 1 bound1 bound4
  have bound6 : Bounded ((2*((n).size+1))+1) size 5 1 := add (2*((n).size+1)) 1 size 4 1 1 0 bound5 bound3
  have bound7 : Bounded (((2*((n).size+1))+1)^2) size 25 2 := power ((2*((n).size+1))+1) size 5 1 2 bound6
  have bound8 : Bounded (4*(((2*((n).size+1))+1)^2)) size 100 2 := multiply 4 (((2*((n).size+1))+1)^2) size 4 25 0 2 bound0 bound7
  have bound9 : Bounded 10 size 10 0 := constant_bound size 10
  have bound10 : Bounded ((4*(((2*((n).size+1))+1)^2))+10) size 110 2 := add (4*(((2*((n).size+1))+1)^2)) 10 size 100 10 2 0 bound8 bound9
  exact bound10

theorem group_point_key_comparison_budget_bound (p : Nat) (size : Nat) (operand0 : (p).size ≤ size) :
    SEAGroupPointKeyWork.comparisonBudget p ≤ 22*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded (p).size size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*(p).size) size 2 1 := multiply 2 (p).size size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((2*(p).size)+1) size 3 1 := add (2*(p).size) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded (((2*(p).size)+1)^2) size 9 2 := power ((2*(p).size)+1) size 3 1 2 bound4
  have bound6 : Bounded (2*(((2*(p).size)+1)^2)) size 18 2 := multiply 2 (((2*(p).size)+1)^2) size 2 9 0 2 bound0 bound5
  have bound7 : Bounded 4 size 4 0 := constant_bound size 4
  have bound8 : Bounded ((2*(((2*(p).size)+1)^2))+4) size 22 2 := add (2*(((2*(p).size)+1)^2)) 4 size 18 4 2 0 bound6 bound7
  exact bound8

theorem group_point_key_encoding_budget_bound (p : Nat) (size : Nat) (operand0 : (p).size ≤ size) :
    SEAGroupPointKeyWork.encodingBudget p ≤ 6*(size+1)^1 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded (p).size size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*(p).size) size 2 1 := multiply 2 (p).size size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 4 size 4 0 := constant_bound size 4
  have bound4 : Bounded ((2*(p).size)+4) size 6 1 := add (2*(p).size) 4 size 2 4 1 0 bound2 bound3
  exact bound4

theorem match_candidate_arithmetic_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAMatchCandidateWork.arithmeticBudget bits ≤ 611*(size+1)^2 := by
  have bound0 : Bounded 5 size 5 0 := constant_bound size 5
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded 3 size 3 0 := constant_bound size 3
  have bound3 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound4 : Bounded (3*bits) size 3 1 := multiply 3 bits size 3 1 0 1 bound2 bound3
  have bound5 : Bounded ((3*bits)+2) size 5 1 := add (3*bits) 2 size 3 2 1 0 bound4 bound1
  have bound6 : Bounded (2*((3*bits)+2)) size 10 1 := multiply 2 ((3*bits)+2) size 2 5 0 1 bound1 bound5
  have bound7 : Bounded 1 size 1 0 := constant_bound size 1
  have bound8 : Bounded ((2*((3*bits)+2))+1) size 11 1 := add (2*((3*bits)+2)) 1 size 10 1 1 0 bound6 bound7
  have bound9 : Bounded (((2*((3*bits)+2))+1)^2) size 121 2 := power ((2*((3*bits)+2))+1) size 11 1 2 bound8
  have bound10 : Bounded (5*(((2*((3*bits)+2))+1)^2)) size 605 2 := multiply 5 (((2*((3*bits)+2))+1)^2) size 5 121 0 2 bound0 bound9
  have bound11 : Bounded 6 size 6 0 := constant_bound size 6
  have bound12 : Bounded ((5*(((2*((3*bits)+2))+1)^2))+6) size 611 2 := add (5*(((2*((3*bits)+2))+1)^2)) 6 size 605 6 2 0 bound10 bound11
  exact bound12

theorem match_candidate_range_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAMatchCandidateWork.rangeBudget bits ≤ 32*(size+1)^2 := by
  have bound0 : Bounded 3 size 3 0 := constant_bound size 3
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded ((2*bits)+1) size 3 1 := add (2*bits) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (((2*bits)+1)^2) size 9 2 := power ((2*bits)+1) size 3 1 2 bound5
  have bound7 : Bounded (3*(((2*bits)+1)^2)) size 27 2 := multiply 3 (((2*bits)+1)^2) size 3 9 0 2 bound0 bound6
  have bound8 : Bounded 5 size 5 0 := constant_bound size 5
  have bound9 : Bounded ((3*(((2*bits)+1)^2))+5) size 32 2 := add (3*(((2*bits)+1)^2)) 5 size 27 5 2 0 bound7 bound8
  exact bound9

theorem point_rhs_arithmetic_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAPointRhsWork.arithmeticBudget bits ≤ 1450*(size+1)^2 := by
  have bound0 : Bounded 5 size 5 0 := constant_bound size 5
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded 4 size 4 0 := constant_bound size 4
  have bound3 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound4 : Bounded (4*bits) size 4 1 := multiply 4 bits size 4 1 0 1 bound2 bound3
  have bound5 : Bounded ((4*bits)+4) size 8 1 := add (4*bits) 4 size 4 4 1 0 bound4 bound2
  have bound6 : Bounded (2*((4*bits)+4)) size 16 1 := multiply 2 ((4*bits)+4) size 2 8 0 1 bound1 bound5
  have bound7 : Bounded 1 size 1 0 := constant_bound size 1
  have bound8 : Bounded ((2*((4*bits)+4))+1) size 17 1 := add (2*((4*bits)+4)) 1 size 16 1 1 0 bound6 bound7
  have bound9 : Bounded (((2*((4*bits)+4))+1)^2) size 289 2 := power ((2*((4*bits)+4))+1) size 17 1 2 bound8
  have bound10 : Bounded (5*(((2*((4*bits)+4))+1)^2)) size 1445 2 := multiply 5 (((2*((4*bits)+4))+1)^2) size 5 289 0 2 bound0 bound9
  have bound11 : Bounded ((5*(((2*((4*bits)+4))+1)^2))+5) size 1450 2 := add (5*(((2*((4*bits)+4))+1)^2)) 5 size 1445 5 2 0 bound10 bound0
  exact bound11

theorem point_scan_guard_budget_bound (p : Nat) (size : Nat) (operand0 : (p).size ≤ size) :
    SEAPointScanWork.guardBudget p ≤ 202*(size+1)^2 := by
  have bound0 : Bounded 4 size 4 0 := constant_bound size 4
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded (p).size size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded ((p).size+2) size 3 1 := add (p).size 2 size 1 2 1 0 bound2 bound1
  have bound4 : Bounded (2*((p).size+2)) size 6 1 := multiply 2 ((p).size+2) size 2 3 0 1 bound1 bound3
  have bound5 : Bounded 1 size 1 0 := constant_bound size 1
  have bound6 : Bounded ((2*((p).size+2))+1) size 7 1 := add (2*((p).size+2)) 1 size 6 1 1 0 bound4 bound5
  have bound7 : Bounded (((2*((p).size+2))+1)^2) size 49 2 := power ((2*((p).size+2))+1) size 7 1 2 bound6
  have bound8 : Bounded (4*(((2*((p).size+2))+1)^2)) size 196 2 := multiply 4 (((2*((p).size+2))+1)^2) size 4 49 0 2 bound0 bound7
  have bound9 : Bounded 6 size 6 0 := constant_bound size 6
  have bound10 : Bounded ((4*(((2*((p).size+2))+1)^2))+6) size 202 2 := add (4*(((2*((p).size+2))+1)^2)) 6 size 196 6 2 0 bound8 bound9
  exact bound10

theorem single_candidate_budget_bound (bits capacity : Nat) (size : Nat) (operand0 : (capacity).size ≤ size) (operand1 : bits ≤ size) :
    SEASingleCandidateWork.budget bits capacity ≤ 88*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded (capacity).size size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded bits size 1 1 := operand1.trans (size_bound size)
  have bound3 : Bounded ((capacity).size+bits) size 2 1 := add (capacity).size bits size 1 1 1 1 bound1 bound2
  have bound4 : Bounded (((capacity).size+bits)+2) size 4 1 := add ((capacity).size+bits) 2 size 2 2 1 0 bound3 bound0
  have bound5 : Bounded (2*(((capacity).size+bits)+2)) size 8 1 := multiply 2 (((capacity).size+bits)+2) size 2 4 0 1 bound0 bound4
  have bound6 : Bounded 1 size 1 0 := constant_bound size 1
  have bound7 : Bounded ((2*(((capacity).size+bits)+2))+1) size 9 1 := add (2*(((capacity).size+bits)+2)) 1 size 8 1 1 0 bound5 bound6
  have bound8 : Bounded (((2*(((capacity).size+bits)+2))+1)^2) size 81 2 := power ((2*(((capacity).size+bits)+2))+1) size 9 1 2 bound7
  have bound9 : Bounded ((((2*(((capacity).size+bits)+2))+1)^2)+bits) size 82 2 := add (((2*(((capacity).size+bits)+2))+1)^2) bits size 81 1 2 1 bound8 bound2
  have bound10 : Bounded 6 size 6 0 := constant_bound size 6
  have bound11 : Bounded (((((2*(((capacity).size+bits)+2))+1)^2)+bits)+6) size 88 2 := add ((((2*(((capacity).size+bits)+2))+1)^2)+bits) 6 size 82 6 2 0 bound9 bound10
  exact bound11

end Cryptopals.CurveArithmeticEntryControls
