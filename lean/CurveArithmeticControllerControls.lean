import CurveArithmeticPowerModel
import SEAControllerCollectionCallWork
import SEACrtOrderingWork
import SEACrtPartitionWork
import SEACrtSignedWork
import SEACrtStepWork
import SEAIntegerSetWork
import SEAObservationCacheReadWork
import SEAObservationCacheWork
import SEAObservationDedupWork
import SEAObservationOrdinaryWork
import SEAPendingIndexProgram
import SEAPendingIndexWork
import SEAUniformCrtPreparation
import SEAUniformScalarPrices
import SEAUniformSingletonPrices

set_option autoImplicit false
set_option Elab.async false

/-! Uniform source-specific control-price conversions. Generated proof terms
are checked against the original definitions; no execution or sampling. -/
namespace Cryptopals.CurveArithmeticControllerControls

open CurveArithmeticPowerModel

theorem controller_collection_call_increment_budget_bound (previous cap : Nat) (size : Nat) (operand0 : (cap).size ≤ size) (operand1 : (previous).size ≤ size) :
    SEAControllerCollectionCallWork.incrementBudget previous cap ≤ 49*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded (previous).size size 1 1 := operand1.trans (size_bound size)
  have bound2 : Bounded (cap).size size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded ((previous).size+(cap).size) size 2 1 := add (previous).size (cap).size size 1 1 1 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded (((previous).size+(cap).size)+1) size 3 1 := add ((previous).size+(cap).size) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (2*(((previous).size+(cap).size)+1)) size 6 1 := multiply 2 (((previous).size+(cap).size)+1) size 2 3 0 1 bound0 bound5
  have bound7 : Bounded ((2*(((previous).size+(cap).size)+1))+1) size 7 1 := add (2*(((previous).size+(cap).size)+1)) 1 size 6 1 1 0 bound6 bound4
  have bound8 : Bounded (((2*(((previous).size+(cap).size)+1))+1)^2) size 49 2 := power ((2*(((previous).size+(cap).size)+1))+1) size 7 1 2 bound7
  exact bound8

theorem crt_ordering_unit_budget_bound (bits limit : Nat) (size : Nat) (operand0 : (limit).size ≤ size) (operand1 : bits ≤ size) :
    SEACrtOrderingWork.unitBudget bits limit ≤ 166*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand1.trans (size_bound size)
  have bound2 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((2*bits)+1) size 3 1 := add (2*bits) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded (((2*bits)+1)^2) size 9 2 := power ((2*bits)+1) size 3 1 2 bound4
  have bound6 : Bounded 3 size 3 0 := constant_bound size 3
  have bound7 : Bounded (limit).size size 1 1 := operand0.trans (size_bound size)
  have bound8 : Bounded ((limit).size+2) size 3 1 := add (limit).size 2 size 1 2 1 0 bound7 bound0
  have bound9 : Bounded (2*((limit).size+2)) size 6 1 := multiply 2 ((limit).size+2) size 2 3 0 1 bound0 bound8
  have bound10 : Bounded ((2*((limit).size+2))+1) size 7 1 := add (2*((limit).size+2)) 1 size 6 1 1 0 bound9 bound3
  have bound11 : Bounded (((2*((limit).size+2))+1)^2) size 49 2 := power ((2*((limit).size+2))+1) size 7 1 2 bound10
  have bound12 : Bounded (3*(((2*((limit).size+2))+1)^2)) size 147 2 := multiply 3 (((2*((limit).size+2))+1)^2) size 3 49 0 2 bound6 bound11
  have bound13 : Bounded 10 size 10 0 := constant_bound size 10
  have bound14 : Bounded ((3*(((2*((limit).size+2))+1)^2))+10) size 157 2 := add (3*(((2*((limit).size+2))+1)^2)) 10 size 147 10 2 0 bound12 bound13
  have bound15 : Bounded ((((2*bits)+1)^2)+((3*(((2*((limit).size+2))+1)^2))+10)) size 166 2 := add (((2*bits)+1)^2) ((3*(((2*((limit).size+2))+1)^2))+10) size 9 157 2 2 bound5 bound14
  exact bound15

theorem crt_partition_step_budget_bound (bits limit : Nat) (size : Nat) (operand0 : bits ≤ size) (operand1 : limit ≤ size) :
    SEACrtPartitionWork.stepBudget bits limit ≤ 187*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((2*bits)+1) size 3 1 := add (2*bits) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded (((2*bits)+1)^2) size 9 2 := power ((2*bits)+1) size 3 1 2 bound4
  have bound6 : Bounded (2*(((2*bits)+1)^2)) size 18 2 := multiply 2 (((2*bits)+1)^2) size 2 9 0 2 bound0 bound5
  have bound7 : Bounded 3 size 3 0 := constant_bound size 3
  have bound8 : Bounded limit size 1 1 := operand1.trans (size_bound size)
  have bound9 : Bounded (limit).size size 1 1 := bit_size limit size 1 1 bound8
  have bound10 : Bounded ((limit).size+2) size 3 1 := add (limit).size 2 size 1 2 1 0 bound9 bound0
  have bound11 : Bounded (2*((limit).size+2)) size 6 1 := multiply 2 ((limit).size+2) size 2 3 0 1 bound0 bound10
  have bound12 : Bounded ((2*((limit).size+2))+1) size 7 1 := add (2*((limit).size+2)) 1 size 6 1 1 0 bound11 bound3
  have bound13 : Bounded (((2*((limit).size+2))+1)^2) size 49 2 := power ((2*((limit).size+2))+1) size 7 1 2 bound12
  have bound14 : Bounded (3*(((2*((limit).size+2))+1)^2)) size 147 2 := multiply 3 (((2*((limit).size+2))+1)^2) size 3 49 0 2 bound7 bound13
  have bound15 : Bounded 10 size 10 0 := constant_bound size 10
  have bound16 : Bounded ((3*(((2*((limit).size+2))+1)^2))+10) size 157 2 := add (3*(((2*((limit).size+2))+1)^2)) 10 size 147 10 2 0 bound14 bound15
  have bound17 : Bounded ((2*(((2*bits)+1)^2))+((3*(((2*((limit).size+2))+1)^2))+10)) size 175 2 := add (2*(((2*bits)+1)^2)) ((3*(((2*((limit).size+2))+1)^2))+10) size 18 157 2 2 bound6 bound16
  have bound18 : Bounded (limit+1) size 2 1 := add limit 1 size 1 1 1 0 bound8 bound3
  have bound19 : Bounded (2*(limit+1)) size 4 1 := multiply 2 (limit+1) size 2 2 0 1 bound0 bound18
  have bound20 : Bounded (((2*(((2*bits)+1)^2))+((3*(((2*((limit).size+2))+1)^2))+10))+(2*(limit+1))) size 179 2 := add ((2*(((2*bits)+1)^2))+((3*(((2*((limit).size+2))+1)^2))+10)) (2*(limit+1)) size 175 4 2 1 bound17 bound19
  have bound21 : Bounded 8 size 8 0 := constant_bound size 8
  have bound22 : Bounded ((((2*(((2*bits)+1)^2))+((3*(((2*((limit).size+2))+1)^2))+10))+(2*(limit+1)))+8) size 187 2 := add (((2*(((2*bits)+1)^2))+((3*(((2*((limit).size+2))+1)^2))+10))+(2*(limit+1))) 8 size 179 8 2 0 bound20 bound21
  exact bound22

theorem crt_signed_finish_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEACrtSignedWork.finishBudget bits ≤ 251*(size+1)^2 := by
  have bound0 : Bounded 3 size 3 0 := constant_bound size 3
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (bits+3) size 4 1 := add bits 3 size 1 3 1 0 bound2 bound0
  have bound4 : Bounded (2*(bits+3)) size 8 1 := multiply 2 (bits+3) size 2 4 0 1 bound1 bound3
  have bound5 : Bounded 1 size 1 0 := constant_bound size 1
  have bound6 : Bounded ((2*(bits+3))+1) size 9 1 := add (2*(bits+3)) 1 size 8 1 1 0 bound4 bound5
  have bound7 : Bounded (((2*(bits+3))+1)^2) size 81 2 := power ((2*(bits+3))+1) size 9 1 2 bound6
  have bound8 : Bounded (3*(((2*(bits+3))+1)^2)) size 243 2 := multiply 3 (((2*(bits+3))+1)^2) size 3 81 0 2 bound0 bound7
  have bound9 : Bounded 8 size 8 0 := constant_bound size 8
  have bound10 : Bounded ((3*(((2*(bits+3))+1)^2))+8) size 251 2 := add (3*(((2*(bits+3))+1)^2)) 8 size 243 8 2 0 bound8 bound9
  exact bound10

theorem crt_step_arithmetic_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEACrtStepWork.arithmeticBudget bits ≤ 3488*(size+1)^2 := by
  have bound0 : Bounded 12 size 12 0 := constant_bound size 12
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded 4 size 4 0 := constant_bound size 4
  have bound3 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound4 : Bounded (4*bits) size 4 1 := multiply 4 bits size 4 1 0 1 bound2 bound3
  have bound5 : Bounded ((4*bits)+4) size 8 1 := add (4*bits) 4 size 4 4 1 0 bound4 bound2
  have bound6 : Bounded (2*((4*bits)+4)) size 16 1 := multiply 2 ((4*bits)+4) size 2 8 0 1 bound1 bound5
  have bound7 : Bounded 1 size 1 0 := constant_bound size 1
  have bound8 : Bounded ((2*((4*bits)+4))+1) size 17 1 := add (2*((4*bits)+4)) 1 size 16 1 1 0 bound6 bound7
  have bound9 : Bounded (((2*((4*bits)+4))+1)^2) size 289 2 := power ((2*((4*bits)+4))+1) size 17 1 2 bound8
  have bound10 : Bounded (12*(((2*((4*bits)+4))+1)^2)) size 3468 2 := multiply 12 (((2*((4*bits)+4))+1)^2) size 12 289 0 2 bound0 bound9
  have bound11 : Bounded 20 size 20 0 := constant_bound size 20
  have bound12 : Bounded ((12*(((2*((4*bits)+4))+1)^2))+20) size 3488 2 := add (12*(((2*((4*bits)+4))+1)^2)) 20 size 3468 20 2 0 bound10 bound11
  exact bound12

theorem integer_set_member_budget_bound (bits count : Nat) (size : Nat) (operand0 : bits ≤ size) (operand1 : count ≤ size) :
    SEAIntegerSetWork.memberBudget bits count ≤ 13*(size+1)^3 := by
  have bound0 : Bounded count size 1 1 := operand1.trans (size_bound size)
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded ((2*bits)+1) size 3 1 := add (2*bits) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (((2*bits)+1)^2) size 9 2 := power ((2*bits)+1) size 3 1 2 bound5
  have bound7 : Bounded 3 size 3 0 := constant_bound size 3
  have bound8 : Bounded ((((2*bits)+1)^2)+3) size 12 2 := add (((2*bits)+1)^2) 3 size 9 3 2 0 bound6 bound7
  have bound9 : Bounded (count*((((2*bits)+1)^2)+3)) size 12 3 := multiply count ((((2*bits)+1)^2)+3) size 1 12 1 2 bound0 bound8
  have bound10 : Bounded ((count*((((2*bits)+1)^2)+3))+1) size 13 3 := add (count*((((2*bits)+1)^2)+3)) 1 size 12 1 3 0 bound9 bound4
  exact bound10

theorem observation_cache_read_budget_bound (bits capacity length : Nat) (size : Nat) (operand0 : (capacity).size ≤ size) (operand1 : bits ≤ size) (operand2 : length ≤ size) :
    SEAObservationCacheReadWork.budget bits capacity length ≤ 107*(size+1)^3 := by
  have bound0 : Bounded length size 1 1 := operand2.trans (size_bound size)
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded bits size 1 1 := operand1.trans (size_bound size)
  have bound3 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded ((2*bits)+1) size 3 1 := add (2*bits) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (((2*bits)+1)^2) size 9 2 := power ((2*bits)+1) size 3 1 2 bound5
  have bound7 : Bounded 3 size 3 0 := constant_bound size 3
  have bound8 : Bounded (capacity).size size 1 1 := operand0.trans (size_bound size)
  have bound9 : Bounded ((capacity).size+1) size 2 1 := add (capacity).size 1 size 1 1 1 0 bound8 bound4
  have bound10 : Bounded (2*((capacity).size+1)) size 4 1 := multiply 2 ((capacity).size+1) size 2 2 0 1 bound1 bound9
  have bound11 : Bounded ((2*((capacity).size+1))+1) size 5 1 := add (2*((capacity).size+1)) 1 size 4 1 1 0 bound10 bound4
  have bound12 : Bounded (((2*((capacity).size+1))+1)^2) size 25 2 := power ((2*((capacity).size+1))+1) size 5 1 2 bound11
  have bound13 : Bounded (3*(((2*((capacity).size+1))+1)^2)) size 75 2 := multiply 3 (((2*((capacity).size+1))+1)^2) size 3 25 0 2 bound7 bound12
  have bound14 : Bounded 6 size 6 0 := constant_bound size 6
  have bound15 : Bounded ((3*(((2*((capacity).size+1))+1)^2))+6) size 81 2 := add (3*(((2*((capacity).size+1))+1)^2)) 6 size 75 6 2 0 bound13 bound14
  have bound16 : Bounded ((((2*bits)+1)^2)+((3*(((2*((capacity).size+1))+1)^2))+6)) size 90 2 := add (((2*bits)+1)^2) ((3*(((2*((capacity).size+1))+1)^2))+6) size 9 81 2 2 bound6 bound15
  have bound17 : Bounded 4 size 4 0 := constant_bound size 4
  have bound18 : Bounded (((((2*bits)+1)^2)+((3*(((2*((capacity).size+1))+1)^2))+6))+4) size 94 2 := add ((((2*bits)+1)^2)+((3*(((2*((capacity).size+1))+1)^2))+6)) 4 size 90 4 2 0 bound16 bound17
  have bound19 : Bounded (length*(((((2*bits)+1)^2)+((3*(((2*((capacity).size+1))+1)^2))+6))+4)) size 94 3 := multiply length (((((2*bits)+1)^2)+((3*(((2*((capacity).size+1))+1)^2))+6))+4) size 1 94 1 2 bound0 bound18
  have bound20 : Bounded ((length*(((((2*bits)+1)^2)+((3*(((2*((capacity).size+1))+1)^2))+6))+4))+(((2*bits)+1)^2)) size 103 3 := add (length*(((((2*bits)+1)^2)+((3*(((2*((capacity).size+1))+1)^2))+6))+4)) (((2*bits)+1)^2) size 94 9 3 2 bound19 bound6
  have bound21 : Bounded (((length*(((((2*bits)+1)^2)+((3*(((2*((capacity).size+1))+1)^2))+6))+4))+(((2*bits)+1)^2))+4) size 107 3 := add ((length*(((((2*bits)+1)^2)+((3*(((2*((capacity).size+1))+1)^2))+6))+4))+(((2*bits)+1)^2)) 4 size 103 4 3 0 bound20 bound17
  exact bound21

theorem observation_cache_budget_bound (bits length : Nat) (size : Nat) (operand0 : bits ≤ size) (operand1 : length ≤ size) :
    SEAObservationCacheWork.budget bits length ≤ 35*(size+1)^3 := by
  have bound0 : Bounded length size 1 1 := operand1.trans (size_bound size)
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded ((2*bits)+1) size 3 1 := add (2*bits) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (((2*bits)+1)^2) size 9 2 := power ((2*bits)+1) size 3 1 2 bound5
  have bound7 : Bounded 3 size 3 0 := constant_bound size 3
  have bound8 : Bounded ((((2*bits)+1)^2)+3) size 12 2 := add (((2*bits)+1)^2) 3 size 9 3 2 0 bound6 bound7
  have bound9 : Bounded (length*((((2*bits)+1)^2)+3)) size 12 3 := multiply length ((((2*bits)+1)^2)+3) size 1 12 1 2 bound0 bound8
  have bound10 : Bounded (2*(((2*bits)+1)^2)) size 18 2 := multiply 2 (((2*bits)+1)^2) size 2 9 0 2 bound1 bound6
  have bound11 : Bounded ((length*((((2*bits)+1)^2)+3))+(2*(((2*bits)+1)^2))) size 30 3 := add (length*((((2*bits)+1)^2)+3)) (2*(((2*bits)+1)^2)) size 12 18 3 2 bound9 bound10
  have bound12 : Bounded 5 size 5 0 := constant_bound size 5
  have bound13 : Bounded (((length*((((2*bits)+1)^2)+3))+(2*(((2*bits)+1)^2)))+5) size 35 3 := add ((length*((((2*bits)+1)^2)+3))+(2*(((2*bits)+1)^2))) 5 size 30 5 3 0 bound11 bound12
  exact bound13

theorem observation_dedup_comparison_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAObservationDedupWork.comparisonBudget bits ≤ 12*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((2*bits)+1) size 3 1 := add (2*bits) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded (((2*bits)+1)^2) size 9 2 := power ((2*bits)+1) size 3 1 2 bound4
  have bound6 : Bounded 3 size 3 0 := constant_bound size 3
  have bound7 : Bounded ((((2*bits)+1)^2)+3) size 12 2 := add (((2*bits)+1)^2) 3 size 9 3 2 0 bound5 bound6
  exact bound7

theorem observation_ordinary_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAObservationOrdinaryWork.budget bits ≤ 25*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded bits size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound0 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((2*bits)+1) size 3 1 := add (2*bits) 1 size 2 1 1 0 bound2 bound3
  have bound5 : Bounded (((2*bits)+1)^2) size 9 2 := power ((2*bits)+1) size 3 1 2 bound4
  have bound6 : Bounded (2*(((2*bits)+1)^2)) size 18 2 := multiply 2 (((2*bits)+1)^2) size 2 9 0 2 bound0 bound5
  have bound7 : Bounded 7 size 7 0 := constant_bound size 7
  have bound8 : Bounded ((2*(((2*bits)+1)^2))+7) size 25 2 := add (2*(((2*bits)+1)^2)) 7 size 18 7 2 0 bound6 bound7
  exact bound8

theorem pending_index_array_read_budget_bound (capacity : Nat) (size : Nat) (operand0 : (capacity).size ≤ size) :
    SEAPendingIndexProgram.arrayReadBudget capacity ≤ 200*(size+1)^2 := by
  have bound0 : Bounded 4 size 4 0 := constant_bound size 4
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded (capacity).size size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded ((capacity).size+2) size 3 1 := add (capacity).size 2 size 1 2 1 0 bound2 bound1
  have bound4 : Bounded (2*((capacity).size+2)) size 6 1 := multiply 2 ((capacity).size+2) size 2 3 0 1 bound1 bound3
  have bound5 : Bounded 1 size 1 0 := constant_bound size 1
  have bound6 : Bounded ((2*((capacity).size+2))+1) size 7 1 := add (2*((capacity).size+2)) 1 size 6 1 1 0 bound4 bound5
  have bound7 : Bounded (((2*((capacity).size+2))+1)^2) size 49 2 := power ((2*((capacity).size+2))+1) size 7 1 2 bound6
  have bound8 : Bounded (4*(((2*((capacity).size+2))+1)^2)) size 196 2 := multiply 4 (((2*((capacity).size+2))+1)^2) size 4 49 0 2 bound0 bound7
  have bound9 : Bounded ((4*(((2*((capacity).size+2))+1)^2))+4) size 200 2 := add (4*(((2*((capacity).size+2))+1)^2)) 4 size 196 4 2 0 bound8 bound0
  exact bound9

theorem pending_index_scan_unit_bound (width : Nat) (size : Nat) (operand0 : width ≤ size) :
    SEAPendingIndexWork.scanUnit width ≤ 57*(size+1)^2 := by
  have bound0 : Bounded 5 size 5 0 := constant_bound size 5
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded width size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded (2*width) size 2 1 := multiply 2 width size 2 1 0 1 bound1 bound2
  have bound4 : Bounded 1 size 1 0 := constant_bound size 1
  have bound5 : Bounded ((2*width)+1) size 3 1 := add (2*width) 1 size 2 1 1 0 bound3 bound4
  have bound6 : Bounded (((2*width)+1)^2) size 9 2 := power ((2*width)+1) size 3 1 2 bound5
  have bound7 : Bounded (5*(((2*width)+1)^2)) size 45 2 := multiply 5 (((2*width)+1)^2) size 5 9 0 2 bound0 bound6
  have bound8 : Bounded 12 size 12 0 := constant_bound size 12
  have bound9 : Bounded ((5*(((2*width)+1)^2))+12) size 57 2 := add (5*(((2*width)+1)^2)) 12 size 45 12 2 0 bound7 bound8
  exact bound9

theorem uniform_crt_preparation_precheck_price_bound (bits limit : Nat) (size : Nat) (operand0 : (limit).size ≤ size) (operand1 : bits ≤ size) :
    SEAUniformCrtPreparation.precheckPrice bits limit ≤ 680*(size+1)^2 := by
  have bound0 : Bounded 3 size 3 0 := constant_bound size 3
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded bits size 1 1 := operand1.trans (size_bound size)
  have bound3 : Bounded (2*bits) size 2 1 := multiply 2 bits size 2 1 0 1 bound1 bound2
  have bound4 : Bounded (limit).size size 1 1 := operand0.trans (size_bound size)
  have bound5 : Bounded ((2*bits)+(limit).size) size 3 1 := add (2*bits) (limit).size size 2 1 1 1 bound3 bound4
  have bound6 : Bounded 4 size 4 0 := constant_bound size 4
  have bound7 : Bounded (((2*bits)+(limit).size)+4) size 7 1 := add ((2*bits)+(limit).size) 4 size 3 4 1 0 bound5 bound6
  have bound8 : Bounded (2*(((2*bits)+(limit).size)+4)) size 14 1 := multiply 2 (((2*bits)+(limit).size)+4) size 2 7 0 1 bound1 bound7
  have bound9 : Bounded 1 size 1 0 := constant_bound size 1
  have bound10 : Bounded ((2*(((2*bits)+(limit).size)+4))+1) size 15 1 := add (2*(((2*bits)+(limit).size)+4)) 1 size 14 1 1 0 bound8 bound9
  have bound11 : Bounded (((2*(((2*bits)+(limit).size)+4))+1)^2) size 225 2 := power ((2*(((2*bits)+(limit).size)+4))+1) size 15 1 2 bound10
  have bound12 : Bounded (3*(((2*(((2*bits)+(limit).size)+4))+1)^2)) size 675 2 := multiply 3 (((2*(((2*bits)+(limit).size)+4))+1)^2) size 3 225 0 2 bound0 bound11
  have bound13 : Bounded 5 size 5 0 := constant_bound size 5
  have bound14 : Bounded ((3*(((2*(((2*bits)+(limit).size)+4))+1)^2))+5) size 680 2 := add (3*(((2*(((2*bits)+(limit).size)+4))+1)^2)) 5 size 675 5 2 0 bound12 bound13
  exact bound14

theorem uniform_scalar_prices_normalize_price_bound (modulusBits inputBits : Nat) (size : Nat) (operand0 : inputBits ≤ size) (operand1 : modulusBits ≤ size) :
    SEAUniformScalarPrices.normalizePrice modulusBits inputBits ≤ 152*(size+1)^2 := by
  have bound0 : Bounded 3 size 3 0 := constant_bound size 3
  have bound1 : Bounded 2 size 2 0 := constant_bound size 2
  have bound2 : Bounded inputBits size 1 1 := operand0.trans (size_bound size)
  have bound3 : Bounded modulusBits size 1 1 := operand1.trans (size_bound size)
  have bound4 : Bounded (inputBits+modulusBits) size 2 1 := add inputBits modulusBits size 1 1 1 1 bound2 bound3
  have bound5 : Bounded 1 size 1 0 := constant_bound size 1
  have bound6 : Bounded ((inputBits+modulusBits)+1) size 3 1 := add (inputBits+modulusBits) 1 size 2 1 1 0 bound4 bound5
  have bound7 : Bounded (2*((inputBits+modulusBits)+1)) size 6 1 := multiply 2 ((inputBits+modulusBits)+1) size 2 3 0 1 bound1 bound6
  have bound8 : Bounded ((2*((inputBits+modulusBits)+1))+1) size 7 1 := add (2*((inputBits+modulusBits)+1)) 1 size 6 1 1 0 bound7 bound5
  have bound9 : Bounded (((2*((inputBits+modulusBits)+1))+1)^2) size 49 2 := power ((2*((inputBits+modulusBits)+1))+1) size 7 1 2 bound8
  have bound10 : Bounded (3*(((2*((inputBits+modulusBits)+1))+1)^2)) size 147 2 := multiply 3 (((2*((inputBits+modulusBits)+1))+1)^2) size 3 49 0 2 bound0 bound9
  have bound11 : Bounded 5 size 5 0 := constant_bound size 5
  have bound12 : Bounded ((3*(((2*((inputBits+modulusBits)+1))+1)^2))+5) size 152 2 := add (3*(((2*((inputBits+modulusBits)+1))+1)^2)) 5 size 147 5 2 0 bound10 bound11
  exact bound12

theorem uniform_singleton_prices_center_price_bound (traceBits modulusBits bound : Nat) (size : Nat) (operand0 : (bound).size ≤ size) (operand1 : modulusBits ≤ size) (operand2 : traceBits ≤ size) :
    SEAUniformSingletonPrices.centerPrice traceBits modulusBits bound ≤ 350*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded traceBits size 1 1 := operand2.trans (size_bound size)
  have bound2 : Bounded modulusBits size 1 1 := operand1.trans (size_bound size)
  have bound3 : Bounded (traceBits+modulusBits) size 2 1 := add traceBits modulusBits size 1 1 1 1 bound1 bound2
  have bound4 : Bounded (bound).size size 1 1 := operand0.trans (size_bound size)
  have bound5 : Bounded ((traceBits+modulusBits)+(bound).size) size 3 1 := add (traceBits+modulusBits) (bound).size size 2 1 1 1 bound3 bound4
  have bound6 : Bounded 3 size 3 0 := constant_bound size 3
  have bound7 : Bounded (((traceBits+modulusBits)+(bound).size)+3) size 6 1 := add ((traceBits+modulusBits)+(bound).size) 3 size 3 3 1 0 bound5 bound6
  have bound8 : Bounded (2*(((traceBits+modulusBits)+(bound).size)+3)) size 12 1 := multiply 2 (((traceBits+modulusBits)+(bound).size)+3) size 2 6 0 1 bound0 bound7
  have bound9 : Bounded 1 size 1 0 := constant_bound size 1
  have bound10 : Bounded ((2*(((traceBits+modulusBits)+(bound).size)+3))+1) size 13 1 := add (2*(((traceBits+modulusBits)+(bound).size)+3)) 1 size 12 1 1 0 bound8 bound9
  have bound11 : Bounded (((2*(((traceBits+modulusBits)+(bound).size)+3))+1)^2) size 169 2 := power ((2*(((traceBits+modulusBits)+(bound).size)+3))+1) size 13 1 2 bound10
  have bound12 : Bounded (2*(((2*(((traceBits+modulusBits)+(bound).size)+3))+1)^2)) size 338 2 := multiply 2 (((2*(((traceBits+modulusBits)+(bound).size)+3))+1)^2) size 2 169 0 2 bound0 bound11
  have bound13 : Bounded ((2*(((2*(((traceBits+modulusBits)+(bound).size)+3))+1)^2))+(((traceBits+modulusBits)+(bound).size)+3)) size 344 2 := add (2*(((2*(((traceBits+modulusBits)+(bound).size)+3))+1)^2)) (((traceBits+modulusBits)+(bound).size)+3) size 338 6 2 1 bound12 bound7
  have bound14 : Bounded 6 size 6 0 := constant_bound size 6
  have bound15 : Bounded (((2*(((2*(((traceBits+modulusBits)+(bound).size)+3))+1)^2))+(((traceBits+modulusBits)+(bound).size)+3))+6) size 350 2 := add ((2*(((2*(((traceBits+modulusBits)+(bound).size)+3))+1)^2))+(((traceBits+modulusBits)+(bound).size)+3)) 6 size 344 6 2 0 bound13 bound14
  exact bound15

theorem uniform_singleton_prices_control_price_bound (maximum : Nat) (size : Nat) (operand0 : maximum ≤ size) :
    SEAUniformSingletonPrices.controlPrice maximum ≤ 30*(size+1)^2 := by
  have bound0 : Bounded 2 size 2 0 := constant_bound size 2
  have bound1 : Bounded maximum size 1 1 := operand0.trans (size_bound size)
  have bound2 : Bounded (maximum).size size 1 1 := bit_size maximum size 1 1 bound1
  have bound3 : Bounded 1 size 1 0 := constant_bound size 1
  have bound4 : Bounded ((maximum).size+1) size 2 1 := add (maximum).size 1 size 1 1 1 0 bound2 bound3
  have bound5 : Bounded (2*((maximum).size+1)) size 4 1 := multiply 2 ((maximum).size+1) size 2 2 0 1 bound0 bound4
  have bound6 : Bounded ((2*((maximum).size+1))+1) size 5 1 := add (2*((maximum).size+1)) 1 size 4 1 1 0 bound5 bound3
  have bound7 : Bounded (((2*((maximum).size+1))+1)^2) size 25 2 := power ((2*((maximum).size+1))+1) size 5 1 2 bound6
  have bound8 : Bounded ((((2*((maximum).size+1))+1)^2)+maximum) size 26 2 := add (((2*((maximum).size+1))+1)^2) maximum size 25 1 2 1 bound7 bound1
  have bound9 : Bounded 4 size 4 0 := constant_bound size 4
  have bound10 : Bounded (((((2*((maximum).size+1))+1)^2)+maximum)+4) size 30 2 := add ((((2*((maximum).size+1))+1)^2)+maximum) 4 size 26 4 2 0 bound8 bound9
  exact bound10

end Cryptopals.CurveArithmeticControllerControls
