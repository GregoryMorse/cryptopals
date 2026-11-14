import CurveArithmeticPowerModel
import CurveGeneratorCorePrices
import CurveGeneratorExtractionPrices
import CurveGeneratorNewtonPrices
import CurveGeneratorPowerSumPrices
import CurveGeneratorPreparationPrices
import CurveGeneratorSeedBounds
import SEACoefficientBufferWork
import SEACoefficientCompareWork
import SEAEtaE4Work
import SEAEtaEulerWork
import SEAEtaLevelWork
import SEAEtaNewtonSum
import SEAEtaNewtonWrite
import SEAEtaNormalizeWork
import SEAEtaResidualScan
import SEAEtaSubstituteWork
import SEAEtaTrimWork
import SEASeriesExactDivision
import SEASeriesMultiplyWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete fixed batch of source-specific control/height conversions.
All generated proof terms and definition expansions are kernel checked. -/
namespace Cryptopals.CurveArithmeticGeneratorControls

open CurveArithmeticPowerModel

theorem generator_core_prices_metadata_price_bound (level verification : Nat) (size : Nat) (operand0 : level ≤ size) (operand1 : verification ≤ size) :
    CurveGeneratorCorePrices.metadataPrice level verification ≤ 178*(size+1)^2 := by
  simp only [Cryptopals.CurveGeneratorCorePrices.metadataPrice, Cryptopals.CurveGeneratorLayoutBounds.precisionCap]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add level verification size 1 1 1 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (level+verification) 2 size 2 2 1 0 bound3 bound0
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.bit_size ((level+verification)+2) size 4 1 bound4
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((level+verification)+2)).size size 2 4 0 1 bound0 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*(((level+verification)+2)).size) 1 size 8 1 1 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((level+verification)+2)).size)+1) size 9 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((2*(((level+verification)+2)).size)+1)^2) size 2 81 0 2 bound0 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 16
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (2*(((2*(((level+verification)+2)).size)+1)^2)) 16 size 162 16 2 0 bound10 bound11
  norm_num only [Nat.max_def] at bound12
  exact bound12

theorem generator_extraction_prices_control_unit_bound (precision weight : Nat) (size : Nat) (operand0 : precision ≤ size) (operand1 : weight ≤ size) :
    CurveGeneratorExtractionPrices.controlUnit precision weight ≤ 49*(size+1)^2 := by
  simp only [Cryptopals.CurveGeneratorExtractionPrices.controlUnit]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add precision weight size 1 1 1 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (precision+weight) 1 size 2 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.bit_size ((precision+weight)+1) size 3 1 bound5
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((precision+weight)+1)).size size 2 3 0 1 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*(((precision+weight)+1)).size) 1 size 6 1 1 0 bound7 bound4
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((precision+weight)+1)).size)+1) size 7 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem generator_extraction_prices_row_advance_price_bound (count : Nat) (size : Nat) (operand0 : count ≤ size) :
    CurveGeneratorExtractionPrices.rowAdvancePrice count ≤ 30*(size+1)^2 := by
  simp only [Cryptopals.CurveGeneratorExtractionPrices.rowAdvancePrice]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add count 1 size 1 1 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.bit_size (count+1) size 2 1 bound3
  have bound5 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((count+1)).size size 2 2 0 1 bound0 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((count+1)).size) 1 size 4 1 1 0 bound5 bound2
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((count+1)).size)+1) size 5 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (((2*((count+1)).size)+1)^2) (count+1) size 25 2 2 1 bound7 bound3
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add ((((2*((count+1)).size)+1)^2)+(count+1)) 3 size 27 3 2 0 bound8 bound9
  norm_num only [Nat.max_def] at bound10
  exact bound10

theorem generator_extraction_prices_row_guard_price_bound (count : Nat) (size : Nat) (operand0 : count ≤ size) :
    CurveGeneratorExtractionPrices.rowGuardPrice count ≤ 31*(size+1)^2 := by
  simp only [Cryptopals.CurveGeneratorExtractionPrices.rowGuardPrice]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add count 1 size 1 1 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.bit_size (count+1) size 2 1 bound3
  have bound5 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((count+1)).size size 2 2 0 1 bound0 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((count+1)).size) 1 size 4 1 1 0 bound5 bound2
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((count+1)).size)+1) size 5 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.bit_size count size 1 1 bound1
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (((2*((count+1)).size)+1)^2) (count).size size 25 1 2 1 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 5
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add ((((2*((count+1)).size)+1)^2)+(count).size) 5 size 26 5 2 0 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  exact bound11

theorem generator_newton_prices_index_unit_bound (level precision stages : Nat) (size : Nat) (operand0 : level ≤ size) (operand1 : precision ≤ size) (operand2 : stages ≤ size) :
    CurveGeneratorNewtonPrices.indexUnit level precision stages ≤ 169*(size+1)^2 := by
  simp only [Cryptopals.CurveGeneratorNewtonPrices.indexUnit, Cryptopals.CurveGeneratorNewtonBounds.indexBitsCap]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.add level level size 1 1 1 1 bound1 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (level+level) precision size 2 1 1 1 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := operand2.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add ((level+level)+precision) stages size 3 1 1 1 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (((level+level)+precision)+stages) 1 size 4 1 1 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.bit_size ((((level+level)+precision)+stages)+1) size 5 1 bound8
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add (((((level+level)+precision)+stages)+1)).size 1 size 5 1 1 0 bound9 bound7
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((((((level+level)+precision)+stages)+1)).size+1) size 2 6 0 1 bound0 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (2*((((((level+level)+precision)+stages)+1)).size+1)) 1 size 12 1 1 0 bound11 bound7
  norm_num only [Nat.max_def] at bound12
  have bound13 := Cryptopals.CurveArithmeticPowerModel.power ((2*((((((level+level)+precision)+stages)+1)).size+1))+1) size 13 1 2 bound12
  norm_num only [Nat.max_def] at bound13
  exact bound13

theorem generator_power_sum_prices_outer_price_bound (level : Nat) (size : Nat) (operand0 : level ≤ size) :
    CurveGeneratorPowerSumPrices.outerPrice level ≤ 81*(size+1)^2 := by
  simp only [Cryptopals.CurveGeneratorPowerSumPrices.outerPrice, Cryptopals.CurveGeneratorLayoutBounds.stagesCap]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add level 1 size 1 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.bit_size (level+1) size 2 1 bound4
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((level+1)).size size 2 2 0 1 bound1 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (2*((level+1)).size) 1 size 4 1 1 0 bound6 bound3
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.power ((2*((level+1)).size)+1) size 5 1 2 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*((level+1)).size)+1)^2) size 3 25 0 2 bound0 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 6
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*((level+1)).size)+1)^2)) 6 size 75 6 2 0 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  exact bound11

theorem generator_power_sum_prices_parameter_unit_bound (level verification : Nat) (size : Nat) (operand0 : level ≤ size) (operand1 : verification ≤ size) :
    CurveGeneratorPowerSumPrices.parameterUnit level verification ≤ 8649*(size+1)^4 := by
  simp only [Cryptopals.CurveGeneratorPowerSumPrices.parameterUnit, Cryptopals.CurveGeneratorLayoutBounds.expandedCap, Cryptopals.CurveGeneratorLayoutBounds.precisionCap, Cryptopals.CurveGeneratorPowerSumPrices.parameterCap]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 12
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add level 1 size 1 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.multiply 12 (level+1) size 12 2 0 1 bound1 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add level verification size 1 1 1 1 bound2 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (level+verification) 2 size 2 2 1 0 bound7 bound0
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.multiply level ((level+verification)+2) size 1 4 1 1 bound2 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.add (12*(level+1)) (level*((level+verification)+2)) size 24 4 1 2 bound5 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add ((12*(level+1))+(level*((level+verification)+2))) verification size 28 1 2 1 bound10 bound6
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (((12*(level+1))+(level*((level+verification)+2)))+verification) ((level+verification)+2) size 29 4 2 1 bound11 bound8
  norm_num only [Nat.max_def] at bound12
  have bound13 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 13
  have bound14 := Cryptopals.CurveArithmeticPowerModel.add ((((12*(level+1))+(level*((level+verification)+2)))+verification)+((level+verification)+2)) 13 size 33 13 2 0 bound12 bound13
  norm_num only [Nat.max_def] at bound14
  have bound15 := Cryptopals.CurveArithmeticPowerModel.bit_size (((((12*(level+1))+(level*((level+verification)+2)))+verification)+((level+verification)+2))+13) size 46 2 bound14
  have bound16 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((((((12*(level+1))+(level*((level+verification)+2)))+verification)+((level+verification)+2))+13)).size size 2 46 0 2 bound0 bound15
  norm_num only [Nat.max_def] at bound16
  have bound17 := Cryptopals.CurveArithmeticPowerModel.add (2*((((((12*(level+1))+(level*((level+verification)+2)))+verification)+((level+verification)+2))+13)).size) 1 size 92 1 2 0 bound16 bound3
  norm_num only [Nat.max_def] at bound17
  have bound18 := Cryptopals.CurveArithmeticPowerModel.power ((2*((((((12*(level+1))+(level*((level+verification)+2)))+verification)+((level+verification)+2))+13)).size)+1) size 93 2 2 bound17
  norm_num only [Nat.max_def] at bound18
  exact bound18

theorem generator_power_sum_prices_setup_price_bound (level : Nat) (size : Nat) (operand0 : level ≤ size) :
    CurveGeneratorPowerSumPrices.setupPrice level ≤ 5483*(size+1)^4 := by
  simp only [Cryptopals.CurveGeneratorPowerSumPrices.setupPrice, Cryptopals.CurveGeneratorLayoutBounds.stagesCap, Cryptopals.CurveGeneratorPowerSumPrices.setupCap]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add level 1 size 1 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.multiply (level+1) level size 2 1 1 1 bound4 bound2
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add ((level+1)*level) level size 2 1 2 1 bound5 bound2
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (((level+1)*level)+level) (level+1) size 3 2 2 1 bound6 bound4
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 13
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add ((((level+1)*level)+level)+(level+1)) 13 size 5 13 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.bit_size (((((level+1)*level)+level)+(level+1))+13) size 18 2 bound9
  have bound11 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((((((level+1)*level)+level)+(level+1))+13)).size size 2 18 0 2 bound1 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (2*((((((level+1)*level)+level)+(level+1))+13)).size) 1 size 36 1 2 0 bound11 bound3
  norm_num only [Nat.max_def] at bound12
  have bound13 := Cryptopals.CurveArithmeticPowerModel.power ((2*((((((level+1)*level)+level)+(level+1))+13)).size)+1) size 37 2 2 bound12
  norm_num only [Nat.max_def] at bound13
  have bound14 := Cryptopals.CurveArithmeticPowerModel.multiply 4 (((2*((((((level+1)*level)+level)+(level+1))+13)).size)+1)^2) size 4 1369 0 4 bound0 bound13
  norm_num only [Nat.max_def] at bound14
  have bound15 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 7
  have bound16 := Cryptopals.CurveArithmeticPowerModel.add (4*(((2*((((((level+1)*level)+level)+(level+1))+13)).size)+1)^2)) 7 size 5476 7 4 0 bound14 bound15
  norm_num only [Nat.max_def] at bound16
  exact bound16

theorem generator_preparation_prices_basis_control_price_bound (level : Nat) (size : Nat) (operand0 : level ≤ size) :
    CurveGeneratorPreparationPrices.basisControlPrice level ≤ 25*(size+1)^2 := by
  simp only [Cryptopals.CurveGeneratorPreparationPrices.basisControlPrice]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add level 1 size 1 1 1 0 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.bit_size (level+1) size 2 1 bound3
  have bound5 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((level+1)).size size 2 2 0 1 bound0 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((level+1)).size) 1 size 4 1 1 0 bound5 bound2
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((level+1)).size)+1) size 5 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem generator_seed_bounds_unit_seed_bound (field level verification : Nat) (size : Nat) (operand0 : field ≤ size) (operand1 : level ≤ size) (operand2 : verification ≤ size) :
    CurveGeneratorSeedBounds.unitSeed field level verification ≤ 1074*(size+1)^2 := by
  simp only [Cryptopals.CurveGeneratorSeedBounds.unitSeed, Cryptopals.CurveGeneratorLayoutBounds.expandedCap, Cryptopals.CurveGeneratorLayoutBounds.precisionCap, Cryptopals.CurveGeneratorSeedBounds.inverseCap, Cryptopals.CurveGeneratorSeedBounds.inverseSeed, Cryptopals.CurveGeneratorSeedBounds.powerCap, Cryptopals.CurveGeneratorSeedBounds.quotientSeed, Cryptopals.CurveGeneratorSeedBounds.seedCap]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 24
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 24 size 2 24 0 0 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add 1 1 size 1 1 0 0 bound3 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound6 := operand2.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add level verification size 1 1 1 1 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (level+verification) 2 size 2 2 1 0 bound7 bound0
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.multiply level ((level+verification)+2) size 1 4 1 1 bound5 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.multiply (1+1) (level*((level+verification)+2)) size 2 4 0 2 bound4 bound9
  norm_num only [Nat.max_def] at bound10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add ((1+1)*(level*((level+verification)+2))) 1 size 8 1 2 0 bound10 bound3
  norm_num only [Nat.max_def] at bound11
  have bound12 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound13 := Cryptopals.CurveArithmeticPowerModel.add (((1+1)*(level*((level+verification)+2)))+1) field size 9 1 2 1 bound11 bound12
  norm_num only [Nat.max_def] at bound13
  have bound14 := Cryptopals.CurveArithmeticPowerModel.add 1 ((((1+1)*(level*((level+verification)+2)))+1)+field) size 1 10 0 2 bound3 bound13
  norm_num only [Nat.max_def] at bound14
  have bound15 := Cryptopals.CurveArithmeticPowerModel.bit_size (level*((level+verification)+2)) size 4 2 bound9
  have bound16 := Cryptopals.CurveArithmeticPowerModel.add (1+((((1+1)*(level*((level+verification)+2)))+1)+field)) ((level*((level+verification)+2))).size size 11 4 2 2 bound14 bound15
  norm_num only [Nat.max_def] at bound16
  have bound17 := Cryptopals.CurveArithmeticPowerModel.add ((1+((((1+1)*(level*((level+verification)+2)))+1)+field))+((level*((level+verification)+2))).size) field size 15 1 2 1 bound16 bound12
  norm_num only [Nat.max_def] at bound17
  have bound18 := Cryptopals.CurveArithmeticPowerModel.add (((1+((((1+1)*(level*((level+verification)+2)))+1)+field))+((level*((level+verification)+2))).size)+field) field size 16 1 2 1 bound17 bound12
  norm_num only [Nat.max_def] at bound18
  have bound19 := Cryptopals.CurveArithmeticPowerModel.add ((((1+((((1+1)*(level*((level+verification)+2)))+1)+field))+((level*((level+verification)+2))).size)+field)+field) 1 size 17 1 2 0 bound18 bound3
  norm_num only [Nat.max_def] at bound19
  have bound20 := Cryptopals.CurveArithmeticPowerModel.add (((((1+((((1+1)*(level*((level+verification)+2)))+1)+field))+((level*((level+verification)+2))).size)+field)+field)+1) ((level*((level+verification)+2))).size size 18 4 2 2 bound19 bound15
  norm_num only [Nat.max_def] at bound20
  have bound21 := Cryptopals.CurveArithmeticPowerModel.multiply (2*24) ((((((1+((((1+1)*(level*((level+verification)+2)))+1)+field))+((level*((level+verification)+2))).size)+field)+field)+1)+((level*((level+verification)+2))).size) size 48 22 0 2 bound2 bound20
  norm_num only [Nat.max_def] at bound21
  have bound22 := Cryptopals.CurveArithmeticPowerModel.add ((2*24)*((((((1+((((1+1)*(level*((level+verification)+2)))+1)+field))+((level*((level+verification)+2))).size)+field)+field)+1)+((level*((level+verification)+2))).size)) (((((1+((((1+1)*(level*((level+verification)+2)))+1)+field))+((level*((level+verification)+2))).size)+field)+field)+1) size 1056 18 2 2 bound21 bound19
  norm_num only [Nat.max_def] at bound22
  exact bound22

theorem coefficient_buffer_budget_bound (precision : Nat) (size : Nat) (operand0 : precision ≤ size) :
    SEACoefficientBufferWork.budget precision ≤ 244*(size+1)^2 := by
  simp only [Cryptopals.SEACoefficientBufferWork.budget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 10
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 10 precision size 10 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 22
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (10*precision) 22 size 10 22 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound7 := Cryptopals.CurveArithmeticPowerModel.bit_size precision size 1 1 bound1
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (precision).size 2 size 1 2 1 0 bound7 bound6
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((precision).size+2) size 2 3 0 1 bound6 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add (2*((precision).size+2)) 1 size 6 1 1 0 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.power ((2*((precision).size+2))+1) size 7 1 2 bound11
  norm_num only [Nat.max_def] at bound12
  have bound13 := Cryptopals.CurveArithmeticPowerModel.multiply 4 (((2*((precision).size+2))+1)^2) size 4 49 0 2 bound5 bound12
  norm_num only [Nat.max_def] at bound13
  have bound14 := Cryptopals.CurveArithmeticPowerModel.add ((10*precision)+22) (4*(((2*((precision).size+2))+1)^2)) size 32 196 1 2 bound4 bound13
  norm_num only [Nat.max_def] at bound14
  have bound15 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 16
  have bound16 := Cryptopals.CurveArithmeticPowerModel.add (((10*precision)+22)+(4*(((2*((precision).size+2))+1)^2))) 16 size 228 16 2 0 bound14 bound15
  norm_num only [Nat.max_def] at bound16
  exact bound16

theorem coefficient_compare_unit_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEACoefficientCompareWork.unitBudget bits ≤ 13*(size+1)^2 := by
  simp only [Cryptopals.SEACoefficientCompareWork.unitBudget]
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

theorem eta_e4_unit_bound (precision : Nat) (size : Nat) (operand0 : precision ≤ size) :
    SEAEtaE4Work.unit precision ≤ 950625*(size+1)^8 := by
  simp only [Cryptopals.SEAEtaE4Work.unit, Cryptopals.SEAEtaE4Values.cap, Cryptopals.SEAEtaE4Work.bits, Cryptopals.SEAEtaE4Work.indexBits, Cryptopals.SEAEtaE4Work.scalarBits]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 240
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.power precision size 1 1 4 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 240 (precision^4) size 240 1 0 4 bound1 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (240*(precision^4)) 1 size 240 1 4 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.bit_size ((240*(precision^4))+1) size 241 4 bound6
  have bound8 := Cryptopals.CurveArithmeticPowerModel.bit_size 240 size 240 0 bound1
  have bound9 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound10 := Cryptopals.CurveArithmeticPowerModel.bit_size precision size 1 1 bound2
  have bound11 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (precision).size size 3 1 0 1 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (240).size (3*(precision).size) size 240 3 0 1 bound8 bound11
  norm_num only [Nat.max_def] at bound12
  have bound13 := Cryptopals.CurveArithmeticPowerModel.add (((240*(precision^4))+1)).size ((240).size+(3*(precision).size)) size 241 243 4 1 bound7 bound12
  norm_num only [Nat.max_def] at bound13
  have bound14 := Cryptopals.CurveArithmeticPowerModel.multiply 2 precision size 2 1 0 1 bound0 bound2
  norm_num only [Nat.max_def] at bound14
  have bound15 := Cryptopals.CurveArithmeticPowerModel.add (2*precision) 1 size 2 1 1 0 bound14 bound5
  norm_num only [Nat.max_def] at bound15
  have bound16 := Cryptopals.CurveArithmeticPowerModel.bit_size ((2*precision)+1) size 3 1 bound15
  have bound17 := Cryptopals.CurveArithmeticPowerModel.add ((((240*(precision^4))+1)).size+((240).size+(3*(precision).size))) (((2*precision)+1)).size size 484 3 4 1 bound13 bound16
  norm_num only [Nat.max_def] at bound17
  have bound18 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((((240*(precision^4))+1)).size+((240).size+(3*(precision).size)))+(((2*precision)+1)).size) size 2 487 0 4 bound0 bound17
  norm_num only [Nat.max_def] at bound18
  have bound19 := Cryptopals.CurveArithmeticPowerModel.add (2*(((((240*(precision^4))+1)).size+((240).size+(3*(precision).size)))+(((2*precision)+1)).size)) 1 size 974 1 4 0 bound18 bound5
  norm_num only [Nat.max_def] at bound19
  have bound20 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((((240*(precision^4))+1)).size+((240).size+(3*(precision).size)))+(((2*precision)+1)).size))+1) size 975 4 2 bound19
  norm_num only [Nat.max_def] at bound20
  exact bound20

theorem eta_euler_unit_bound (precision : Nat) (size : Nat) (operand0 : precision ≤ size) :
    SEAEtaEulerWork.unit precision ≤ 529*(size+1)^2 := by
  simp only [Cryptopals.SEAEtaEulerWork.unit, Cryptopals.SEAEtaEulerBounds.bits]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 10
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 10 precision size 10 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (10*precision) 1 size 10 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.bit_size ((10*precision)+1) size 11 1 bound5
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((10*precision)+1)).size size 2 11 0 1 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*(((10*precision)+1)).size) 1 size 22 1 1 0 bound7 bound4
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((10*precision)+1)).size)+1) size 23 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem eta_level_step_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAEtaLevelWork.stepBudget bits ≤ 145*(size+1)^2 := by
  simp only [Cryptopals.SEAEtaLevelWork.stepBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 5
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 4
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.multiply 4 bits size 4 1 0 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (4*bits) 1 size 4 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.power ((4*bits)+1) size 5 1 2 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 5 (((4*bits)+1)^2) size 5 25 0 2 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 20
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add (5*(((4*bits)+1)^2)) 20 size 125 20 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem eta_newton_sum_step_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAEtaNewtonSum.stepBudget bits ≤ 15*(size+1)^2 := by
  simp only [Cryptopals.SEAEtaNewtonSum.stepBudget]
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
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (((2*bits)+1)^2) 6 size 9 6 2 0 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem eta_newton_write_control_budget_bound (precision : Nat) (size : Nat) (operand0 : precision ≤ size) :
    SEAEtaNewtonWrite.controlBudget precision ≤ 83*(size+1)^2 := by
  simp only [Cryptopals.SEAEtaNewtonWrite.controlBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.bit_size precision size 1 1 bound2
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (precision).size 1 size 1 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((precision).size+1) size 2 2 0 1 bound1 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (2*((precision).size+1)) 1 size 4 1 1 0 bound6 bound4
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.power ((2*((precision).size+1))+1) size 5 1 2 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*((precision).size+1))+1)^2) size 3 25 0 2 bound0 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*((precision).size+1))+1)^2)) 8 size 75 8 2 0 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  exact bound11

theorem eta_newton_write_final_budget_bound (precision : Nat) (size : Nat) (operand0 : precision ≤ size) :
    SEAEtaNewtonWrite.finalBudget precision ≤ 26*(size+1)^2 := by
  simp only [Cryptopals.SEAEtaNewtonWrite.finalBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.bit_size precision size 1 1 bound1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (precision).size 1 size 1 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((precision).size+1) size 2 2 0 1 bound0 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((precision).size+1)) 1 size 4 1 1 0 bound5 bound3
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((precision).size+1))+1) size 5 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (((2*((precision).size+1))+1)^2) 1 size 25 1 2 0 bound7 bound3
  norm_num only [Nat.max_def] at bound8
  exact bound8

theorem eta_normalize_index_unit_bound (count : Nat) (size : Nat) (operand0 : count ≤ size) :
    SEAEtaNormalizeWork.indexUnit count ≤ 49*(size+1)^2 := by
  simp only [Cryptopals.SEAEtaNormalizeWork.indexUnit]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.bit_size count size 1 1 bound1
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add (count).size 2 size 1 2 1 0 bound2 bound0
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((count).size+2) size 2 3 0 1 bound0 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (2*((count).size+2)) 1 size 6 1 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.power ((2*((count).size+2))+1) size 7 1 2 bound6
  norm_num only [Nat.max_def] at bound7
  exact bound7

theorem eta_residual_scan_cell_budget_bound (bits : Nat) (size : Nat) (operand0 : bits ≤ size) :
    SEAEtaResidualScan.cellBudget bits ≤ 15*(size+1)^2 := by
  simp only [Cryptopals.SEAEtaResidualScan.cellBudget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := Cryptopals.CurveArithmeticPowerModel.multiply 2 bits size 2 1 0 1 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (2*bits) 1 size 2 1 1 0 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.power ((2*bits)+1) size 3 1 2 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (((2*bits)+1)^2) bits size 9 1 2 1 bound5 bound1
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 5
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add ((((2*bits)+1)^2)+bits) 5 size 10 5 2 0 bound6 bound7
  norm_num only [Nat.max_def] at bound8
  exact bound8

theorem eta_substitute_unit_bound (precision degree : Nat) (size : Nat) (operand0 : degree ≤ size) (operand1 : precision ≤ size) :
    SEAEtaSubstituteWork.unit precision degree ≤ 49*(size+1)^2 := by
  simp only [Cryptopals.SEAEtaSubstituteWork.unit, Cryptopals.SEAEtaSubstituteWork.bits]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add precision degree size 1 1 1 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound5 := Cryptopals.CurveArithmeticPowerModel.add (precision+degree) 1 size 2 1 1 0 bound3 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.bit_size ((precision+degree)+1) size 3 1 bound5
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((precision+degree)+1)).size size 2 3 0 1 bound0 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.add (2*(((precision+degree)+1)).size) 1 size 6 1 1 0 bound7 bound4
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((precision+degree)+1)).size)+1) size 7 1 2 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

theorem eta_trim_unit_bound_bound (bits indexBits : Nat) (size : Nat) (operand0 : bits ≤ size) (operand1 : indexBits ≤ size) :
    SEAEtaTrimWork.unitBound bits indexBits ≤ 81*(size+1)^2 := by
  simp only [Cryptopals.SEAEtaTrimWork.unitBound]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound1 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := Cryptopals.CurveArithmeticPowerModel.add bits indexBits size 1 1 1 1 bound1 bound2
  norm_num only [Nat.max_def] at bound3
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add (bits+indexBits) 2 size 2 2 1 0 bound3 bound0
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.multiply 2 ((bits+indexBits)+2) size 2 4 0 1 bound0 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (2*((bits+indexBits)+2)) 1 size 8 1 1 0 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.power ((2*((bits+indexBits)+2))+1) size 9 1 2 bound7
  norm_num only [Nat.max_def] at bound8
  exact bound8

theorem series_exact_division_budget_bound (inputBits divisorBits : Nat) (size : Nat) (operand0 : divisorBits ≤ size) (operand1 : inputBits ≤ size) :
    SEASeriesExactDivision.budget inputBits divisorBits ≤ 85*(size+1)^2 := by
  simp only [Cryptopals.SEASeriesExactDivision.budget]
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  have bound2 := operand1.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound3 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound4 := Cryptopals.CurveArithmeticPowerModel.add inputBits divisorBits size 1 1 1 1 bound2 bound3
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (inputBits+divisorBits) size 2 2 0 1 bound1 bound4
  norm_num only [Nat.max_def] at bound5
  have bound6 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound7 := Cryptopals.CurveArithmeticPowerModel.add (2*(inputBits+divisorBits)) 1 size 4 1 1 0 bound5 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.power ((2*(inputBits+divisorBits))+1) size 5 1 2 bound7
  norm_num only [Nat.max_def] at bound8
  have bound9 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (((2*(inputBits+divisorBits))+1)^2) size 3 25 0 2 bound0 bound8
  norm_num only [Nat.max_def] at bound9
  have bound10 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 10
  have bound11 := Cryptopals.CurveArithmeticPowerModel.add (3*(((2*(inputBits+divisorBits))+1)^2)) 10 size 75 10 2 0 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  exact bound11

theorem series_multiply_control_budget_bound (precision : Nat) (size : Nat) (operand0 : precision ≤ size) :
    SEASeriesMultiplyWork.controlBudget precision ≤ 40*(size+1)^2 := by
  simp only [Cryptopals.SEASeriesMultiplyWork.controlBudget]
  have bound0 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  have bound2 := Cryptopals.CurveArithmeticPowerModel.add precision 1 size 1 1 1 0 bound0 bound1
  norm_num only [Nat.max_def] at bound2
  have bound3 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 7
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 7 precision size 7 1 0 1 bound3 bound0
  norm_num only [Nat.max_def] at bound4
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 8
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (7*precision) 8 size 7 8 1 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  have bound7 := Cryptopals.CurveArithmeticPowerModel.multiply (precision+1) ((7*precision)+8) size 2 15 1 1 bound2 bound6
  norm_num only [Nat.max_def] at bound7
  have bound8 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 10
  have bound9 := Cryptopals.CurveArithmeticPowerModel.add ((precision+1)*((7*precision)+8)) 10 size 30 10 2 0 bound7 bound8
  norm_num only [Nat.max_def] at bound9
  exact bound9

end Cryptopals.CurveArithmeticGeneratorControls
