import CurveArithmeticPowerModel
import SEAEtaE4Work

set_option diagnostics true
set_option Elab.async false

elab "checkpoint " label:str : tactic => Lean.logInfo label.getString

namespace Cryptopals.ArithmeticE4Probe
open CurveArithmeticPowerModel

theorem eta_e4_unit_bound (precision : Nat) (size : Nat) (operand0 : precision ≤ size) :
    SEAEtaE4Work.unit precision ≤ 950625*(size+1)^8 := by
  checkpoint "simp only [Cryptopals.SEAEtaE4Work.unit, Cryptopal"
  simp only [Cryptopals.SEAEtaE4Work.unit, Cryptopals.SEAEtaE4Values.cap, Cryptopals.SEAEtaE4Work.bits, Cryptopals.SEAEtaE4Work.indexBits, Cryptopals.SEAEtaE4Work.scalarBits]
  checkpoint "have bound0"
  have bound0 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 2
  norm_num only [Nat.max_def] at bound0
  checkpoint "have bound1"
  have bound1 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 240
  norm_num only [Nat.max_def] at bound1
  checkpoint "have bound2"
  have bound2 := operand0.trans (Cryptopals.CurveArithmeticPowerModel.size_bound size)
  norm_num only [Nat.max_def] at bound2
  checkpoint "have bound3"
  have bound3 := Cryptopals.CurveArithmeticPowerModel.power precision size 1 1 4 bound2
  norm_num only [Nat.max_def] at bound3
  checkpoint "have bound4"
  have bound4 := Cryptopals.CurveArithmeticPowerModel.multiply 240 (precision^4) size 240 1 0 4 bound1 bound3
  norm_num only [Nat.max_def] at bound4
  checkpoint "have bound5"
  have bound5 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 1
  norm_num only [Nat.max_def] at bound5
  checkpoint "have bound6"
  have bound6 := Cryptopals.CurveArithmeticPowerModel.add (240*(precision^4)) 1 size 240 1 4 0 bound4 bound5
  norm_num only [Nat.max_def] at bound6
  checkpoint "have bound7"
  have bound7 := Cryptopals.CurveArithmeticPowerModel.bit_size ((240*(precision^4))+1) size 241 4 bound6
  norm_num only [Nat.max_def] at bound7
  checkpoint "have bound8"
  have bound8 := Cryptopals.CurveArithmeticPowerModel.bit_size 240 size 240 0 bound1
  norm_num only [Nat.max_def] at bound8
  checkpoint "have bound9"
  have bound9 := Cryptopals.CurveArithmeticPowerModel.constant_bound size 3
  norm_num only [Nat.max_def] at bound9
  checkpoint "have bound10"
  have bound10 := Cryptopals.CurveArithmeticPowerModel.bit_size precision size 1 1 bound2
  norm_num only [Nat.max_def] at bound10
  checkpoint "have bound11"
  have bound11 := Cryptopals.CurveArithmeticPowerModel.multiply 3 (precision).size size 3 1 0 1 bound9 bound10
  norm_num only [Nat.max_def] at bound11
  checkpoint "have bound12"
  have bound12 := Cryptopals.CurveArithmeticPowerModel.add (240).size (3*(precision).size) size 240 3 0 1 bound8 bound11
  norm_num only [Nat.max_def] at bound12
  checkpoint "have bound13"
  have bound13 := Cryptopals.CurveArithmeticPowerModel.add (((240*(precision^4))+1)).size ((240).size+(3*(precision).size)) size 241 243 4 1 bound7 bound12
  norm_num only [Nat.max_def] at bound13
  checkpoint "have bound14"
  have bound14 := Cryptopals.CurveArithmeticPowerModel.multiply 2 precision size 2 1 0 1 bound0 bound2
  norm_num only [Nat.max_def] at bound14
  checkpoint "have bound15"
  have bound15 := Cryptopals.CurveArithmeticPowerModel.add (2*precision) 1 size 2 1 1 0 bound14 bound5
  norm_num only [Nat.max_def] at bound15
  checkpoint "have bound16"
  have bound16 := Cryptopals.CurveArithmeticPowerModel.bit_size ((2*precision)+1) size 3 1 bound15
  norm_num only [Nat.max_def] at bound16
  checkpoint "have bound17"
  have bound17 := Cryptopals.CurveArithmeticPowerModel.add ((((240*(precision^4))+1)).size+((240).size+(3*(precision).size))) (((2*precision)+1)).size size 484 3 4 1 bound13 bound16
  norm_num only [Nat.max_def] at bound17
  checkpoint "have bound18"
  have bound18 := Cryptopals.CurveArithmeticPowerModel.multiply 2 (((((240*(precision^4))+1)).size+((240).size+(3*(precision).size)))+(((2*precision)+1)).size) size 2 487 0 4 bound0 bound17
  norm_num only [Nat.max_def] at bound18
  checkpoint "have bound19"
  have bound19 := Cryptopals.CurveArithmeticPowerModel.add (2*(((((240*(precision^4))+1)).size+((240).size+(3*(precision).size)))+(((2*precision)+1)).size)) 1 size 974 1 4 0 bound18 bound5
  norm_num only [Nat.max_def] at bound19
  checkpoint "have bound20"
  have bound20 := Cryptopals.CurveArithmeticPowerModel.power ((2*(((((240*(precision^4))+1)).size+((240).size+(3*(precision).size)))+(((2*precision)+1)).size))+1) size 975 4 2 bound19
  norm_num only [Nat.max_def] at bound20
  checkpoint "exact bound20"
  exact bound20

end Cryptopals.ArithmeticE4Probe
