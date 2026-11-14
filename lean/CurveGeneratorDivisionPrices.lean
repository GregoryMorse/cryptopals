import CurveGeneratorSeriesPrices
import SEASeriesDenominatorValidation

set_option autoImplicit false
set_option Elab.async false

/-! Complete integer/nonunit coefficient-division prices at original
field-width caps. Manual Euclidean entry, rejection, raw multiplication
and final reduction are included before any accepted-output bound. -/
namespace Cryptopals.CurveGeneratorDivisionPrices

open SEASeriesReductionWork SEASeriesPowerSchedule CurveGeneratorSeriesPrices

def modularPrice (field input divisor : Nat) : Nat :=
  SEASeriesModularWork.entryBudget divisor field+(2*(field+1)+1)^2+4+
    reductionPrice field field+(2*(input+field)+1)^2+reductionPrice field (input+field)+7

def divisionPrice (field input divisor : Nat) : Nat :=
  SEASeriesExactDivision.budget input divisor+2+modularPrice field input divisor+2

theorem euclidean_entry_mono (a b A B : Nat) (ha : a ≤ A) (hb : b ≤ B) :
    SEASeriesModularWork.entryBudget a b ≤ SEASeriesModularWork.entryBudget A B := by
  unfold SEASeriesModularWork.entryBudget SEASeriesEuclidStart.rawBudget EuclidInverseWork.budget EuclidInverseWork.roundBudget
  gcongr

theorem modular_bound (context : Context) (field input divisor p I D : Nat)
    (modulus : modulusBits context ≤ field) (mode : context.modulus = some p) (hi : input ≤ I) (hd : divisor ≤ D) :
    SEASeriesModularWork.budget context input divisor p ≤ modularPrice field I D := by
  have fieldBits : p.size ≤ field := by simpa only [modulusBits,mode,Option.map_some,Option.getD_some] using modulus
  have entry := euclidean_entry_mono divisor p.size D field hd fieldBits
  have coefficientReduction := reduction_bound context field p.size field modulus fieldBits
  have productReduction := reduction_bound context field (input+p.size) (I+field) modulus (by omega)
  have guard : (2*(p.size+1)+1)^2 ≤ (2*(field+1)+1)^2 := by gcongr
  have product : (2*(input+p.size)+1)^2 ≤ (2*(I+field)+1)^2 := by gcongr
  unfold SEASeriesModularWork.budget modularPrice
  omega

theorem division_bound (context : Context) (field input divisor I D : Nat)
    (modulus : modulusBits context ≤ field) (hi : input ≤ I) (hd : divisor ≤ D) :
    SEASeriesDivisionWork.budget context input divisor ≤ divisionPrice field I D := by
  have exactPrice : SEASeriesExactDivision.budget input divisor ≤ SEASeriesExactDivision.budget I D := by
    unfold SEASeriesExactDivision.budget
    gcongr
  cases mode : context.modulus with
  | none => simp only [SEASeriesDivisionWork.budget,mode]; unfold divisionPrice; omega
  | some p =>
      have price := modular_bound context field input divisor p I D modulus mode hi hd
      simp only [SEASeriesDivisionWork.budget,mode]
      unfold divisionPrice
      omega

def newtonPrice (field capacity input divisor : Nat) : Nat :=
  capacity*(input+1+divisionPrice field input divisor+capacity+(2*(capacity.size+1)+1)^2+6)+1+2*capacity+4

theorem newton_bound (context : Context) (field capacity input divisor C I D : Nat)
    (modulus : modulusBits context ≤ field) (hc : capacity ≤ C) (hi : input ≤ I) (hd : divisor ≤ D) :
    SEAEtaNewtonDivision.budget context capacity input divisor ≤ newtonPrice field C I D := by
  have division := division_bound context field input divisor I D modulus hi hd
  have capacityBits := Nat.size_le_size hc
  have cell : SEAEtaNewtonDivision.cellBudget context capacity input divisor ≤
      I+1+divisionPrice field I D+C+(2*(C.size+1)+1)^2+6 := by
    unfold SEAEtaNewtonDivision.cellBudget
    gcongr
  have cells := Nat.mul_le_mul hc cell
  unfold SEAEtaNewtonDivision.budget newtonPrice
  omega

def denominatorPrice (field count divisor : Nat) : Nat := count*(divisionPrice field 0 divisor+4)+1

theorem denominator_bound (context : Context) (field count divisor C D : Nat)
    (modulus : modulusBits context ≤ field) (hc : count ≤ C) (hd : divisor ≤ D) :
    SEASeriesDenominatorValidation.budget context count divisor ≤ denominatorPrice field C D := by
  have division := division_bound context field 0 divisor 0 D modulus (Nat.le_refl _) hd
  unfold SEASeriesDenominatorValidation.budget denominatorPrice
  gcongr

end Cryptopals.CurveGeneratorDivisionPrices
