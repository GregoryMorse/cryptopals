import SchoofPsi13YRatioStage112
import SchoofPsi13YRatioStage113
import SchoofPsi13YRatioStage114
import SchoofPsi13YRatioStage115
import SchoofPsi13YRatioStage116
import SchoofPsi13YRatioStage117
import SchoofPsi13YRatioStage118
import SchoofPsi13YRatioStage119
import SchoofPsi13YRatioStage120
import SchoofPsi13YRatioStage121
import SchoofPsi13YRatioStage122
import SchoofPsi13YRatioStage123
import SchoofPsi13YRatioStage124
import SchoofPsi13YRatioStage125
import SchoofPsi13YRatioStage126
import SchoofPsi13YRatioStage127

namespace Cryptopals.SchoofPsi13YRatioBlock7
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi13FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi13YRatioStage112.value0 = base ^ 53198715048762357019841155) :
    denote Cryptopals.SchoofPsi13YRatioStage127.value1 =
      base ^ 217901936839730614353269371045 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi13YRatioStage113.value0 = Cryptopals.SchoofPsi13YRatioStage112.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi13YRatioStage113.value0 = base ^ 106397430097524714039682310 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi13YRatioStage112.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi13YRatioStage114.value0 = Cryptopals.SchoofPsi13YRatioStage113.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi13YRatioStage114.value0 = base ^ 212794860195049428079364620 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi13YRatioStage113.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi13YRatioStage115.value0 = Cryptopals.SchoofPsi13YRatioStage114.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi13YRatioStage115.value0 = base ^ 425589720390098856158729240 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi13YRatioStage114.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi13YRatioStage116.value0 = Cryptopals.SchoofPsi13YRatioStage115.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi13YRatioStage116.value0 = base ^ 851179440780197712317458480 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi13YRatioStage115.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi13YRatioStage117.value0 = Cryptopals.SchoofPsi13YRatioStage116.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi13YRatioStage117.value0 = base ^ 1702358881560395424634916960 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi13YRatioStage116.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi13YRatioStage118.value0 = Cryptopals.SchoofPsi13YRatioStage117.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi13YRatioStage118.value0 = base ^ 1702358881560395424634916961 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi13YRatioStage117.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi13YRatioStage119.value0 = Cryptopals.SchoofPsi13YRatioStage118.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi13YRatioStage119.value0 = base ^ 3404717763120790849269833922 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi13YRatioStage118.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi13YRatioStage120.value0 = Cryptopals.SchoofPsi13YRatioStage119.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi13YRatioStage120.value0 = base ^ 6809435526241581698539667844 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi13YRatioStage119.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi13YRatioStage121.value0 = Cryptopals.SchoofPsi13YRatioStage120.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi13YRatioStage121.value0 = base ^ 6809435526241581698539667845 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi13YRatioStage120.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi13YRatioStage122.value0 = Cryptopals.SchoofPsi13YRatioStage121.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi13YRatioStage122.value0 = base ^ 13618871052483163397079335690 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi13YRatioStage121.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi13YRatioStage123.value0 = Cryptopals.SchoofPsi13YRatioStage122.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi13YRatioStage123.value0 = base ^ 27237742104966326794158671380 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi13YRatioStage122.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi13YRatioStage124.value0 = Cryptopals.SchoofPsi13YRatioStage123.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi13YRatioStage124.value0 = base ^ 54475484209932653588317342760 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi13YRatioStage123.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi13YRatioStage125.value0 = Cryptopals.SchoofPsi13YRatioStage124.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi13YRatioStage125.value0 = base ^ 54475484209932653588317342761 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi13YRatioStage124.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi13YRatioStage126.value0 = Cryptopals.SchoofPsi13YRatioStage125.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi13YRatioStage126.value0 = base ^ 108950968419865307176634685522 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi13YRatioStage125.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi13YRatioStage127.value0 = Cryptopals.SchoofPsi13YRatioStage126.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi13YRatioStage127.value0 = base ^ 217901936839730614353269371044 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi13YRatioStage126.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi13YRatioStage127.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi13YRatioBlock7
