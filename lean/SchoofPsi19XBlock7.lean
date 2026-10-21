import SchoofPsi19XStage112
import SchoofPsi19XStage113
import SchoofPsi19XStage114
import SchoofPsi19XStage115
import SchoofPsi19XStage116
import SchoofPsi19XStage117
import SchoofPsi19XStage118
import SchoofPsi19XStage119
import SchoofPsi19XStage120
import SchoofPsi19XStage121
import SchoofPsi19XStage122
import SchoofPsi19XStage123
import SchoofPsi19XStage124
import SchoofPsi19XStage125
import SchoofPsi19XStage126
import SchoofPsi19XStage127

namespace Cryptopals.SchoofPsi19XBlock7
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi19FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi19XStage112.value0 = base ^ 53198715048762357019841155) :
    denote Cryptopals.SchoofPsi19XStage127.value1 =
      base ^ 217901936839730614353269371045 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi19XStage113.value0 = Cryptopals.SchoofPsi19XStage112.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi19XStage113.value0 = base ^ 106397430097524714039682310 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi19XStage112.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi19XStage114.value0 = Cryptopals.SchoofPsi19XStage113.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi19XStage114.value0 = base ^ 212794860195049428079364620 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi19XStage113.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi19XStage115.value0 = Cryptopals.SchoofPsi19XStage114.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi19XStage115.value0 = base ^ 425589720390098856158729240 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi19XStage114.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi19XStage116.value0 = Cryptopals.SchoofPsi19XStage115.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi19XStage116.value0 = base ^ 851179440780197712317458480 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi19XStage115.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi19XStage117.value0 = Cryptopals.SchoofPsi19XStage116.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi19XStage117.value0 = base ^ 1702358881560395424634916960 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi19XStage116.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi19XStage118.value0 = Cryptopals.SchoofPsi19XStage117.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi19XStage118.value0 = base ^ 1702358881560395424634916961 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi19XStage117.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi19XStage119.value0 = Cryptopals.SchoofPsi19XStage118.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi19XStage119.value0 = base ^ 3404717763120790849269833922 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi19XStage118.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi19XStage120.value0 = Cryptopals.SchoofPsi19XStage119.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi19XStage120.value0 = base ^ 6809435526241581698539667844 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi19XStage119.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi19XStage121.value0 = Cryptopals.SchoofPsi19XStage120.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi19XStage121.value0 = base ^ 6809435526241581698539667845 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi19XStage120.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi19XStage122.value0 = Cryptopals.SchoofPsi19XStage121.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi19XStage122.value0 = base ^ 13618871052483163397079335690 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi19XStage121.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi19XStage123.value0 = Cryptopals.SchoofPsi19XStage122.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi19XStage123.value0 = base ^ 27237742104966326794158671380 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi19XStage122.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi19XStage124.value0 = Cryptopals.SchoofPsi19XStage123.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi19XStage124.value0 = base ^ 54475484209932653588317342760 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi19XStage123.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi19XStage125.value0 = Cryptopals.SchoofPsi19XStage124.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi19XStage125.value0 = base ^ 54475484209932653588317342761 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi19XStage124.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi19XStage126.value0 = Cryptopals.SchoofPsi19XStage125.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi19XStage126.value0 = base ^ 108950968419865307176634685522 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi19XStage125.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi19XStage127.value0 = Cryptopals.SchoofPsi19XStage126.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi19XStage127.value0 = base ^ 217901936839730614353269371044 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi19XStage126.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi19XStage127.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi19XBlock7
