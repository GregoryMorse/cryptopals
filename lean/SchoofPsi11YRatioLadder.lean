import SchoofPsi11YRatioBlock0
import SchoofPsi11YRatioBlock1
import SchoofPsi11YRatioBlock2
import SchoofPsi11YRatioBlock3
import SchoofPsi11YRatioBlock4
import SchoofPsi11YRatioBlock5
import SchoofPsi11YRatioBlock6
import SchoofPsi11YRatioBlock7
import SchoofPsi11YRatioBlock8
import SchoofPsi11YRatioBlock9
import SchoofPsi11YRatioBlock10

namespace Cryptopals.SchoofPsi11YRatioLadder
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem yratio_ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base) :
    denote Cryptopals.SchoofPsi11YRatioStage175.value1 =
      base ^ 116985211557712572762160017415081008966 := by
  have h0 : denote Cryptopals.SchoofPsi11YRatioStage0.value0 = base ^ 1 := by
    simpa only [Cryptopals.SchoofPsi11YRatioStage0.value0, pow_one] using baseMeaning
  have boundary1 : Cryptopals.SchoofPsi11YRatioStage16.value0 = Cryptopals.SchoofPsi11YRatioStage15.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11YRatioStage16.value0 = base ^ 11265 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11YRatioBlock0.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11YRatioStage32.value0 = Cryptopals.SchoofPsi11YRatioStage31.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11YRatioStage32.value0 = base ^ 92285058 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11YRatioBlock1.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11YRatioStage48.value0 = Cryptopals.SchoofPsi11YRatioStage47.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11YRatioStage48.value0 = base ^ 94499901324 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11YRatioBlock2.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11YRatioStage64.value0 = Cryptopals.SchoofPsi11YRatioStage63.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11YRatioStage64.value0 = base ^ 387071595823816 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11YRatioBlock3.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11YRatioStage80.value0 = Cryptopals.SchoofPsi11YRatioStage79.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11YRatioStage80.value0 = base ^ 3170890512988707840 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11YRatioBlock4.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11YRatioStage96.value0 = Cryptopals.SchoofPsi11YRatioStage95.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11YRatioStage96.value0 = base ^ 12987967541201747319297 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11YRatioBlock5.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11YRatioStage112.value0 = Cryptopals.SchoofPsi11YRatioStage111.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11YRatioStage112.value0 = base ^ 53198715048762357019841155 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11YRatioBlock6.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11YRatioStage128.value0 = Cryptopals.SchoofPsi11YRatioStage127.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11YRatioStage128.value0 = base ^ 217901936839730614353269371045 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11YRatioBlock7.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11YRatioStage144.value0 = Cryptopals.SchoofPsi11YRatioStage143.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11YRatioStage144.value0 = base ^ 223131583323884149097747835951004 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11YRatioBlock8.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11YRatioStage160.value0 = Cryptopals.SchoofPsi11YRatioStage159.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11YRatioStage160.value0 = base ^ 114243370661828684338046892006915046 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11YRatioBlock9.ladder denote base mulMeaning baseMeaning h9
  exact Cryptopals.SchoofPsi11YRatioBlock10.ladder denote base mulMeaning baseMeaning h10
end Cryptopals.SchoofPsi11YRatioLadder
