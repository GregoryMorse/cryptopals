import SchoofPsi17XBlock0
import SchoofPsi17XBlock1
import SchoofPsi17XBlock2
import SchoofPsi17XBlock3
import SchoofPsi17XBlock4
import SchoofPsi17XBlock5
import SchoofPsi17XBlock6
import SchoofPsi17XBlock7
import SchoofPsi17XBlock8
import SchoofPsi17XBlock9
import SchoofPsi17XBlock10
import SchoofPsi17XBlock11

namespace Cryptopals.SchoofPsi17XLadder
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem x_ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base) :
    denote Cryptopals.SchoofPsi17XStage177.value1 =
      base ^ 233970423115425145524320034830162017933 := by
  have h0 : denote Cryptopals.SchoofPsi17XStage0.value0 = base ^ 1 := by
    simpa only [Cryptopals.SchoofPsi17XStage0.value0, pow_one] using baseMeaning
  have boundary1 : Cryptopals.SchoofPsi17XStage16.value0 = Cryptopals.SchoofPsi17XStage15.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi17XStage16.value0 = base ^ 11265 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi17XBlock0.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi17XStage32.value0 = Cryptopals.SchoofPsi17XStage31.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi17XStage32.value0 = base ^ 92285058 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi17XBlock1.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi17XStage48.value0 = Cryptopals.SchoofPsi17XStage47.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi17XStage48.value0 = base ^ 94499901324 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi17XBlock2.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi17XStage64.value0 = Cryptopals.SchoofPsi17XStage63.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi17XStage64.value0 = base ^ 387071595823816 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi17XBlock3.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi17XStage80.value0 = Cryptopals.SchoofPsi17XStage79.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi17XStage80.value0 = base ^ 3170890512988707840 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi17XBlock4.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi17XStage96.value0 = Cryptopals.SchoofPsi17XStage95.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi17XStage96.value0 = base ^ 12987967541201747319297 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi17XBlock5.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi17XStage112.value0 = Cryptopals.SchoofPsi17XStage111.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi17XStage112.value0 = base ^ 53198715048762357019841155 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi17XBlock6.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi17XStage128.value0 = Cryptopals.SchoofPsi17XStage127.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi17XStage128.value0 = base ^ 217901936839730614353269371045 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi17XBlock7.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi17XStage144.value0 = Cryptopals.SchoofPsi17XStage143.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi17XStage144.value0 = base ^ 223131583323884149097747835951004 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi17XBlock8.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi17XStage160.value0 = Cryptopals.SchoofPsi17XStage159.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi17XStage160.value0 = base ^ 114243370661828684338046892006915046 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi17XBlock9.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi17XStage176.value0 = Cryptopals.SchoofPsi17XStage175.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi17XStage176.value0 = base ^ 116985211557712572762160017415081008966 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi17XBlock10.ladder denote base mulMeaning baseMeaning h10
  exact Cryptopals.SchoofPsi17XBlock11.ladder denote base mulMeaning baseMeaning h11
end Cryptopals.SchoofPsi17XLadder
