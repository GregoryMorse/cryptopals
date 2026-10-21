import SchoofPsi19XBlock0
import SchoofPsi19XBlock1
import SchoofPsi19XBlock2
import SchoofPsi19XBlock3
import SchoofPsi19XBlock4
import SchoofPsi19XBlock5
import SchoofPsi19XBlock6
import SchoofPsi19XBlock7
import SchoofPsi19XBlock8
import SchoofPsi19XBlock9
import SchoofPsi19XBlock10
import SchoofPsi19XBlock11

namespace Cryptopals.SchoofPsi19XLadder
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem x_ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi19FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base) :
    denote Cryptopals.SchoofPsi19XStage177.value1 =
      base ^ 233970423115425145524320034830162017933 := by
  have h0 : denote Cryptopals.SchoofPsi19XStage0.value0 = base ^ 1 := by
    simpa only [Cryptopals.SchoofPsi19XStage0.value0, pow_one] using baseMeaning
  have boundary1 : Cryptopals.SchoofPsi19XStage16.value0 = Cryptopals.SchoofPsi19XStage15.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi19XStage16.value0 = base ^ 11265 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi19XBlock0.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi19XStage32.value0 = Cryptopals.SchoofPsi19XStage31.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi19XStage32.value0 = base ^ 92285058 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi19XBlock1.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi19XStage48.value0 = Cryptopals.SchoofPsi19XStage47.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi19XStage48.value0 = base ^ 94499901324 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi19XBlock2.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi19XStage64.value0 = Cryptopals.SchoofPsi19XStage63.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi19XStage64.value0 = base ^ 387071595823816 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi19XBlock3.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi19XStage80.value0 = Cryptopals.SchoofPsi19XStage79.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi19XStage80.value0 = base ^ 3170890512988707840 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi19XBlock4.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi19XStage96.value0 = Cryptopals.SchoofPsi19XStage95.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi19XStage96.value0 = base ^ 12987967541201747319297 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi19XBlock5.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi19XStage112.value0 = Cryptopals.SchoofPsi19XStage111.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi19XStage112.value0 = base ^ 53198715048762357019841155 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi19XBlock6.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi19XStage128.value0 = Cryptopals.SchoofPsi19XStage127.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi19XStage128.value0 = base ^ 217901936839730614353269371045 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi19XBlock7.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi19XStage144.value0 = Cryptopals.SchoofPsi19XStage143.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi19XStage144.value0 = base ^ 223131583323884149097747835951004 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi19XBlock8.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi19XStage160.value0 = Cryptopals.SchoofPsi19XStage159.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi19XStage160.value0 = base ^ 114243370661828684338046892006915046 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi19XBlock9.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi19XStage176.value0 = Cryptopals.SchoofPsi19XStage175.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi19XStage176.value0 = base ^ 116985211557712572762160017415081008966 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi19XBlock10.ladder denote base mulMeaning baseMeaning h10
  exact Cryptopals.SchoofPsi19XBlock11.ladder denote base mulMeaning baseMeaning h11
end Cryptopals.SchoofPsi19XLadder
