import SchoofPsi11YRatioStage64
import SchoofPsi11YRatioStage65
import SchoofPsi11YRatioStage66
import SchoofPsi11YRatioStage67
import SchoofPsi11YRatioStage68
import SchoofPsi11YRatioStage69
import SchoofPsi11YRatioStage70
import SchoofPsi11YRatioStage71
import SchoofPsi11YRatioStage72
import SchoofPsi11YRatioStage73
import SchoofPsi11YRatioStage74
import SchoofPsi11YRatioStage75
import SchoofPsi11YRatioStage76
import SchoofPsi11YRatioStage77
import SchoofPsi11YRatioStage78
import SchoofPsi11YRatioStage79

namespace Cryptopals.SchoofPsi11YRatioBlock4
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi11YRatioStage64.value0 = base ^ 387071595823816) :
    denote Cryptopals.SchoofPsi11YRatioStage79.value1 =
      base ^ 3170890512988707840 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi11YRatioStage65.value0 = Cryptopals.SchoofPsi11YRatioStage64.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11YRatioStage65.value0 = base ^ 774143191647632 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11YRatioStage64.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11YRatioStage66.value0 = Cryptopals.SchoofPsi11YRatioStage65.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11YRatioStage66.value0 = base ^ 774143191647633 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11YRatioStage65.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11YRatioStage67.value0 = Cryptopals.SchoofPsi11YRatioStage66.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11YRatioStage67.value0 = base ^ 1548286383295266 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11YRatioStage66.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11YRatioStage68.value0 = Cryptopals.SchoofPsi11YRatioStage67.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11YRatioStage68.value0 = base ^ 1548286383295267 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11YRatioStage67.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11YRatioStage69.value0 = Cryptopals.SchoofPsi11YRatioStage68.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11YRatioStage69.value0 = base ^ 3096572766590534 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11YRatioStage68.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11YRatioStage70.value0 = Cryptopals.SchoofPsi11YRatioStage69.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11YRatioStage70.value0 = base ^ 3096572766590535 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11YRatioStage69.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11YRatioStage71.value0 = Cryptopals.SchoofPsi11YRatioStage70.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11YRatioStage71.value0 = base ^ 6193145533181070 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11YRatioStage70.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11YRatioStage72.value0 = Cryptopals.SchoofPsi11YRatioStage71.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11YRatioStage72.value0 = base ^ 12386291066362140 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11YRatioStage71.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11YRatioStage73.value0 = Cryptopals.SchoofPsi11YRatioStage72.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11YRatioStage73.value0 = base ^ 24772582132724280 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11YRatioStage72.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11YRatioStage74.value0 = Cryptopals.SchoofPsi11YRatioStage73.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11YRatioStage74.value0 = base ^ 49545164265448560 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11YRatioStage73.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi11YRatioStage75.value0 = Cryptopals.SchoofPsi11YRatioStage74.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi11YRatioStage75.value0 = base ^ 99090328530897120 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi11YRatioStage74.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi11YRatioStage76.value0 = Cryptopals.SchoofPsi11YRatioStage75.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi11YRatioStage76.value0 = base ^ 198180657061794240 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi11YRatioStage75.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi11YRatioStage77.value0 = Cryptopals.SchoofPsi11YRatioStage76.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi11YRatioStage77.value0 = base ^ 396361314123588480 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi11YRatioStage76.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi11YRatioStage78.value0 = Cryptopals.SchoofPsi11YRatioStage77.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi11YRatioStage78.value0 = base ^ 792722628247176960 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi11YRatioStage77.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi11YRatioStage79.value0 = Cryptopals.SchoofPsi11YRatioStage78.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi11YRatioStage79.value0 = base ^ 1585445256494353920 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi11YRatioStage78.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi11YRatioStage79.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi11YRatioBlock4
