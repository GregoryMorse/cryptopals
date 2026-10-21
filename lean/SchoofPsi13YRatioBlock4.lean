import SchoofPsi13YRatioStage64
import SchoofPsi13YRatioStage65
import SchoofPsi13YRatioStage66
import SchoofPsi13YRatioStage67
import SchoofPsi13YRatioStage68
import SchoofPsi13YRatioStage69
import SchoofPsi13YRatioStage70
import SchoofPsi13YRatioStage71
import SchoofPsi13YRatioStage72
import SchoofPsi13YRatioStage73
import SchoofPsi13YRatioStage74
import SchoofPsi13YRatioStage75
import SchoofPsi13YRatioStage76
import SchoofPsi13YRatioStage77
import SchoofPsi13YRatioStage78
import SchoofPsi13YRatioStage79

namespace Cryptopals.SchoofPsi13YRatioBlock4
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi13FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi13YRatioStage64.value0 = base ^ 387071595823816) :
    denote Cryptopals.SchoofPsi13YRatioStage79.value1 =
      base ^ 3170890512988707840 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi13YRatioStage65.value0 = Cryptopals.SchoofPsi13YRatioStage64.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi13YRatioStage65.value0 = base ^ 774143191647632 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi13YRatioStage64.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi13YRatioStage66.value0 = Cryptopals.SchoofPsi13YRatioStage65.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi13YRatioStage66.value0 = base ^ 774143191647633 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi13YRatioStage65.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi13YRatioStage67.value0 = Cryptopals.SchoofPsi13YRatioStage66.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi13YRatioStage67.value0 = base ^ 1548286383295266 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi13YRatioStage66.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi13YRatioStage68.value0 = Cryptopals.SchoofPsi13YRatioStage67.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi13YRatioStage68.value0 = base ^ 1548286383295267 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi13YRatioStage67.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi13YRatioStage69.value0 = Cryptopals.SchoofPsi13YRatioStage68.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi13YRatioStage69.value0 = base ^ 3096572766590534 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi13YRatioStage68.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi13YRatioStage70.value0 = Cryptopals.SchoofPsi13YRatioStage69.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi13YRatioStage70.value0 = base ^ 3096572766590535 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi13YRatioStage69.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi13YRatioStage71.value0 = Cryptopals.SchoofPsi13YRatioStage70.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi13YRatioStage71.value0 = base ^ 6193145533181070 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi13YRatioStage70.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi13YRatioStage72.value0 = Cryptopals.SchoofPsi13YRatioStage71.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi13YRatioStage72.value0 = base ^ 12386291066362140 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi13YRatioStage71.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi13YRatioStage73.value0 = Cryptopals.SchoofPsi13YRatioStage72.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi13YRatioStage73.value0 = base ^ 24772582132724280 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi13YRatioStage72.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi13YRatioStage74.value0 = Cryptopals.SchoofPsi13YRatioStage73.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi13YRatioStage74.value0 = base ^ 49545164265448560 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi13YRatioStage73.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi13YRatioStage75.value0 = Cryptopals.SchoofPsi13YRatioStage74.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi13YRatioStage75.value0 = base ^ 99090328530897120 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi13YRatioStage74.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi13YRatioStage76.value0 = Cryptopals.SchoofPsi13YRatioStage75.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi13YRatioStage76.value0 = base ^ 198180657061794240 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi13YRatioStage75.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi13YRatioStage77.value0 = Cryptopals.SchoofPsi13YRatioStage76.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi13YRatioStage77.value0 = base ^ 396361314123588480 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi13YRatioStage76.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi13YRatioStage78.value0 = Cryptopals.SchoofPsi13YRatioStage77.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi13YRatioStage78.value0 = base ^ 792722628247176960 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi13YRatioStage77.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi13YRatioStage79.value0 = Cryptopals.SchoofPsi13YRatioStage78.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi13YRatioStage79.value0 = base ^ 1585445256494353920 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi13YRatioStage78.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi13YRatioStage79.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi13YRatioBlock4
