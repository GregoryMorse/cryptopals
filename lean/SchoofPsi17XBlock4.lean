import SchoofPsi17XStage64
import SchoofPsi17XStage65
import SchoofPsi17XStage66
import SchoofPsi17XStage67
import SchoofPsi17XStage68
import SchoofPsi17XStage69
import SchoofPsi17XStage70
import SchoofPsi17XStage71
import SchoofPsi17XStage72
import SchoofPsi17XStage73
import SchoofPsi17XStage74
import SchoofPsi17XStage75
import SchoofPsi17XStage76
import SchoofPsi17XStage77
import SchoofPsi17XStage78
import SchoofPsi17XStage79

namespace Cryptopals.SchoofPsi17XBlock4
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi17XStage64.value0 = base ^ 387071595823816) :
    denote Cryptopals.SchoofPsi17XStage79.value1 =
      base ^ 3170890512988707840 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi17XStage65.value0 = Cryptopals.SchoofPsi17XStage64.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi17XStage65.value0 = base ^ 774143191647632 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi17XStage64.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi17XStage66.value0 = Cryptopals.SchoofPsi17XStage65.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi17XStage66.value0 = base ^ 774143191647633 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi17XStage65.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi17XStage67.value0 = Cryptopals.SchoofPsi17XStage66.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi17XStage67.value0 = base ^ 1548286383295266 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi17XStage66.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi17XStage68.value0 = Cryptopals.SchoofPsi17XStage67.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi17XStage68.value0 = base ^ 1548286383295267 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi17XStage67.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi17XStage69.value0 = Cryptopals.SchoofPsi17XStage68.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi17XStage69.value0 = base ^ 3096572766590534 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi17XStage68.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi17XStage70.value0 = Cryptopals.SchoofPsi17XStage69.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi17XStage70.value0 = base ^ 3096572766590535 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi17XStage69.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi17XStage71.value0 = Cryptopals.SchoofPsi17XStage70.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi17XStage71.value0 = base ^ 6193145533181070 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi17XStage70.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi17XStage72.value0 = Cryptopals.SchoofPsi17XStage71.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi17XStage72.value0 = base ^ 12386291066362140 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi17XStage71.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi17XStage73.value0 = Cryptopals.SchoofPsi17XStage72.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi17XStage73.value0 = base ^ 24772582132724280 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi17XStage72.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi17XStage74.value0 = Cryptopals.SchoofPsi17XStage73.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi17XStage74.value0 = base ^ 49545164265448560 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi17XStage73.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi17XStage75.value0 = Cryptopals.SchoofPsi17XStage74.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi17XStage75.value0 = base ^ 99090328530897120 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi17XStage74.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi17XStage76.value0 = Cryptopals.SchoofPsi17XStage75.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi17XStage76.value0 = base ^ 198180657061794240 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi17XStage75.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi17XStage77.value0 = Cryptopals.SchoofPsi17XStage76.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi17XStage77.value0 = base ^ 396361314123588480 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi17XStage76.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi17XStage78.value0 = Cryptopals.SchoofPsi17XStage77.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi17XStage78.value0 = base ^ 792722628247176960 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi17XStage77.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi17XStage79.value0 = Cryptopals.SchoofPsi17XStage78.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi17XStage79.value0 = base ^ 1585445256494353920 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi17XStage78.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi17XStage79.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi17XBlock4
