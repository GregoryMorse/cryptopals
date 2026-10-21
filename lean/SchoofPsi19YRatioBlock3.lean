import SchoofPsi19YRatioStage48
import SchoofPsi19YRatioStage49
import SchoofPsi19YRatioStage50
import SchoofPsi19YRatioStage51
import SchoofPsi19YRatioStage52
import SchoofPsi19YRatioStage53
import SchoofPsi19YRatioStage54
import SchoofPsi19YRatioStage55
import SchoofPsi19YRatioStage56
import SchoofPsi19YRatioStage57
import SchoofPsi19YRatioStage58
import SchoofPsi19YRatioStage59
import SchoofPsi19YRatioStage60
import SchoofPsi19YRatioStage61
import SchoofPsi19YRatioStage62
import SchoofPsi19YRatioStage63

namespace Cryptopals.SchoofPsi19YRatioBlock3
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi19FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi19YRatioStage48.value0 = base ^ 94499901324) :
    denote Cryptopals.SchoofPsi19YRatioStage63.value1 =
      base ^ 387071595823816 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi19YRatioStage49.value0 = Cryptopals.SchoofPsi19YRatioStage48.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi19YRatioStage49.value0 = base ^ 188999802648 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi19YRatioStage48.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi19YRatioStage50.value0 = Cryptopals.SchoofPsi19YRatioStage49.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi19YRatioStage50.value0 = base ^ 377999605296 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi19YRatioStage49.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi19YRatioStage51.value0 = Cryptopals.SchoofPsi19YRatioStage50.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi19YRatioStage51.value0 = base ^ 755999210592 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi19YRatioStage50.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi19YRatioStage52.value0 = Cryptopals.SchoofPsi19YRatioStage51.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi19YRatioStage52.value0 = base ^ 755999210593 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi19YRatioStage51.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi19YRatioStage53.value0 = Cryptopals.SchoofPsi19YRatioStage52.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi19YRatioStage53.value0 = base ^ 1511998421186 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi19YRatioStage52.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi19YRatioStage54.value0 = Cryptopals.SchoofPsi19YRatioStage53.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi19YRatioStage54.value0 = base ^ 3023996842372 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi19YRatioStage53.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi19YRatioStage55.value0 = Cryptopals.SchoofPsi19YRatioStage54.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi19YRatioStage55.value0 = base ^ 3023996842373 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi19YRatioStage54.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi19YRatioStage56.value0 = Cryptopals.SchoofPsi19YRatioStage55.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi19YRatioStage56.value0 = base ^ 6047993684746 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi19YRatioStage55.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi19YRatioStage57.value0 = Cryptopals.SchoofPsi19YRatioStage56.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi19YRatioStage57.value0 = base ^ 6047993684747 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi19YRatioStage56.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi19YRatioStage58.value0 = Cryptopals.SchoofPsi19YRatioStage57.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi19YRatioStage58.value0 = base ^ 12095987369494 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi19YRatioStage57.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi19YRatioStage59.value0 = Cryptopals.SchoofPsi19YRatioStage58.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi19YRatioStage59.value0 = base ^ 24191974738988 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi19YRatioStage58.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi19YRatioStage60.value0 = Cryptopals.SchoofPsi19YRatioStage59.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi19YRatioStage60.value0 = base ^ 48383949477976 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi19YRatioStage59.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi19YRatioStage61.value0 = Cryptopals.SchoofPsi19YRatioStage60.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi19YRatioStage61.value0 = base ^ 48383949477977 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi19YRatioStage60.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi19YRatioStage62.value0 = Cryptopals.SchoofPsi19YRatioStage61.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi19YRatioStage62.value0 = base ^ 96767898955954 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi19YRatioStage61.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi19YRatioStage63.value0 = Cryptopals.SchoofPsi19YRatioStage62.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi19YRatioStage63.value0 = base ^ 193535797911908 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi19YRatioStage62.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi19YRatioStage63.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi19YRatioBlock3
