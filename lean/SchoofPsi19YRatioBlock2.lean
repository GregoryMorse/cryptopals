import SchoofPsi19YRatioStage32
import SchoofPsi19YRatioStage33
import SchoofPsi19YRatioStage34
import SchoofPsi19YRatioStage35
import SchoofPsi19YRatioStage36
import SchoofPsi19YRatioStage37
import SchoofPsi19YRatioStage38
import SchoofPsi19YRatioStage39
import SchoofPsi19YRatioStage40
import SchoofPsi19YRatioStage41
import SchoofPsi19YRatioStage42
import SchoofPsi19YRatioStage43
import SchoofPsi19YRatioStage44
import SchoofPsi19YRatioStage45
import SchoofPsi19YRatioStage46
import SchoofPsi19YRatioStage47

namespace Cryptopals.SchoofPsi19YRatioBlock2
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi19FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi19YRatioStage32.value0 = base ^ 92285058) :
    denote Cryptopals.SchoofPsi19YRatioStage47.value1 =
      base ^ 94499901324 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi19YRatioStage33.value0 = Cryptopals.SchoofPsi19YRatioStage32.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi19YRatioStage33.value0 = base ^ 92285059 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi19YRatioStage32.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi19YRatioStage34.value0 = Cryptopals.SchoofPsi19YRatioStage33.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi19YRatioStage34.value0 = base ^ 184570118 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi19YRatioStage33.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi19YRatioStage35.value0 = Cryptopals.SchoofPsi19YRatioStage34.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi19YRatioStage35.value0 = base ^ 184570119 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi19YRatioStage34.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi19YRatioStage36.value0 = Cryptopals.SchoofPsi19YRatioStage35.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi19YRatioStage36.value0 = base ^ 369140238 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi19YRatioStage35.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi19YRatioStage37.value0 = Cryptopals.SchoofPsi19YRatioStage36.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi19YRatioStage37.value0 = base ^ 369140239 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi19YRatioStage36.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi19YRatioStage38.value0 = Cryptopals.SchoofPsi19YRatioStage37.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi19YRatioStage38.value0 = base ^ 738280478 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi19YRatioStage37.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi19YRatioStage39.value0 = Cryptopals.SchoofPsi19YRatioStage38.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi19YRatioStage39.value0 = base ^ 738280479 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi19YRatioStage38.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi19YRatioStage40.value0 = Cryptopals.SchoofPsi19YRatioStage39.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi19YRatioStage40.value0 = base ^ 1476560958 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi19YRatioStage39.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi19YRatioStage41.value0 = Cryptopals.SchoofPsi19YRatioStage40.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi19YRatioStage41.value0 = base ^ 2953121916 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi19YRatioStage40.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi19YRatioStage42.value0 = Cryptopals.SchoofPsi19YRatioStage41.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi19YRatioStage42.value0 = base ^ 5906243832 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi19YRatioStage41.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi19YRatioStage43.value0 = Cryptopals.SchoofPsi19YRatioStage42.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi19YRatioStage43.value0 = base ^ 11812487664 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi19YRatioStage42.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi19YRatioStage44.value0 = Cryptopals.SchoofPsi19YRatioStage43.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi19YRatioStage44.value0 = base ^ 11812487665 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi19YRatioStage43.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi19YRatioStage45.value0 = Cryptopals.SchoofPsi19YRatioStage44.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi19YRatioStage45.value0 = base ^ 23624975330 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi19YRatioStage44.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi19YRatioStage46.value0 = Cryptopals.SchoofPsi19YRatioStage45.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi19YRatioStage46.value0 = base ^ 23624975331 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi19YRatioStage45.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi19YRatioStage47.value0 = Cryptopals.SchoofPsi19YRatioStage46.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi19YRatioStage47.value0 = base ^ 47249950662 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi19YRatioStage46.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi19YRatioStage47.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi19YRatioBlock2
