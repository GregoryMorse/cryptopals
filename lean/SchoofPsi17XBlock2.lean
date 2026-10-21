import SchoofPsi17XStage32
import SchoofPsi17XStage33
import SchoofPsi17XStage34
import SchoofPsi17XStage35
import SchoofPsi17XStage36
import SchoofPsi17XStage37
import SchoofPsi17XStage38
import SchoofPsi17XStage39
import SchoofPsi17XStage40
import SchoofPsi17XStage41
import SchoofPsi17XStage42
import SchoofPsi17XStage43
import SchoofPsi17XStage44
import SchoofPsi17XStage45
import SchoofPsi17XStage46
import SchoofPsi17XStage47

namespace Cryptopals.SchoofPsi17XBlock2
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi17XStage32.value0 = base ^ 92285058) :
    denote Cryptopals.SchoofPsi17XStage47.value1 =
      base ^ 94499901324 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi17XStage33.value0 = Cryptopals.SchoofPsi17XStage32.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi17XStage33.value0 = base ^ 92285059 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi17XStage32.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi17XStage34.value0 = Cryptopals.SchoofPsi17XStage33.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi17XStage34.value0 = base ^ 184570118 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi17XStage33.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi17XStage35.value0 = Cryptopals.SchoofPsi17XStage34.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi17XStage35.value0 = base ^ 184570119 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi17XStage34.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi17XStage36.value0 = Cryptopals.SchoofPsi17XStage35.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi17XStage36.value0 = base ^ 369140238 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi17XStage35.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi17XStage37.value0 = Cryptopals.SchoofPsi17XStage36.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi17XStage37.value0 = base ^ 369140239 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi17XStage36.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi17XStage38.value0 = Cryptopals.SchoofPsi17XStage37.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi17XStage38.value0 = base ^ 738280478 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi17XStage37.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi17XStage39.value0 = Cryptopals.SchoofPsi17XStage38.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi17XStage39.value0 = base ^ 738280479 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi17XStage38.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi17XStage40.value0 = Cryptopals.SchoofPsi17XStage39.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi17XStage40.value0 = base ^ 1476560958 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi17XStage39.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi17XStage41.value0 = Cryptopals.SchoofPsi17XStage40.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi17XStage41.value0 = base ^ 2953121916 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi17XStage40.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi17XStage42.value0 = Cryptopals.SchoofPsi17XStage41.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi17XStage42.value0 = base ^ 5906243832 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi17XStage41.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi17XStage43.value0 = Cryptopals.SchoofPsi17XStage42.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi17XStage43.value0 = base ^ 11812487664 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi17XStage42.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi17XStage44.value0 = Cryptopals.SchoofPsi17XStage43.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi17XStage44.value0 = base ^ 11812487665 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi17XStage43.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi17XStage45.value0 = Cryptopals.SchoofPsi17XStage44.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi17XStage45.value0 = base ^ 23624975330 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi17XStage44.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi17XStage46.value0 = Cryptopals.SchoofPsi17XStage45.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi17XStage46.value0 = base ^ 23624975331 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi17XStage45.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi17XStage47.value0 = Cryptopals.SchoofPsi17XStage46.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi17XStage47.value0 = base ^ 47249950662 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi17XStage46.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi17XStage47.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi17XBlock2
