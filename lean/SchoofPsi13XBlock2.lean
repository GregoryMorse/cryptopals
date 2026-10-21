import SchoofPsi13XStage32
import SchoofPsi13XStage33
import SchoofPsi13XStage34
import SchoofPsi13XStage35
import SchoofPsi13XStage36
import SchoofPsi13XStage37
import SchoofPsi13XStage38
import SchoofPsi13XStage39
import SchoofPsi13XStage40
import SchoofPsi13XStage41
import SchoofPsi13XStage42
import SchoofPsi13XStage43
import SchoofPsi13XStage44
import SchoofPsi13XStage45
import SchoofPsi13XStage46
import SchoofPsi13XStage47

namespace Cryptopals.SchoofPsi13XBlock2
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi13FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi13XStage32.value0 = base ^ 92285058) :
    denote Cryptopals.SchoofPsi13XStage47.value1 =
      base ^ 94499901324 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi13XStage33.value0 = Cryptopals.SchoofPsi13XStage32.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi13XStage33.value0 = base ^ 92285059 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi13XStage32.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi13XStage34.value0 = Cryptopals.SchoofPsi13XStage33.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi13XStage34.value0 = base ^ 184570118 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi13XStage33.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi13XStage35.value0 = Cryptopals.SchoofPsi13XStage34.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi13XStage35.value0 = base ^ 184570119 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi13XStage34.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi13XStage36.value0 = Cryptopals.SchoofPsi13XStage35.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi13XStage36.value0 = base ^ 369140238 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi13XStage35.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi13XStage37.value0 = Cryptopals.SchoofPsi13XStage36.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi13XStage37.value0 = base ^ 369140239 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi13XStage36.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi13XStage38.value0 = Cryptopals.SchoofPsi13XStage37.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi13XStage38.value0 = base ^ 738280478 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi13XStage37.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi13XStage39.value0 = Cryptopals.SchoofPsi13XStage38.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi13XStage39.value0 = base ^ 738280479 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi13XStage38.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi13XStage40.value0 = Cryptopals.SchoofPsi13XStage39.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi13XStage40.value0 = base ^ 1476560958 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi13XStage39.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi13XStage41.value0 = Cryptopals.SchoofPsi13XStage40.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi13XStage41.value0 = base ^ 2953121916 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi13XStage40.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi13XStage42.value0 = Cryptopals.SchoofPsi13XStage41.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi13XStage42.value0 = base ^ 5906243832 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi13XStage41.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi13XStage43.value0 = Cryptopals.SchoofPsi13XStage42.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi13XStage43.value0 = base ^ 11812487664 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi13XStage42.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi13XStage44.value0 = Cryptopals.SchoofPsi13XStage43.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi13XStage44.value0 = base ^ 11812487665 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi13XStage43.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi13XStage45.value0 = Cryptopals.SchoofPsi13XStage44.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi13XStage45.value0 = base ^ 23624975330 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi13XStage44.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi13XStage46.value0 = Cryptopals.SchoofPsi13XStage45.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi13XStage46.value0 = base ^ 23624975331 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi13XStage45.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi13XStage47.value0 = Cryptopals.SchoofPsi13XStage46.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi13XStage47.value0 = base ^ 47249950662 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi13XStage46.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi13XStage47.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi13XBlock2
