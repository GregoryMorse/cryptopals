import SchoofPsi13YRatioStage128
import SchoofPsi13YRatioStage129
import SchoofPsi13YRatioStage130
import SchoofPsi13YRatioStage131
import SchoofPsi13YRatioStage132
import SchoofPsi13YRatioStage133
import SchoofPsi13YRatioStage134
import SchoofPsi13YRatioStage135
import SchoofPsi13YRatioStage136
import SchoofPsi13YRatioStage137
import SchoofPsi13YRatioStage138
import SchoofPsi13YRatioStage139
import SchoofPsi13YRatioStage140
import SchoofPsi13YRatioStage141
import SchoofPsi13YRatioStage142
import SchoofPsi13YRatioStage143

namespace Cryptopals.SchoofPsi13YRatioBlock8
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi13FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi13YRatioStage128.value0 = base ^ 217901936839730614353269371045) :
    denote Cryptopals.SchoofPsi13YRatioStage143.value1 =
      base ^ 223131583323884149097747835951004 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi13YRatioStage129.value0 = Cryptopals.SchoofPsi13YRatioStage128.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi13YRatioStage129.value0 = base ^ 435803873679461228706538742090 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi13YRatioStage128.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi13YRatioStage130.value0 = Cryptopals.SchoofPsi13YRatioStage129.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi13YRatioStage130.value0 = base ^ 435803873679461228706538742091 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi13YRatioStage129.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi13YRatioStage131.value0 = Cryptopals.SchoofPsi13YRatioStage130.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi13YRatioStage131.value0 = base ^ 871607747358922457413077484182 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi13YRatioStage130.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi13YRatioStage132.value0 = Cryptopals.SchoofPsi13YRatioStage131.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi13YRatioStage132.value0 = base ^ 871607747358922457413077484183 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi13YRatioStage131.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi13YRatioStage133.value0 = Cryptopals.SchoofPsi13YRatioStage132.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi13YRatioStage133.value0 = base ^ 1743215494717844914826154968366 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi13YRatioStage132.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi13YRatioStage134.value0 = Cryptopals.SchoofPsi13YRatioStage133.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi13YRatioStage134.value0 = base ^ 1743215494717844914826154968367 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi13YRatioStage133.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi13YRatioStage135.value0 = Cryptopals.SchoofPsi13YRatioStage134.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi13YRatioStage135.value0 = base ^ 3486430989435689829652309936734 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi13YRatioStage134.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi13YRatioStage136.value0 = Cryptopals.SchoofPsi13YRatioStage135.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi13YRatioStage136.value0 = base ^ 6972861978871379659304619873468 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi13YRatioStage135.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi13YRatioStage137.value0 = Cryptopals.SchoofPsi13YRatioStage136.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi13YRatioStage137.value0 = base ^ 13945723957742759318609239746936 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi13YRatioStage136.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi13YRatioStage138.value0 = Cryptopals.SchoofPsi13YRatioStage137.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi13YRatioStage138.value0 = base ^ 13945723957742759318609239746937 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi13YRatioStage137.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi13YRatioStage139.value0 = Cryptopals.SchoofPsi13YRatioStage138.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi13YRatioStage139.value0 = base ^ 27891447915485518637218479493874 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi13YRatioStage138.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi13YRatioStage140.value0 = Cryptopals.SchoofPsi13YRatioStage139.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi13YRatioStage140.value0 = base ^ 27891447915485518637218479493875 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi13YRatioStage139.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi13YRatioStage141.value0 = Cryptopals.SchoofPsi13YRatioStage140.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi13YRatioStage141.value0 = base ^ 55782895830971037274436958987750 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi13YRatioStage140.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi13YRatioStage142.value0 = Cryptopals.SchoofPsi13YRatioStage141.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi13YRatioStage142.value0 = base ^ 55782895830971037274436958987751 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi13YRatioStage141.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi13YRatioStage143.value0 = Cryptopals.SchoofPsi13YRatioStage142.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi13YRatioStage143.value0 = base ^ 111565791661942074548873917975502 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi13YRatioStage142.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi13YRatioStage143.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi13YRatioBlock8
