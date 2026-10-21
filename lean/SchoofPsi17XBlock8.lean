import SchoofPsi17XStage128
import SchoofPsi17XStage129
import SchoofPsi17XStage130
import SchoofPsi17XStage131
import SchoofPsi17XStage132
import SchoofPsi17XStage133
import SchoofPsi17XStage134
import SchoofPsi17XStage135
import SchoofPsi17XStage136
import SchoofPsi17XStage137
import SchoofPsi17XStage138
import SchoofPsi17XStage139
import SchoofPsi17XStage140
import SchoofPsi17XStage141
import SchoofPsi17XStage142
import SchoofPsi17XStage143

namespace Cryptopals.SchoofPsi17XBlock8
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi17XStage128.value0 = base ^ 217901936839730614353269371045) :
    denote Cryptopals.SchoofPsi17XStage143.value1 =
      base ^ 223131583323884149097747835951004 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi17XStage129.value0 = Cryptopals.SchoofPsi17XStage128.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi17XStage129.value0 = base ^ 435803873679461228706538742090 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi17XStage128.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi17XStage130.value0 = Cryptopals.SchoofPsi17XStage129.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi17XStage130.value0 = base ^ 435803873679461228706538742091 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi17XStage129.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi17XStage131.value0 = Cryptopals.SchoofPsi17XStage130.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi17XStage131.value0 = base ^ 871607747358922457413077484182 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi17XStage130.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi17XStage132.value0 = Cryptopals.SchoofPsi17XStage131.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi17XStage132.value0 = base ^ 871607747358922457413077484183 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi17XStage131.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi17XStage133.value0 = Cryptopals.SchoofPsi17XStage132.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi17XStage133.value0 = base ^ 1743215494717844914826154968366 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi17XStage132.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi17XStage134.value0 = Cryptopals.SchoofPsi17XStage133.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi17XStage134.value0 = base ^ 1743215494717844914826154968367 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi17XStage133.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi17XStage135.value0 = Cryptopals.SchoofPsi17XStage134.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi17XStage135.value0 = base ^ 3486430989435689829652309936734 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi17XStage134.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi17XStage136.value0 = Cryptopals.SchoofPsi17XStage135.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi17XStage136.value0 = base ^ 6972861978871379659304619873468 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi17XStage135.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi17XStage137.value0 = Cryptopals.SchoofPsi17XStage136.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi17XStage137.value0 = base ^ 13945723957742759318609239746936 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi17XStage136.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi17XStage138.value0 = Cryptopals.SchoofPsi17XStage137.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi17XStage138.value0 = base ^ 13945723957742759318609239746937 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi17XStage137.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi17XStage139.value0 = Cryptopals.SchoofPsi17XStage138.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi17XStage139.value0 = base ^ 27891447915485518637218479493874 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi17XStage138.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi17XStage140.value0 = Cryptopals.SchoofPsi17XStage139.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi17XStage140.value0 = base ^ 27891447915485518637218479493875 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi17XStage139.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi17XStage141.value0 = Cryptopals.SchoofPsi17XStage140.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi17XStage141.value0 = base ^ 55782895830971037274436958987750 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi17XStage140.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi17XStage142.value0 = Cryptopals.SchoofPsi17XStage141.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi17XStage142.value0 = base ^ 55782895830971037274436958987751 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi17XStage141.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi17XStage143.value0 = Cryptopals.SchoofPsi17XStage142.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi17XStage143.value0 = base ^ 111565791661942074548873917975502 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi17XStage142.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi17XStage143.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi17XBlock8
