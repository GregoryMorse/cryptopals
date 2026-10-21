import SchoofPsi17YRatioStage0
import SchoofPsi17YRatioStage1
import SchoofPsi17YRatioStage2
import SchoofPsi17YRatioStage3
import SchoofPsi17YRatioStage4
import SchoofPsi17YRatioStage5
import SchoofPsi17YRatioStage6
import SchoofPsi17YRatioStage7
import SchoofPsi17YRatioStage8
import SchoofPsi17YRatioStage9
import SchoofPsi17YRatioStage10
import SchoofPsi17YRatioStage11
import SchoofPsi17YRatioStage12
import SchoofPsi17YRatioStage13
import SchoofPsi17YRatioStage14
import SchoofPsi17YRatioStage15

namespace Cryptopals.SchoofPsi17YRatioBlock0
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi17YRatioStage0.value0 = base ^ 1) :
    denote Cryptopals.SchoofPsi17YRatioStage15.value1 =
      base ^ 11265 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi17YRatioStage1.value0 = Cryptopals.SchoofPsi17YRatioStage0.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi17YRatioStage1.value0 = base ^ 2 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi17YRatioStage0.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi17YRatioStage2.value0 = Cryptopals.SchoofPsi17YRatioStage1.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi17YRatioStage2.value0 = base ^ 4 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi17YRatioStage1.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi17YRatioStage3.value0 = Cryptopals.SchoofPsi17YRatioStage2.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi17YRatioStage3.value0 = base ^ 5 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi17YRatioStage2.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi17YRatioStage4.value0 = Cryptopals.SchoofPsi17YRatioStage3.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi17YRatioStage4.value0 = base ^ 10 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi17YRatioStage3.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi17YRatioStage5.value0 = Cryptopals.SchoofPsi17YRatioStage4.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi17YRatioStage5.value0 = base ^ 11 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi17YRatioStage4.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi17YRatioStage6.value0 = Cryptopals.SchoofPsi17YRatioStage5.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi17YRatioStage6.value0 = base ^ 22 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi17YRatioStage5.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi17YRatioStage7.value0 = Cryptopals.SchoofPsi17YRatioStage6.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi17YRatioStage7.value0 = base ^ 44 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi17YRatioStage6.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi17YRatioStage8.value0 = Cryptopals.SchoofPsi17YRatioStage7.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi17YRatioStage8.value0 = base ^ 88 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi17YRatioStage7.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi17YRatioStage9.value0 = Cryptopals.SchoofPsi17YRatioStage8.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi17YRatioStage9.value0 = base ^ 176 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi17YRatioStage8.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi17YRatioStage10.value0 = Cryptopals.SchoofPsi17YRatioStage9.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi17YRatioStage10.value0 = base ^ 352 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi17YRatioStage9.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi17YRatioStage11.value0 = Cryptopals.SchoofPsi17YRatioStage10.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi17YRatioStage11.value0 = base ^ 704 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi17YRatioStage10.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi17YRatioStage12.value0 = Cryptopals.SchoofPsi17YRatioStage11.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi17YRatioStage12.value0 = base ^ 1408 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi17YRatioStage11.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi17YRatioStage13.value0 = Cryptopals.SchoofPsi17YRatioStage12.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi17YRatioStage13.value0 = base ^ 2816 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi17YRatioStage12.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi17YRatioStage14.value0 = Cryptopals.SchoofPsi17YRatioStage13.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi17YRatioStage14.value0 = base ^ 5632 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi17YRatioStage13.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi17YRatioStage15.value0 = Cryptopals.SchoofPsi17YRatioStage14.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi17YRatioStage15.value0 = base ^ 11264 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi17YRatioStage14.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi17YRatioStage15.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi17YRatioBlock0
