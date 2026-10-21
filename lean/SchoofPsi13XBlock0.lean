import SchoofPsi13XStage0
import SchoofPsi13XStage1
import SchoofPsi13XStage2
import SchoofPsi13XStage3
import SchoofPsi13XStage4
import SchoofPsi13XStage5
import SchoofPsi13XStage6
import SchoofPsi13XStage7
import SchoofPsi13XStage8
import SchoofPsi13XStage9
import SchoofPsi13XStage10
import SchoofPsi13XStage11
import SchoofPsi13XStage12
import SchoofPsi13XStage13
import SchoofPsi13XStage14
import SchoofPsi13XStage15

namespace Cryptopals.SchoofPsi13XBlock0
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi13FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi13XStage0.value0 = base ^ 1) :
    denote Cryptopals.SchoofPsi13XStage15.value1 =
      base ^ 11265 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi13XStage1.value0 = Cryptopals.SchoofPsi13XStage0.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi13XStage1.value0 = base ^ 2 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi13XStage0.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi13XStage2.value0 = Cryptopals.SchoofPsi13XStage1.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi13XStage2.value0 = base ^ 4 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi13XStage1.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi13XStage3.value0 = Cryptopals.SchoofPsi13XStage2.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi13XStage3.value0 = base ^ 5 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi13XStage2.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi13XStage4.value0 = Cryptopals.SchoofPsi13XStage3.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi13XStage4.value0 = base ^ 10 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi13XStage3.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi13XStage5.value0 = Cryptopals.SchoofPsi13XStage4.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi13XStage5.value0 = base ^ 11 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi13XStage4.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi13XStage6.value0 = Cryptopals.SchoofPsi13XStage5.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi13XStage6.value0 = base ^ 22 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi13XStage5.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi13XStage7.value0 = Cryptopals.SchoofPsi13XStage6.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi13XStage7.value0 = base ^ 44 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi13XStage6.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi13XStage8.value0 = Cryptopals.SchoofPsi13XStage7.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi13XStage8.value0 = base ^ 88 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi13XStage7.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi13XStage9.value0 = Cryptopals.SchoofPsi13XStage8.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi13XStage9.value0 = base ^ 176 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi13XStage8.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi13XStage10.value0 = Cryptopals.SchoofPsi13XStage9.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi13XStage10.value0 = base ^ 352 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi13XStage9.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi13XStage11.value0 = Cryptopals.SchoofPsi13XStage10.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi13XStage11.value0 = base ^ 704 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi13XStage10.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi13XStage12.value0 = Cryptopals.SchoofPsi13XStage11.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi13XStage12.value0 = base ^ 1408 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi13XStage11.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi13XStage13.value0 = Cryptopals.SchoofPsi13XStage12.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi13XStage13.value0 = base ^ 2816 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi13XStage12.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi13XStage14.value0 = Cryptopals.SchoofPsi13XStage13.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi13XStage14.value0 = base ^ 5632 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi13XStage13.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi13XStage15.value0 = Cryptopals.SchoofPsi13XStage14.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi13XStage15.value0 = base ^ 11264 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi13XStage14.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi13XStage15.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi13XBlock0
