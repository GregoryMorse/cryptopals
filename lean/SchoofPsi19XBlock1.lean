import SchoofPsi19XStage16
import SchoofPsi19XStage17
import SchoofPsi19XStage18
import SchoofPsi19XStage19
import SchoofPsi19XStage20
import SchoofPsi19XStage21
import SchoofPsi19XStage22
import SchoofPsi19XStage23
import SchoofPsi19XStage24
import SchoofPsi19XStage25
import SchoofPsi19XStage26
import SchoofPsi19XStage27
import SchoofPsi19XStage28
import SchoofPsi19XStage29
import SchoofPsi19XStage30
import SchoofPsi19XStage31

namespace Cryptopals.SchoofPsi19XBlock1
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi19FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi19XStage16.value0 = base ^ 11265) :
    denote Cryptopals.SchoofPsi19XStage31.value1 =
      base ^ 92285058 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi19XStage17.value0 = Cryptopals.SchoofPsi19XStage16.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi19XStage17.value0 = base ^ 22530 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi19XStage16.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi19XStage18.value0 = Cryptopals.SchoofPsi19XStage17.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi19XStage18.value0 = base ^ 45060 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi19XStage17.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi19XStage19.value0 = Cryptopals.SchoofPsi19XStage18.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi19XStage19.value0 = base ^ 45061 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi19XStage18.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi19XStage20.value0 = Cryptopals.SchoofPsi19XStage19.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi19XStage20.value0 = base ^ 90122 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi19XStage19.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi19XStage21.value0 = Cryptopals.SchoofPsi19XStage20.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi19XStage21.value0 = base ^ 180244 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi19XStage20.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi19XStage22.value0 = Cryptopals.SchoofPsi19XStage21.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi19XStage22.value0 = base ^ 360488 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi19XStage21.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi19XStage23.value0 = Cryptopals.SchoofPsi19XStage22.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi19XStage23.value0 = base ^ 720976 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi19XStage22.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi19XStage24.value0 = Cryptopals.SchoofPsi19XStage23.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi19XStage24.value0 = base ^ 720977 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi19XStage23.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi19XStage25.value0 = Cryptopals.SchoofPsi19XStage24.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi19XStage25.value0 = base ^ 1441954 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi19XStage24.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi19XStage26.value0 = Cryptopals.SchoofPsi19XStage25.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi19XStage26.value0 = base ^ 2883908 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi19XStage25.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi19XStage27.value0 = Cryptopals.SchoofPsi19XStage26.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi19XStage27.value0 = base ^ 5767816 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi19XStage26.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi19XStage28.value0 = Cryptopals.SchoofPsi19XStage27.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi19XStage28.value0 = base ^ 11535632 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi19XStage27.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi19XStage29.value0 = Cryptopals.SchoofPsi19XStage28.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi19XStage29.value0 = base ^ 23071264 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi19XStage28.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi19XStage30.value0 = Cryptopals.SchoofPsi19XStage29.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi19XStage30.value0 = base ^ 46142528 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi19XStage29.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi19XStage31.value0 = Cryptopals.SchoofPsi19XStage30.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi19XStage31.value0 = base ^ 46142529 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi19XStage30.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi19XStage31.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi19XBlock1
