import SchoofPsi11YRatioStage144
import SchoofPsi11YRatioStage145
import SchoofPsi11YRatioStage146
import SchoofPsi11YRatioStage147
import SchoofPsi11YRatioStage148
import SchoofPsi11YRatioStage149
import SchoofPsi11YRatioStage150
import SchoofPsi11YRatioStage151
import SchoofPsi11YRatioStage152
import SchoofPsi11YRatioStage153
import SchoofPsi11YRatioStage154
import SchoofPsi11YRatioStage155
import SchoofPsi11YRatioStage156
import SchoofPsi11YRatioStage157
import SchoofPsi11YRatioStage158
import SchoofPsi11YRatioStage159

namespace Cryptopals.SchoofPsi11YRatioBlock9
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi11YRatioStage144.value0 = base ^ 223131583323884149097747835951004) :
    denote Cryptopals.SchoofPsi11YRatioStage159.value1 =
      base ^ 114243370661828684338046892006915046 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi11YRatioStage145.value0 = Cryptopals.SchoofPsi11YRatioStage144.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11YRatioStage145.value0 = base ^ 223131583323884149097747835951005 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11YRatioStage144.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11YRatioStage146.value0 = Cryptopals.SchoofPsi11YRatioStage145.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11YRatioStage146.value0 = base ^ 446263166647768298195495671902010 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11YRatioStage145.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11YRatioStage147.value0 = Cryptopals.SchoofPsi11YRatioStage146.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11YRatioStage147.value0 = base ^ 446263166647768298195495671902011 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11YRatioStage146.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11YRatioStage148.value0 = Cryptopals.SchoofPsi11YRatioStage147.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11YRatioStage148.value0 = base ^ 892526333295536596390991343804022 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11YRatioStage147.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11YRatioStage149.value0 = Cryptopals.SchoofPsi11YRatioStage148.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11YRatioStage149.value0 = base ^ 892526333295536596390991343804023 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11YRatioStage148.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11YRatioStage150.value0 = Cryptopals.SchoofPsi11YRatioStage149.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11YRatioStage150.value0 = base ^ 1785052666591073192781982687608046 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11YRatioStage149.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11YRatioStage151.value0 = Cryptopals.SchoofPsi11YRatioStage150.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11YRatioStage151.value0 = base ^ 1785052666591073192781982687608047 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11YRatioStage150.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11YRatioStage152.value0 = Cryptopals.SchoofPsi11YRatioStage151.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11YRatioStage152.value0 = base ^ 3570105333182146385563965375216094 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11YRatioStage151.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11YRatioStage153.value0 = Cryptopals.SchoofPsi11YRatioStage152.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11YRatioStage153.value0 = base ^ 3570105333182146385563965375216095 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11YRatioStage152.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11YRatioStage154.value0 = Cryptopals.SchoofPsi11YRatioStage153.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11YRatioStage154.value0 = base ^ 7140210666364292771127930750432190 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11YRatioStage153.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi11YRatioStage155.value0 = Cryptopals.SchoofPsi11YRatioStage154.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi11YRatioStage155.value0 = base ^ 14280421332728585542255861500864380 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi11YRatioStage154.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi11YRatioStage156.value0 = Cryptopals.SchoofPsi11YRatioStage155.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi11YRatioStage156.value0 = base ^ 28560842665457171084511723001728760 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi11YRatioStage155.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi11YRatioStage157.value0 = Cryptopals.SchoofPsi11YRatioStage156.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi11YRatioStage157.value0 = base ^ 28560842665457171084511723001728761 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi11YRatioStage156.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi11YRatioStage158.value0 = Cryptopals.SchoofPsi11YRatioStage157.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi11YRatioStage158.value0 = base ^ 57121685330914342169023446003457522 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi11YRatioStage157.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi11YRatioStage159.value0 = Cryptopals.SchoofPsi11YRatioStage158.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi11YRatioStage159.value0 = base ^ 57121685330914342169023446003457523 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi11YRatioStage158.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi11YRatioStage159.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi11YRatioBlock9
