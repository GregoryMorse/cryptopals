import SchoofPsi17XStage144
import SchoofPsi17XStage145
import SchoofPsi17XStage146
import SchoofPsi17XStage147
import SchoofPsi17XStage148
import SchoofPsi17XStage149
import SchoofPsi17XStage150
import SchoofPsi17XStage151
import SchoofPsi17XStage152
import SchoofPsi17XStage153
import SchoofPsi17XStage154
import SchoofPsi17XStage155
import SchoofPsi17XStage156
import SchoofPsi17XStage157
import SchoofPsi17XStage158
import SchoofPsi17XStage159

namespace Cryptopals.SchoofPsi17XBlock9
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi17XStage144.value0 = base ^ 223131583323884149097747835951004) :
    denote Cryptopals.SchoofPsi17XStage159.value1 =
      base ^ 114243370661828684338046892006915046 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi17XStage145.value0 = Cryptopals.SchoofPsi17XStage144.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi17XStage145.value0 = base ^ 223131583323884149097747835951005 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi17XStage144.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi17XStage146.value0 = Cryptopals.SchoofPsi17XStage145.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi17XStage146.value0 = base ^ 446263166647768298195495671902010 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi17XStage145.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi17XStage147.value0 = Cryptopals.SchoofPsi17XStage146.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi17XStage147.value0 = base ^ 446263166647768298195495671902011 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi17XStage146.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi17XStage148.value0 = Cryptopals.SchoofPsi17XStage147.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi17XStage148.value0 = base ^ 892526333295536596390991343804022 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi17XStage147.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi17XStage149.value0 = Cryptopals.SchoofPsi17XStage148.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi17XStage149.value0 = base ^ 892526333295536596390991343804023 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi17XStage148.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi17XStage150.value0 = Cryptopals.SchoofPsi17XStage149.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi17XStage150.value0 = base ^ 1785052666591073192781982687608046 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi17XStage149.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi17XStage151.value0 = Cryptopals.SchoofPsi17XStage150.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi17XStage151.value0 = base ^ 1785052666591073192781982687608047 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi17XStage150.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi17XStage152.value0 = Cryptopals.SchoofPsi17XStage151.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi17XStage152.value0 = base ^ 3570105333182146385563965375216094 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi17XStage151.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi17XStage153.value0 = Cryptopals.SchoofPsi17XStage152.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi17XStage153.value0 = base ^ 3570105333182146385563965375216095 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi17XStage152.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi17XStage154.value0 = Cryptopals.SchoofPsi17XStage153.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi17XStage154.value0 = base ^ 7140210666364292771127930750432190 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi17XStage153.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi17XStage155.value0 = Cryptopals.SchoofPsi17XStage154.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi17XStage155.value0 = base ^ 14280421332728585542255861500864380 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi17XStage154.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi17XStage156.value0 = Cryptopals.SchoofPsi17XStage155.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi17XStage156.value0 = base ^ 28560842665457171084511723001728760 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi17XStage155.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi17XStage157.value0 = Cryptopals.SchoofPsi17XStage156.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi17XStage157.value0 = base ^ 28560842665457171084511723001728761 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi17XStage156.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi17XStage158.value0 = Cryptopals.SchoofPsi17XStage157.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi17XStage158.value0 = base ^ 57121685330914342169023446003457522 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi17XStage157.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi17XStage159.value0 = Cryptopals.SchoofPsi17XStage158.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi17XStage159.value0 = base ^ 57121685330914342169023446003457523 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi17XStage158.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi17XStage159.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi17XBlock9
