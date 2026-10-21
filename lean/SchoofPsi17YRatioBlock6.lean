import SchoofPsi17YRatioStage96
import SchoofPsi17YRatioStage97
import SchoofPsi17YRatioStage98
import SchoofPsi17YRatioStage99
import SchoofPsi17YRatioStage100
import SchoofPsi17YRatioStage101
import SchoofPsi17YRatioStage102
import SchoofPsi17YRatioStage103
import SchoofPsi17YRatioStage104
import SchoofPsi17YRatioStage105
import SchoofPsi17YRatioStage106
import SchoofPsi17YRatioStage107
import SchoofPsi17YRatioStage108
import SchoofPsi17YRatioStage109
import SchoofPsi17YRatioStage110
import SchoofPsi17YRatioStage111

namespace Cryptopals.SchoofPsi17YRatioBlock6
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi17YRatioStage96.value0 = base ^ 12987967541201747319297) :
    denote Cryptopals.SchoofPsi17YRatioStage111.value1 =
      base ^ 53198715048762357019841155 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi17YRatioStage97.value0 = Cryptopals.SchoofPsi17YRatioStage96.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi17YRatioStage97.value0 = base ^ 25975935082403494638594 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi17YRatioStage96.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi17YRatioStage98.value0 = Cryptopals.SchoofPsi17YRatioStage97.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi17YRatioStage98.value0 = base ^ 51951870164806989277188 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi17YRatioStage97.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi17YRatioStage99.value0 = Cryptopals.SchoofPsi17YRatioStage98.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi17YRatioStage99.value0 = base ^ 103903740329613978554376 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi17YRatioStage98.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi17YRatioStage100.value0 = Cryptopals.SchoofPsi17YRatioStage99.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi17YRatioStage100.value0 = base ^ 103903740329613978554377 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi17YRatioStage99.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi17YRatioStage101.value0 = Cryptopals.SchoofPsi17YRatioStage100.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi17YRatioStage101.value0 = base ^ 207807480659227957108754 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi17YRatioStage100.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi17YRatioStage102.value0 = Cryptopals.SchoofPsi17YRatioStage101.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi17YRatioStage102.value0 = base ^ 415614961318455914217508 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi17YRatioStage101.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi17YRatioStage103.value0 = Cryptopals.SchoofPsi17YRatioStage102.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi17YRatioStage103.value0 = base ^ 415614961318455914217509 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi17YRatioStage102.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi17YRatioStage104.value0 = Cryptopals.SchoofPsi17YRatioStage103.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi17YRatioStage104.value0 = base ^ 831229922636911828435018 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi17YRatioStage103.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi17YRatioStage105.value0 = Cryptopals.SchoofPsi17YRatioStage104.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi17YRatioStage105.value0 = base ^ 1662459845273823656870036 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi17YRatioStage104.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi17YRatioStage106.value0 = Cryptopals.SchoofPsi17YRatioStage105.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi17YRatioStage106.value0 = base ^ 3324919690547647313740072 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi17YRatioStage105.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi17YRatioStage107.value0 = Cryptopals.SchoofPsi17YRatioStage106.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi17YRatioStage107.value0 = base ^ 6649839381095294627480144 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi17YRatioStage106.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi17YRatioStage108.value0 = Cryptopals.SchoofPsi17YRatioStage107.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi17YRatioStage108.value0 = base ^ 13299678762190589254960288 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi17YRatioStage107.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi17YRatioStage109.value0 = Cryptopals.SchoofPsi17YRatioStage108.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi17YRatioStage109.value0 = base ^ 26599357524381178509920576 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi17YRatioStage108.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi17YRatioStage110.value0 = Cryptopals.SchoofPsi17YRatioStage109.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi17YRatioStage110.value0 = base ^ 26599357524381178509920577 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi17YRatioStage109.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi17YRatioStage111.value0 = Cryptopals.SchoofPsi17YRatioStage110.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi17YRatioStage111.value0 = base ^ 53198715048762357019841154 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi17YRatioStage110.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi17YRatioStage111.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi17YRatioBlock6
