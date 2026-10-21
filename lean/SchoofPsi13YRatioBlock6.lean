import SchoofPsi13YRatioStage96
import SchoofPsi13YRatioStage97
import SchoofPsi13YRatioStage98
import SchoofPsi13YRatioStage99
import SchoofPsi13YRatioStage100
import SchoofPsi13YRatioStage101
import SchoofPsi13YRatioStage102
import SchoofPsi13YRatioStage103
import SchoofPsi13YRatioStage104
import SchoofPsi13YRatioStage105
import SchoofPsi13YRatioStage106
import SchoofPsi13YRatioStage107
import SchoofPsi13YRatioStage108
import SchoofPsi13YRatioStage109
import SchoofPsi13YRatioStage110
import SchoofPsi13YRatioStage111

namespace Cryptopals.SchoofPsi13YRatioBlock6
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi13FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi13YRatioStage96.value0 = base ^ 12987967541201747319297) :
    denote Cryptopals.SchoofPsi13YRatioStage111.value1 =
      base ^ 53198715048762357019841155 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi13YRatioStage97.value0 = Cryptopals.SchoofPsi13YRatioStage96.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi13YRatioStage97.value0 = base ^ 25975935082403494638594 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi13YRatioStage96.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi13YRatioStage98.value0 = Cryptopals.SchoofPsi13YRatioStage97.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi13YRatioStage98.value0 = base ^ 51951870164806989277188 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi13YRatioStage97.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi13YRatioStage99.value0 = Cryptopals.SchoofPsi13YRatioStage98.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi13YRatioStage99.value0 = base ^ 103903740329613978554376 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi13YRatioStage98.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi13YRatioStage100.value0 = Cryptopals.SchoofPsi13YRatioStage99.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi13YRatioStage100.value0 = base ^ 103903740329613978554377 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi13YRatioStage99.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi13YRatioStage101.value0 = Cryptopals.SchoofPsi13YRatioStage100.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi13YRatioStage101.value0 = base ^ 207807480659227957108754 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi13YRatioStage100.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi13YRatioStage102.value0 = Cryptopals.SchoofPsi13YRatioStage101.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi13YRatioStage102.value0 = base ^ 415614961318455914217508 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi13YRatioStage101.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi13YRatioStage103.value0 = Cryptopals.SchoofPsi13YRatioStage102.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi13YRatioStage103.value0 = base ^ 415614961318455914217509 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi13YRatioStage102.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi13YRatioStage104.value0 = Cryptopals.SchoofPsi13YRatioStage103.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi13YRatioStage104.value0 = base ^ 831229922636911828435018 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi13YRatioStage103.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi13YRatioStage105.value0 = Cryptopals.SchoofPsi13YRatioStage104.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi13YRatioStage105.value0 = base ^ 1662459845273823656870036 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi13YRatioStage104.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi13YRatioStage106.value0 = Cryptopals.SchoofPsi13YRatioStage105.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi13YRatioStage106.value0 = base ^ 3324919690547647313740072 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi13YRatioStage105.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi13YRatioStage107.value0 = Cryptopals.SchoofPsi13YRatioStage106.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi13YRatioStage107.value0 = base ^ 6649839381095294627480144 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi13YRatioStage106.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi13YRatioStage108.value0 = Cryptopals.SchoofPsi13YRatioStage107.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi13YRatioStage108.value0 = base ^ 13299678762190589254960288 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi13YRatioStage107.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi13YRatioStage109.value0 = Cryptopals.SchoofPsi13YRatioStage108.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi13YRatioStage109.value0 = base ^ 26599357524381178509920576 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi13YRatioStage108.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi13YRatioStage110.value0 = Cryptopals.SchoofPsi13YRatioStage109.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi13YRatioStage110.value0 = base ^ 26599357524381178509920577 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi13YRatioStage109.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi13YRatioStage111.value0 = Cryptopals.SchoofPsi13YRatioStage110.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi13YRatioStage111.value0 = base ^ 53198715048762357019841154 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi13YRatioStage110.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi13YRatioStage111.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi13YRatioBlock6
