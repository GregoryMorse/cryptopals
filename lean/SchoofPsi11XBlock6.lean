import SchoofPsi11XStage96
import SchoofPsi11XStage97
import SchoofPsi11XStage98
import SchoofPsi11XStage99
import SchoofPsi11XStage100
import SchoofPsi11XStage101
import SchoofPsi11XStage102
import SchoofPsi11XStage103
import SchoofPsi11XStage104
import SchoofPsi11XStage105
import SchoofPsi11XStage106
import SchoofPsi11XStage107
import SchoofPsi11XStage108
import SchoofPsi11XStage109
import SchoofPsi11XStage110
import SchoofPsi11XStage111

namespace Cryptopals.SchoofPsi11XBlock6
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi11XStage96.value0 = base ^ 12987967541201747319297) :
    denote Cryptopals.SchoofPsi11XStage111.value1 =
      base ^ 53198715048762357019841155 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi11XStage97.value0 = Cryptopals.SchoofPsi11XStage96.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11XStage97.value0 = base ^ 25975935082403494638594 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11XStage96.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11XStage98.value0 = Cryptopals.SchoofPsi11XStage97.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11XStage98.value0 = base ^ 51951870164806989277188 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11XStage97.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11XStage99.value0 = Cryptopals.SchoofPsi11XStage98.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11XStage99.value0 = base ^ 103903740329613978554376 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11XStage98.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11XStage100.value0 = Cryptopals.SchoofPsi11XStage99.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11XStage100.value0 = base ^ 103903740329613978554377 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11XStage99.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11XStage101.value0 = Cryptopals.SchoofPsi11XStage100.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11XStage101.value0 = base ^ 207807480659227957108754 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11XStage100.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11XStage102.value0 = Cryptopals.SchoofPsi11XStage101.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11XStage102.value0 = base ^ 415614961318455914217508 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11XStage101.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11XStage103.value0 = Cryptopals.SchoofPsi11XStage102.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11XStage103.value0 = base ^ 415614961318455914217509 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11XStage102.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11XStage104.value0 = Cryptopals.SchoofPsi11XStage103.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11XStage104.value0 = base ^ 831229922636911828435018 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11XStage103.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11XStage105.value0 = Cryptopals.SchoofPsi11XStage104.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11XStage105.value0 = base ^ 1662459845273823656870036 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11XStage104.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11XStage106.value0 = Cryptopals.SchoofPsi11XStage105.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11XStage106.value0 = base ^ 3324919690547647313740072 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11XStage105.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi11XStage107.value0 = Cryptopals.SchoofPsi11XStage106.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi11XStage107.value0 = base ^ 6649839381095294627480144 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi11XStage106.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi11XStage108.value0 = Cryptopals.SchoofPsi11XStage107.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi11XStage108.value0 = base ^ 13299678762190589254960288 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi11XStage107.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi11XStage109.value0 = Cryptopals.SchoofPsi11XStage108.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi11XStage109.value0 = base ^ 26599357524381178509920576 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi11XStage108.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi11XStage110.value0 = Cryptopals.SchoofPsi11XStage109.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi11XStage110.value0 = base ^ 26599357524381178509920577 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi11XStage109.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi11XStage111.value0 = Cryptopals.SchoofPsi11XStage110.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi11XStage111.value0 = base ^ 53198715048762357019841154 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi11XStage110.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi11XStage111.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi11XBlock6
