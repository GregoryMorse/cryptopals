import SchoofPsi11YRatioStage160
import SchoofPsi11YRatioStage161
import SchoofPsi11YRatioStage162
import SchoofPsi11YRatioStage163
import SchoofPsi11YRatioStage164
import SchoofPsi11YRatioStage165
import SchoofPsi11YRatioStage166
import SchoofPsi11YRatioStage167
import SchoofPsi11YRatioStage168
import SchoofPsi11YRatioStage169
import SchoofPsi11YRatioStage170
import SchoofPsi11YRatioStage171
import SchoofPsi11YRatioStage172
import SchoofPsi11YRatioStage173
import SchoofPsi11YRatioStage174
import SchoofPsi11YRatioStage175

namespace Cryptopals.SchoofPsi11YRatioBlock10
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi11FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote Cryptopals.SchoofPsi11YRatioStage160.value0 = base ^ 114243370661828684338046892006915046) :
    denote Cryptopals.SchoofPsi11YRatioStage175.value1 =
      base ^ 116985211557712572762160017415081008966 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi11YRatioStage161.value0 = Cryptopals.SchoofPsi11YRatioStage160.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi11YRatioStage161.value0 = base ^ 114243370661828684338046892006915047 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi11YRatioStage160.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi11YRatioStage162.value0 = Cryptopals.SchoofPsi11YRatioStage161.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi11YRatioStage162.value0 = base ^ 228486741323657368676093784013830094 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi11YRatioStage161.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi11YRatioStage163.value0 = Cryptopals.SchoofPsi11YRatioStage162.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi11YRatioStage163.value0 = base ^ 228486741323657368676093784013830095 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi11YRatioStage162.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi11YRatioStage164.value0 = Cryptopals.SchoofPsi11YRatioStage163.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi11YRatioStage164.value0 = base ^ 456973482647314737352187568027660190 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi11YRatioStage163.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi11YRatioStage165.value0 = Cryptopals.SchoofPsi11YRatioStage164.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi11YRatioStage165.value0 = base ^ 456973482647314737352187568027660191 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi11YRatioStage164.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi11YRatioStage166.value0 = Cryptopals.SchoofPsi11YRatioStage165.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi11YRatioStage166.value0 = base ^ 913946965294629474704375136055320382 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi11YRatioStage165.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi11YRatioStage167.value0 = Cryptopals.SchoofPsi11YRatioStage166.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi11YRatioStage167.value0 = base ^ 1827893930589258949408750272110640764 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi11YRatioStage166.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi11YRatioStage168.value0 = Cryptopals.SchoofPsi11YRatioStage167.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi11YRatioStage168.value0 = base ^ 1827893930589258949408750272110640765 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi11YRatioStage167.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi11YRatioStage169.value0 = Cryptopals.SchoofPsi11YRatioStage168.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi11YRatioStage169.value0 = base ^ 3655787861178517898817500544221281530 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi11YRatioStage168.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi11YRatioStage170.value0 = Cryptopals.SchoofPsi11YRatioStage169.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi11YRatioStage170.value0 = base ^ 7311575722357035797635001088442563060 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi11YRatioStage169.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi11YRatioStage171.value0 = Cryptopals.SchoofPsi11YRatioStage170.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi11YRatioStage171.value0 = base ^ 14623151444714071595270002176885126120 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi11YRatioStage170.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi11YRatioStage172.value0 = Cryptopals.SchoofPsi11YRatioStage171.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi11YRatioStage172.value0 = base ^ 29246302889428143190540004353770252240 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi11YRatioStage171.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi11YRatioStage173.value0 = Cryptopals.SchoofPsi11YRatioStage172.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi11YRatioStage173.value0 = base ^ 29246302889428143190540004353770252241 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi11YRatioStage172.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi11YRatioStage174.value0 = Cryptopals.SchoofPsi11YRatioStage173.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi11YRatioStage174.value0 = base ^ 58492605778856286381080008707540504482 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi11YRatioStage173.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi11YRatioStage175.value0 = Cryptopals.SchoofPsi11YRatioStage174.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi11YRatioStage175.value0 = base ^ 58492605778856286381080008707540504483 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi11YRatioStage174.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi11YRatioStage175.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi11YRatioBlock10
