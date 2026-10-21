import SchoofPsi17XStage160
import SchoofPsi17XStage161
import SchoofPsi17XStage162
import SchoofPsi17XStage163
import SchoofPsi17XStage164
import SchoofPsi17XStage165
import SchoofPsi17XStage166
import SchoofPsi17XStage167
import SchoofPsi17XStage168
import SchoofPsi17XStage169
import SchoofPsi17XStage170
import SchoofPsi17XStage171
import SchoofPsi17XStage172
import SchoofPsi17XStage173
import SchoofPsi17XStage174
import SchoofPsi17XStage175

namespace Cryptopals.SchoofPsi17XBlock10
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi17XStage160.value0 = base ^ 114243370661828684338046892006915046) :
    denote Cryptopals.SchoofPsi17XStage175.value1 =
      base ^ 116985211557712572762160017415081008966 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi17XStage161.value0 = Cryptopals.SchoofPsi17XStage160.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi17XStage161.value0 = base ^ 114243370661828684338046892006915047 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi17XStage160.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi17XStage162.value0 = Cryptopals.SchoofPsi17XStage161.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi17XStage162.value0 = base ^ 228486741323657368676093784013830094 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi17XStage161.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi17XStage163.value0 = Cryptopals.SchoofPsi17XStage162.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi17XStage163.value0 = base ^ 228486741323657368676093784013830095 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi17XStage162.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi17XStage164.value0 = Cryptopals.SchoofPsi17XStage163.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi17XStage164.value0 = base ^ 456973482647314737352187568027660190 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi17XStage163.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi17XStage165.value0 = Cryptopals.SchoofPsi17XStage164.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi17XStage165.value0 = base ^ 456973482647314737352187568027660191 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi17XStage164.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi17XStage166.value0 = Cryptopals.SchoofPsi17XStage165.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi17XStage166.value0 = base ^ 913946965294629474704375136055320382 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi17XStage165.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi17XStage167.value0 = Cryptopals.SchoofPsi17XStage166.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi17XStage167.value0 = base ^ 1827893930589258949408750272110640764 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi17XStage166.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi17XStage168.value0 = Cryptopals.SchoofPsi17XStage167.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi17XStage168.value0 = base ^ 1827893930589258949408750272110640765 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi17XStage167.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi17XStage169.value0 = Cryptopals.SchoofPsi17XStage168.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi17XStage169.value0 = base ^ 3655787861178517898817500544221281530 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi17XStage168.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi17XStage170.value0 = Cryptopals.SchoofPsi17XStage169.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi17XStage170.value0 = base ^ 7311575722357035797635001088442563060 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi17XStage169.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi17XStage171.value0 = Cryptopals.SchoofPsi17XStage170.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi17XStage171.value0 = base ^ 14623151444714071595270002176885126120 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi17XStage170.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi17XStage172.value0 = Cryptopals.SchoofPsi17XStage171.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi17XStage172.value0 = base ^ 29246302889428143190540004353770252240 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi17XStage171.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi17XStage173.value0 = Cryptopals.SchoofPsi17XStage172.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi17XStage173.value0 = base ^ 29246302889428143190540004353770252241 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi17XStage172.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi17XStage174.value0 = Cryptopals.SchoofPsi17XStage173.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi17XStage174.value0 = base ^ 58492605778856286381080008707540504482 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi17XStage173.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi17XStage175.value0 = Cryptopals.SchoofPsi17XStage174.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi17XStage175.value0 = base ^ 58492605778856286381080008707540504483 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi17XStage174.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi17XStage175.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi17XBlock10
