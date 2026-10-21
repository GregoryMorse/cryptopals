import SchoofPsi17XStage80
import SchoofPsi17XStage81
import SchoofPsi17XStage82
import SchoofPsi17XStage83
import SchoofPsi17XStage84
import SchoofPsi17XStage85
import SchoofPsi17XStage86
import SchoofPsi17XStage87
import SchoofPsi17XStage88
import SchoofPsi17XStage89
import SchoofPsi17XStage90
import SchoofPsi17XStage91
import SchoofPsi17XStage92
import SchoofPsi17XStage93
import SchoofPsi17XStage94
import SchoofPsi17XStage95

namespace Cryptopals.SchoofPsi17XBlock5
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi17XStage80.value0 = base ^ 3170890512988707840) :
    denote Cryptopals.SchoofPsi17XStage95.value1 =
      base ^ 12987967541201747319297 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi17XStage81.value0 = Cryptopals.SchoofPsi17XStage80.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi17XStage81.value0 = base ^ 3170890512988707841 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi17XStage80.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi17XStage82.value0 = Cryptopals.SchoofPsi17XStage81.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi17XStage82.value0 = base ^ 6341781025977415682 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi17XStage81.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi17XStage83.value0 = Cryptopals.SchoofPsi17XStage82.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi17XStage83.value0 = base ^ 6341781025977415683 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi17XStage82.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi17XStage84.value0 = Cryptopals.SchoofPsi17XStage83.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi17XStage84.value0 = base ^ 12683562051954831366 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi17XStage83.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi17XStage85.value0 = Cryptopals.SchoofPsi17XStage84.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi17XStage85.value0 = base ^ 25367124103909662732 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi17XStage84.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi17XStage86.value0 = Cryptopals.SchoofPsi17XStage85.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi17XStage86.value0 = base ^ 25367124103909662733 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi17XStage85.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi17XStage87.value0 = Cryptopals.SchoofPsi17XStage86.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi17XStage87.value0 = base ^ 50734248207819325466 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi17XStage86.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi17XStage88.value0 = Cryptopals.SchoofPsi17XStage87.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi17XStage88.value0 = base ^ 101468496415638650932 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi17XStage87.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi17XStage89.value0 = Cryptopals.SchoofPsi17XStage88.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi17XStage89.value0 = base ^ 202936992831277301864 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi17XStage88.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi17XStage90.value0 = Cryptopals.SchoofPsi17XStage89.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi17XStage90.value0 = base ^ 405873985662554603728 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi17XStage89.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi17XStage91.value0 = Cryptopals.SchoofPsi17XStage90.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi17XStage91.value0 = base ^ 811747971325109207456 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi17XStage90.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi17XStage92.value0 = Cryptopals.SchoofPsi17XStage91.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi17XStage92.value0 = base ^ 1623495942650218414912 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi17XStage91.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi17XStage93.value0 = Cryptopals.SchoofPsi17XStage92.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi17XStage93.value0 = base ^ 3246991885300436829824 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi17XStage92.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi17XStage94.value0 = Cryptopals.SchoofPsi17XStage93.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi17XStage94.value0 = base ^ 6493983770600873659648 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi17XStage93.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi17XStage95.value0 = Cryptopals.SchoofPsi17XStage94.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi17XStage95.value0 = base ^ 12987967541201747319296 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi17XStage94.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi17XStage95.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi17XBlock5
