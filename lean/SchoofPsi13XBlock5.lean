import SchoofPsi13XStage80
import SchoofPsi13XStage81
import SchoofPsi13XStage82
import SchoofPsi13XStage83
import SchoofPsi13XStage84
import SchoofPsi13XStage85
import SchoofPsi13XStage86
import SchoofPsi13XStage87
import SchoofPsi13XStage88
import SchoofPsi13XStage89
import SchoofPsi13XStage90
import SchoofPsi13XStage91
import SchoofPsi13XStage92
import SchoofPsi13XStage93
import SchoofPsi13XStage94
import SchoofPsi13XStage95

namespace Cryptopals.SchoofPsi13XBlock5
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi13FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi13XStage80.value0 = base ^ 3170890512988707840) :
    denote Cryptopals.SchoofPsi13XStage95.value1 =
      base ^ 12987967541201747319297 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi13XStage81.value0 = Cryptopals.SchoofPsi13XStage80.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi13XStage81.value0 = base ^ 3170890512988707841 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi13XStage80.ladder denote base mulMeaning baseMeaning h0
  have boundary2 : Cryptopals.SchoofPsi13XStage82.value0 = Cryptopals.SchoofPsi13XStage81.value1 := by decide
  have h2 : denote Cryptopals.SchoofPsi13XStage82.value0 = base ^ 6341781025977415682 := by
    rw [boundary2]
    exact Cryptopals.SchoofPsi13XStage81.ladder denote base mulMeaning baseMeaning h1
  have boundary3 : Cryptopals.SchoofPsi13XStage83.value0 = Cryptopals.SchoofPsi13XStage82.value1 := by decide
  have h3 : denote Cryptopals.SchoofPsi13XStage83.value0 = base ^ 6341781025977415683 := by
    rw [boundary3]
    exact Cryptopals.SchoofPsi13XStage82.ladder denote base mulMeaning baseMeaning h2
  have boundary4 : Cryptopals.SchoofPsi13XStage84.value0 = Cryptopals.SchoofPsi13XStage83.value1 := by decide
  have h4 : denote Cryptopals.SchoofPsi13XStage84.value0 = base ^ 12683562051954831366 := by
    rw [boundary4]
    exact Cryptopals.SchoofPsi13XStage83.ladder denote base mulMeaning baseMeaning h3
  have boundary5 : Cryptopals.SchoofPsi13XStage85.value0 = Cryptopals.SchoofPsi13XStage84.value1 := by decide
  have h5 : denote Cryptopals.SchoofPsi13XStage85.value0 = base ^ 25367124103909662732 := by
    rw [boundary5]
    exact Cryptopals.SchoofPsi13XStage84.ladder denote base mulMeaning baseMeaning h4
  have boundary6 : Cryptopals.SchoofPsi13XStage86.value0 = Cryptopals.SchoofPsi13XStage85.value1 := by decide
  have h6 : denote Cryptopals.SchoofPsi13XStage86.value0 = base ^ 25367124103909662733 := by
    rw [boundary6]
    exact Cryptopals.SchoofPsi13XStage85.ladder denote base mulMeaning baseMeaning h5
  have boundary7 : Cryptopals.SchoofPsi13XStage87.value0 = Cryptopals.SchoofPsi13XStage86.value1 := by decide
  have h7 : denote Cryptopals.SchoofPsi13XStage87.value0 = base ^ 50734248207819325466 := by
    rw [boundary7]
    exact Cryptopals.SchoofPsi13XStage86.ladder denote base mulMeaning baseMeaning h6
  have boundary8 : Cryptopals.SchoofPsi13XStage88.value0 = Cryptopals.SchoofPsi13XStage87.value1 := by decide
  have h8 : denote Cryptopals.SchoofPsi13XStage88.value0 = base ^ 101468496415638650932 := by
    rw [boundary8]
    exact Cryptopals.SchoofPsi13XStage87.ladder denote base mulMeaning baseMeaning h7
  have boundary9 : Cryptopals.SchoofPsi13XStage89.value0 = Cryptopals.SchoofPsi13XStage88.value1 := by decide
  have h9 : denote Cryptopals.SchoofPsi13XStage89.value0 = base ^ 202936992831277301864 := by
    rw [boundary9]
    exact Cryptopals.SchoofPsi13XStage88.ladder denote base mulMeaning baseMeaning h8
  have boundary10 : Cryptopals.SchoofPsi13XStage90.value0 = Cryptopals.SchoofPsi13XStage89.value1 := by decide
  have h10 : denote Cryptopals.SchoofPsi13XStage90.value0 = base ^ 405873985662554603728 := by
    rw [boundary10]
    exact Cryptopals.SchoofPsi13XStage89.ladder denote base mulMeaning baseMeaning h9
  have boundary11 : Cryptopals.SchoofPsi13XStage91.value0 = Cryptopals.SchoofPsi13XStage90.value1 := by decide
  have h11 : denote Cryptopals.SchoofPsi13XStage91.value0 = base ^ 811747971325109207456 := by
    rw [boundary11]
    exact Cryptopals.SchoofPsi13XStage90.ladder denote base mulMeaning baseMeaning h10
  have boundary12 : Cryptopals.SchoofPsi13XStage92.value0 = Cryptopals.SchoofPsi13XStage91.value1 := by decide
  have h12 : denote Cryptopals.SchoofPsi13XStage92.value0 = base ^ 1623495942650218414912 := by
    rw [boundary12]
    exact Cryptopals.SchoofPsi13XStage91.ladder denote base mulMeaning baseMeaning h11
  have boundary13 : Cryptopals.SchoofPsi13XStage93.value0 = Cryptopals.SchoofPsi13XStage92.value1 := by decide
  have h13 : denote Cryptopals.SchoofPsi13XStage93.value0 = base ^ 3246991885300436829824 := by
    rw [boundary13]
    exact Cryptopals.SchoofPsi13XStage92.ladder denote base mulMeaning baseMeaning h12
  have boundary14 : Cryptopals.SchoofPsi13XStage94.value0 = Cryptopals.SchoofPsi13XStage93.value1 := by decide
  have h14 : denote Cryptopals.SchoofPsi13XStage94.value0 = base ^ 6493983770600873659648 := by
    rw [boundary14]
    exact Cryptopals.SchoofPsi13XStage93.ladder denote base mulMeaning baseMeaning h13
  have boundary15 : Cryptopals.SchoofPsi13XStage95.value0 = Cryptopals.SchoofPsi13XStage94.value1 := by decide
  have h15 : denote Cryptopals.SchoofPsi13XStage95.value0 = base ^ 12987967541201747319296 := by
    rw [boundary15]
    exact Cryptopals.SchoofPsi13XStage94.ladder denote base mulMeaning baseMeaning h14
  exact Cryptopals.SchoofPsi13XStage95.ladder denote base mulMeaning baseMeaning h15
end Cryptopals.SchoofPsi13XBlock5
