import SchoofPsi5XStage0
import SchoofPsi5XStage1
import SchoofPsi5XStage2
import SchoofPsi5XStage3
import SchoofPsi5XStage4
import SchoofPsi5XStage5
import SchoofPsi5XStage6
import SchoofPsi5XStage7
import SchoofPsi5YRatioStage0
import SchoofPsi5YRatioStage1
import SchoofPsi5YRatioStage2
import SchoofPsi5YRatioStage3
import SchoofPsi5YRatioStage4
import SchoofPsi5YRatioStage5
import SchoofPsi5YRatioStage6
import SchoofPsi5YRatioStage7

/-! Complete binary powers from individually kernel-checked products. -/
namespace Cryptopals.SchoofPsi5SquareStages

theorem x_ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi5SquareCompute.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base) :
    denote Cryptopals.SchoofPsi5XStage7.value46 =
      base ^ 54742158892811069259646394892485938356899692829120562195447315462590613592489 := by
  have h0 : denote Cryptopals.SchoofPsi5XStage0.value0 = base ^ 1 := by
    simpa only [Cryptopals.SchoofPsi5XStage0.value0, pow_one] using baseMeaning
  have h1 : denote Cryptopals.SchoofPsi5XStage1.value0 = base ^ 8121998098 := by
    rw [Cryptopals.SchoofPsi5XStage1.boundary]
    exact Cryptopals.SchoofPsi5XStage0.ladder denote base mulMeaning baseMeaning h0
  have h2 : denote Cryptopals.SchoofPsi5XStage2.value0 = base ^ 69767432424051803266 := by
    rw [Cryptopals.SchoofPsi5XStage2.boundary]
    exact Cryptopals.SchoofPsi5XStage1.ladder denote base mulMeaning baseMeaning h1
  have h3 : denote Cryptopals.SchoofPsi5XStage3.value0 = base ^ 149824420293596249420594526462 := by
    rw [Cryptopals.SchoofPsi5XStage3.boundary]
    exact Cryptopals.SchoofPsi5XStage2.ladder denote base mulMeaning baseMeaning h2
  have h4 : denote Cryptopals.SchoofPsi5XStage4.value0 = base ^ 643490985303154609489712440033968053889 := by
    rw [Cryptopals.SchoofPsi5XStage4.boundary]
    exact Cryptopals.SchoofPsi5XStage3.ladder denote base mulMeaning baseMeaning h3
  have h5 : denote Cryptopals.SchoofPsi5XStage5.value0 = base ^ 22110181897182925547119729427122031364499792155176 := by
    rw [Cryptopals.SchoofPsi5XStage5.boundary]
    exact Cryptopals.SchoofPsi5XStage4.ladder denote base mulMeaning baseMeaning h4
  have h6 : denote Cryptopals.SchoofPsi5XStage6.value0 = base ^ 11870313519626487469310268110732242513951607838160306811257 := by
    rw [Cryptopals.SchoofPsi5XStage6.boundary]
    exact Cryptopals.SchoofPsi5XStage5.ladder denote base mulMeaning baseMeaning h5
  have h7 : denote Cryptopals.SchoofPsi5XStage7.value0 = base ^ 50982608360062417816041405212586688210162979391515778559676665312229 := by
    rw [Cryptopals.SchoofPsi5XStage7.boundary]
    exact Cryptopals.SchoofPsi5XStage6.ladder denote base mulMeaning baseMeaning h6
  exact Cryptopals.SchoofPsi5XStage7.ladder denote base mulMeaning baseMeaning h7
theorem yratio_ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi5SquareCompute.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base) :
    denote Cryptopals.SchoofPsi5YRatioStage7.value44 =
      base ^ 27371079446405534629823197446242969178449846414560281097723657731295306796244 := by
  have h0 : denote Cryptopals.SchoofPsi5YRatioStage0.value0 = base ^ 1 := by
    simpa only [Cryptopals.SchoofPsi5YRatioStage0.value0, pow_one] using baseMeaning
  have h1 : denote Cryptopals.SchoofPsi5YRatioStage1.value0 = base ^ 8121998098 := by
    rw [Cryptopals.SchoofPsi5YRatioStage1.boundary]
    exact Cryptopals.SchoofPsi5YRatioStage0.ladder denote base mulMeaning baseMeaning h0
  have h2 : denote Cryptopals.SchoofPsi5YRatioStage2.value0 = base ^ 69767432424051803266 := by
    rw [Cryptopals.SchoofPsi5YRatioStage2.boundary]
    exact Cryptopals.SchoofPsi5YRatioStage1.ladder denote base mulMeaning baseMeaning h1
  have h3 : denote Cryptopals.SchoofPsi5YRatioStage3.value0 = base ^ 149824420293596249420594526462 := by
    rw [Cryptopals.SchoofPsi5YRatioStage3.boundary]
    exact Cryptopals.SchoofPsi5YRatioStage2.ladder denote base mulMeaning baseMeaning h2
  have h4 : denote Cryptopals.SchoofPsi5YRatioStage4.value0 = base ^ 643490985303154609489712440033968053889 := by
    rw [Cryptopals.SchoofPsi5YRatioStage4.boundary]
    exact Cryptopals.SchoofPsi5YRatioStage3.ladder denote base mulMeaning baseMeaning h3
  have h5 : denote Cryptopals.SchoofPsi5YRatioStage5.value0 = base ^ 22110181897182925547119729427122031364499792155176 := by
    rw [Cryptopals.SchoofPsi5YRatioStage5.boundary]
    exact Cryptopals.SchoofPsi5YRatioStage4.ladder denote base mulMeaning baseMeaning h4
  have h6 : denote Cryptopals.SchoofPsi5YRatioStage6.value0 = base ^ 11870313519626487469310268110732242513951607838160306811257 := by
    rw [Cryptopals.SchoofPsi5YRatioStage6.boundary]
    exact Cryptopals.SchoofPsi5YRatioStage5.ladder denote base mulMeaning baseMeaning h5
  have h7 : denote Cryptopals.SchoofPsi5YRatioStage7.value0 = base ^ 50982608360062417816041405212586688210162979391515778559676665312229 := by
    rw [Cryptopals.SchoofPsi5YRatioStage7.boundary]
    exact Cryptopals.SchoofPsi5YRatioStage6.ladder denote base mulMeaning baseMeaning h6
  exact Cryptopals.SchoofPsi5YRatioStage7.ladder denote base mulMeaning baseMeaning h7
end Cryptopals.SchoofPsi5SquareStages
