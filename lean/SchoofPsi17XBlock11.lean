import SchoofPsi17XStage176
import SchoofPsi17XStage177

namespace Cryptopals.SchoofPsi17XBlock11
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote Cryptopals.SchoofPsi17XStage176.value0 = base ^ 116985211557712572762160017415081008966) :
    denote Cryptopals.SchoofPsi17XStage177.value1 =
      base ^ 233970423115425145524320034830162017933 := by
  have h0 := start
  have boundary1 : Cryptopals.SchoofPsi17XStage177.value0 = Cryptopals.SchoofPsi17XStage176.value1 := by decide
  have h1 : denote Cryptopals.SchoofPsi17XStage177.value0 = base ^ 233970423115425145524320034830162017932 := by
    rw [boundary1]
    exact Cryptopals.SchoofPsi17XStage176.ladder denote base mulMeaning baseMeaning h0
  exact Cryptopals.SchoofPsi17XStage177.ladder denote base mulMeaning baseMeaning h1
end Cryptopals.SchoofPsi17XBlock11
