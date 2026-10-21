import SchoofPsi17SevenData

/-! The second Bézout input is exactly the published Ψ₇ source array. -/
namespace Cryptopals.SchoofPsi17SevenSource

open Cryptopals.SchoofPsi17SevenData

theorem checked :
    lowerProduct = Cryptopals.SchoofPsi7PublishedData.coefficients := by
  decide

end Cryptopals.SchoofPsi17SevenSource
