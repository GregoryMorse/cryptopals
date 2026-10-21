import SchoofPsi17FastProof

/-! Kernel-checked X ladder products 5–5. Generated from the manual quotient route. -/
namespace Cryptopals.SchoofPsi17XStage4
set_option maxRecDepth 32768
set_option maxHeartbeats 0
private def mulMod (left right : List Int) : List Int :=
  Cryptopals.SchoofPsi17FastProof.mulMod left right
def value0 : List Int := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

def value1 : List Int := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
theorem step5 : mulMod value0 [0, 1] = value1 := by
  decide +kernel

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [0, 1] = base)
    (start : denote value0 = base ^ 10) :
    denote value1 = base ^ 11 := by
  have h0 := start
  have h1 : denote value1 = base ^ 11 := by
    calc
      denote value1 = denote (Cryptopals.SchoofPsi17FastProof.mulMod value0 [0, 1]) :=
        (congrArg denote step5).symm
      _ = denote value0 * denote [0, 1] := mulMeaning value0 [0, 1]
      _ = base ^ 10 * base := by rw [h0, baseMeaning]
      _ = base ^ 11 := by
        calc
          _ = base ^ (10 + 1) := (pow_succ base 10).symm
          _ = base ^ 11 := by rfl
  exact h1

end Cryptopals.SchoofPsi17XStage4
