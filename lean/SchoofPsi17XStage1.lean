import SchoofPsi17FastProof

/-! Kernel-checked X ladder products 2–2. Generated from the manual quotient route. -/
namespace Cryptopals.SchoofPsi17XStage1
set_option maxRecDepth 32768
set_option maxHeartbeats 0
private def mulMod (left right : List Int) : List Int :=
  Cryptopals.SchoofPsi17FastProof.mulMod left right
def value0 : List Int := [0, 0, 1]

def value1 : List Int := [0, 0, 0, 0, 1]
theorem step2 : mulMod value0 value0 = value1 := by
  decide +kernel

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi17FastProof.mulMod left right) =
        denote left * denote right)
    (_baseMeaning : denote [0, 1] = base)
    (start : denote value0 = base ^ 2) :
    denote value1 = base ^ 4 := by
  have h0 := start
  have h1 : denote value1 = base ^ 4 := by
    calc
      denote value1 = denote (Cryptopals.SchoofPsi17FastProof.mulMod value0 value0) :=
        (congrArg denote step2).symm
      _ = denote value0 * denote value0 := mulMeaning value0 value0
      _ = base ^ 2 * base ^ 2 := by rw [h0]
      _ = base ^ 4 := by
        calc
          _ = base ^ (2 + 2) := (pow_add base 2 2).symm
          _ = base ^ 4 := by rfl
  exact h1

end Cryptopals.SchoofPsi17XStage1
