import SchoofPsi19FastProof

/-! Kernel-checked YRatio ladder products 1–1. Generated from the manual quotient route. -/
namespace Cryptopals.SchoofPsi19YRatioStage0
set_option maxRecDepth 32768
set_option maxHeartbeats 0
private def mulMod (left right : List Int) : List Int :=
  Cryptopals.SchoofPsi19FastProof.mulMod left right
def value0 : List Int := [11279326, 233970423115425145524320034830161922882, 0, 1]

def value1 : List Int := [127223195014276, 233970423115425145524320032685939586681, 9034692601, 22558652, 233970423115425145524320034830161827831, 0, 1]
theorem step1 : mulMod value0 value0 = value1 := by
  decide +kernel

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi19FastProof.mulMod left right) =
        denote left * denote right)
    (_baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote value0 = base ^ 1) :
    denote value1 = base ^ 2 := by
  have h0 := start
  have h1 : denote value1 = base ^ 2 := by
    calc
      denote value1 = denote (Cryptopals.SchoofPsi19FastProof.mulMod value0 value0) :=
        (congrArg denote step1).symm
      _ = denote value0 * denote value0 := mulMeaning value0 value0
      _ = base ^ 1 * base ^ 1 := by rw [h0]
      _ = base ^ 2 := by
        calc
          _ = base ^ (1 + 1) := (pow_add base 1 1).symm
          _ = base ^ 2 := by rfl
  exact h1

end Cryptopals.SchoofPsi19YRatioStage0
