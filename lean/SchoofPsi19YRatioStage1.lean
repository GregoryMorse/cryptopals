import SchoofPsi19FastProof

/-! Kernel-checked YRatio ladder products 2–2. Generated from the manual quotient route. -/
namespace Cryptopals.SchoofPsi19YRatioStage1
set_option maxRecDepth 32768
set_option maxHeartbeats 0
private def mulMod (left right : List Int) : List Int :=
  Cryptopals.SchoofPsi19FastProof.mulMod left right
def value0 : List Int := [127223195014276, 233970423115425145524320032685939586681, 9034692601, 22558652, 233970423115425145524320034830161827831, 0, 1]

def value1 : List Int := [16185741349640501663843804176, 233970423114879555867269718411024910829, 6896534752026356799431256, 233970423115425112519506531079185516933, 233970423115425145460833402313102786222, 1222862917877603112, 233970423115425145524317363143066432985, 233970423115425145524320021964827430421, 54208155606, 45117304, 233970423115425145524320034830161637729, 0, 1]
theorem step2 : mulMod value0 value0 = value1 := by
  decide +kernel

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi19FastProof.mulMod left right) =
        denote left * denote right)
    (_baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote value0 = base ^ 2) :
    denote value1 = base ^ 4 := by
  have h0 := start
  have h1 : denote value1 = base ^ 4 := by
    calc
      denote value1 = denote (Cryptopals.SchoofPsi19FastProof.mulMod value0 value0) :=
        (congrArg denote step2).symm
      _ = denote value0 * denote value0 := mulMeaning value0 value0
      _ = base ^ 2 * base ^ 2 := by rw [h0]
      _ = base ^ 4 := by
        calc
          _ = base ^ (2 + 2) := (pow_add base 2 2).symm
          _ = base ^ 4 := by rfl
  exact h1

end Cryptopals.SchoofPsi19YRatioStage1
