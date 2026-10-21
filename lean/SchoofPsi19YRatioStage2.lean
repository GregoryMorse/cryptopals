import SchoofPsi19FastProof

/-! Kernel-checked YRatio ladder products 3–3. Generated from the manual quotient route. -/
namespace Cryptopals.SchoofPsi19YRatioStage2
set_option maxRecDepth 32768
set_option maxHeartbeats 0
private def mulMod (left right : List Int) : List Int :=
  Cryptopals.SchoofPsi19FastProof.mulMod left right
def value0 : List Int := [16185741349640501663843804176, 233970423114879555867269718411024910829, 6896534752026356799431256, 233970423115425112519506531079185516933, 233970423115425145460833402313102786222, 1222862917877603112, 233970423115425145524317363143066432985, 233970423115425145524320021964827430421, 54208155606, 45117304, 233970423115425145524320034830161637729, 0, 1]

def value1 : List Int := [182564253234275201070036680381265376, 233962730760920022127701784743008353053, 129647106230724064888502918355760, 233970422103816311081093809578147182053, 1875464446492606012481537110, 26724072163458067431656029, 233970423115424966150333602799342933173, 45347594693762283725, 3057157294694007780, 233970423115425145524312719496447984183, 233970423115425145524320013387937705413, 90346926010, 56396630, 233970423115425145524320034830161542678, 0, 1]
theorem step3 : mulMod value0 [11279326, 233970423115425145524320034830161922882, 0, 1] = value1 := by
  decide +kernel

theorem ladder
    {E : Type*} [CommMonoid E] (denote : List Int → E) (base : E)
    (mulMeaning : ∀ left right,
      denote (Cryptopals.SchoofPsi19FastProof.mulMod left right) =
        denote left * denote right)
    (baseMeaning : denote [11279326, 233970423115425145524320034830161922882, 0, 1] = base)
    (start : denote value0 = base ^ 4) :
    denote value1 = base ^ 5 := by
  have h0 := start
  have h1 : denote value1 = base ^ 5 := by
    calc
      denote value1 = denote (Cryptopals.SchoofPsi19FastProof.mulMod value0 [11279326, 233970423115425145524320034830161922882, 0, 1]) :=
        (congrArg denote step3).symm
      _ = denote value0 * denote [11279326, 233970423115425145524320034830161922882, 0, 1] := mulMeaning value0 [11279326, 233970423115425145524320034830161922882, 0, 1]
      _ = base ^ 4 * base := by rw [h0, baseMeaning]
      _ = base ^ 5 := by
        calc
          _ = base ^ (4 + 1) := (pow_succ base 4).symm
          _ = base ^ 5 := by rfl
  exact h1

end Cryptopals.SchoofPsi19YRatioStage2
