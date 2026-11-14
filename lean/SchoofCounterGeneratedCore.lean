import SchoofCounterGeneratedOddInputs
import SchoofGeneratedSearchPrice

set_option autoImplicit false
set_option Elab.async false

/-! Both original classical counter policies now generate their own
certified inputs. Once-only root/core/CRT and selection administration
come from the existing counter; extra work is the actual raw search sum
or the separately executed odd preselector, never both. -/
namespace Cryptopals.SchoofCounterGeneratedCore

open SchoofCounterSelectedWork
open SchoofCounterGeneratedCandidates (bound)
open SchoofOddSelectorPublic (curveCutoff)

variable {p height : Nat} [Fact (Nat.Prime p)]

def inputs (config : Configuration p height) : List Nat :=
  if config.oddOnly then SchoofCounterGeneratedOddInputs.inputs config else SchoofCounterGeneratedCandidates.inputs config

theorem prime (config : Configuration p height)
    (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) : ∀ q ∈ inputs config, Nat.Prime q := by
  by_cases odd : config.oddOnly = true
  · simpa only [inputs, ite_eq_left odd] using SchoofCounterGeneratedOddInputs.prime config room
  · simpa only [inputs, ite_eq_right odd] using SchoofCounterGeneratedCandidates.prime config room

theorem distinct (config : Configuration p height)
    (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) : (inputs config).Nodup := by
  by_cases odd : config.oddOnly = true
  · simpa only [inputs, ite_eq_left odd] using SchoofCounterGeneratedOddInputs.distinct config room
  · simpa only [inputs, ite_eq_right odd] using SchoofCounterGeneratedCandidates.distinct config room

theorem wide (config : Configuration p height)
    (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    2*bound config < ((inputs config).filter (fun q => q ≠ p)).prod := by
  by_cases odd : config.oddOnly = true
  · simpa only [inputs, ite_eq_left odd] using SchoofCounterGeneratedOddInputs.wide config room
  · simpa only [inputs, ite_eq_right odd] using SchoofCounterGeneratedCandidates.wide config room

def extraWork (config : Configuration p height) : Nat :=
  if config.oddOnly then (SchoofCounterGeneratedOddInputs.report config).work else (SchoofCounterGeneratedCandidates.report config).searchWork

def extraBudget (config : Configuration p height) : Nat :=
  if config.oddOnly then SchoofOddSelectorWork.budget config.curve.csharp p (bound config) (curveCutoff p)
  else SchoofGeneratedSearchPrice.budget config.curve.csharp (bound config) (curveCutoff p)

theorem extra_cost (config : Configuration p height)
    (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) : extraWork config ≤ extraBudget config := by
  by_cases odd : config.oddOnly = true
  · obtain ⟨values, _, _, cost⟩ := SchoofCounterGeneratedOddInputs.completed config room
    simpa only [extraWork, extraBudget, ite_eq_left odd] using cost
  · obtain ⟨values, done⟩ := SchoofCounterGeneratedCandidates.completed config room
    simpa only [extraWork, extraBudget, ite_eq_right odd, SchoofCounterGeneratedCandidates.report] using
      SchoofGeneratedSearchPrice.generated_cost config.curve.csharp p (bound config) (curveCutoff p) values done

variable (config : Configuration p height)
variable [(QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).IsElliptic]

noncomputable def count (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) : SchoofCounterBoundaryWork.Report :=
  let core := SchoofCounterBoundaryWork.count config (inputs config) (prime config room)
  { core with work := core.work+extraWork config+6 }

noncomputable def budget (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) : Nat :=
  SchoofCounterBoundaryWork.budget config (inputs config) (prime config room)+extraBudget config+6

attribute [local irreducible] SchoofCounterBoundaryWork.count SchoofCounterBoundaryWork.budget

theorem complete_cost (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    (count config room).work+(count config room).retained ≤ budget config room := by
  have core := SchoofCounterBoundaryWork.complete_cost config (inputs config) (prime config room)
  have extra := extra_cost config room
  unfold count budget
  dsimp only
  omega

theorem actual_order (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    (count config room).result = some (Nat.card
      (QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).Point : Int) := by
  simpa only [count] using SchoofCounterBoundaryWork.actual_order config (inputs config) (prime config room)
    (distinct config room) (wide config room)

end Cryptopals.SchoofCounterGeneratedCore
