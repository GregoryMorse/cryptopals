import Fault66ActualPairOutcomeCount
import Fault66CurvePairEncoding
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! The ideal finite assignment count is transported to the actual curve
point-pair inputs in one source-shaped challenge-66 trial. It uses the
certified prime-order candidate, the classifier/victim pair envelope, and
the proof that the wrong-branch target is not required clear. It does not
identify deterministic SHA-256 with a random oracle. -/
namespace Cryptopals.Fault66SourceOutcomeMass

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66ActualPairOutcomeCount

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

theorem source_curve_pair_assignment_count
    (key : Fin (order - 1))
    (known later : List Bool) (actual targeted next : Bool)
    (different : actual ≠ targeted)
    (knownLength : known.length ≤ 122)
    (canonical : Cryptopals.FaultOracle.coefficient 1
      (known ++ actual :: next :: later) < order) :
    let fullBits := known ++ actual :: next :: later
    let clearCoefficients :=
      (requiredClearPairs known fullBits targeted).toFinset
    let actualClear : Finset (Point × Point) :=
      clearCoefficients.image (fun pair => inputPair pair key)
    let actualTarget := inputPair
      (targetedPair (Cryptopals.FaultOracle.coefficient 1 known) targeted) key
    Fintype.card (GoodPairAssignment actualClear actualTarget) =
        Cryptopals.Fault66IdealPerPointNumerics.idealSuccessMass
          clearCoefficients.card ∧
      Fintype.card (PairInput actualClear actualTarget →
        Cryptopals.Fault66IdealOutcomeCount.Sample) =
        Cryptopals.Fault66IdealPerPointNumerics.idealTotalMass
          clearCoefficients.card := by
  dsimp
  have pairFacts := Cryptopals.Fault66CurvePairEncoding.source_target_actual_fresh
    key known later actual targeted next different knownLength canonical
  have counted := actual_pair_mass_is_ideal
    ((requiredClearPairs known
      (known ++ actual :: next :: later) targeted).toFinset.image
        (fun pair => inputPair pair key))
    (inputPair (targetedPair
      (Cryptopals.FaultOracle.coefficient 1 known) targeted) key)
    pairFacts.1
  simpa only [pairFacts.2] using counted

end Cryptopals.Fault66SourceOutcomeMass
