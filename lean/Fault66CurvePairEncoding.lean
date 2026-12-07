import Fault66SourcePairEnvelope
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! For every nonzero scalar multiple of the certified prime-order base
point, bounded coefficient pairs encode injectively as actual curve-point
pairs. Consequently the source-shaped clear and fault inputs remain distinct
after curve multiplication, not just as integer coefficient pairs. -/
namespace Cryptopals.Fault66CurvePairEncoding

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66SourcePairEnvelope

private abbrev order : Nat := challenge60Order

theorem scalar_point_prime_order (key : Fin (order - 1)) :
    addOrderOf (scalarPoint key) = order := by
  have size : key.val + 1 < order := by
    have bound := key.isLt
    have positive : 0 < order := by decide
    omega
  change addOrderOf
    (Cryptopals.Fault66GeneratorCandidates.candidate key.val) = order
  exact Cryptopals.Fault66GeneratorCandidates.candidate_prime_order
    key.val size

theorem bounded_input_pair_injective (key : Fin (order - 1))
    (first second : Nat × Nat)
    (firstLeft : first.1 < order) (firstRight : first.2 < order)
    (secondLeft : second.1 < order) (secondRight : second.2 < order)
    (same : inputPair first key = inputPair second key) :
    first = second := by
  have orderPoint := scalar_point_prime_order key
  have leftEq :
      first.1 • scalarPoint key = second.1 • scalarPoint key :=
    congrArg Prod.fst same
  have rightEq :
      first.2 • scalarPoint key = second.2 • scalarPoint key :=
    congrArg Prod.snd same
  have leftCongruent := (nsmul_eq_nsmul_iff_modEq).mp leftEq
  have rightCongruent := (nsmul_eq_nsmul_iff_modEq).mp rightEq
  rw [orderPoint] at leftCongruent rightCongruent
  have leftEqual : first.1 = second.1 := by
    simpa only [Nat.ModEq, Nat.mod_eq_of_lt firstLeft,
      Nat.mod_eq_of_lt secondLeft] using leftCongruent
  have rightEqual : first.2 = second.2 := by
    simpa only [Nat.ModEq, Nat.mod_eq_of_lt firstRight,
      Nat.mod_eq_of_lt secondRight] using rightCongruent
  exact Prod.ext leftEqual rightEqual

theorem proposed_input_pairs_injective (key : Fin (order - 1))
    (known fullBits : List Bool)
    (knownLength : known.length ≤ 122)
    (canonical : Cryptopals.FaultOracle.coefficient 1 fullBits < order) :
    Set.InjOn (fun test => inputPair test key)
      (↑(proposedPairs known fullBits).toFinset : Set (Nat × Nat)) := by
  intro first firstMember second secondMember same
  have firstRange := proposed_pair_left_range known fullBits knownLength
    canonical first (by simpa using firstMember)
  have secondRange := proposed_pair_left_range known fullBits knownLength
    canonical second (by simpa using secondMember)
  have firstRight := proposed_pair_right_le_left known fullBits
    first (by simpa using firstMember)
  have secondRight := proposed_pair_right_le_left known fullBits
    second (by simpa using secondMember)
  exact bounded_input_pair_injective key first second
    firstRange.2 (lt_of_le_of_lt firstRight firstRange.2)
    secondRange.2 (lt_of_le_of_lt secondRight secondRange.2) same

theorem source_target_actual_fresh (key : Fin (order - 1))
    (known later : List Bool) (actual targeted next : Bool)
    (different : actual ≠ targeted)
    (knownLength : known.length ≤ 122)
    (canonical : Cryptopals.FaultOracle.coefficient 1
      (known ++ actual :: next :: later) < order) :
    let fullBits := known ++ actual :: next :: later
    let clear := (requiredClearPairs known fullBits targeted).toFinset
    let target := targetedPair
      (Cryptopals.FaultOracle.coefficient 1 known) targeted
    inputPair target key ∉ clear.image (fun pair => inputPair pair key) ∧
      (clear.image (fun pair => inputPair pair key)).card = clear.card := by
  dsimp
  let fullBits := known ++ actual :: next :: later
  let clear := (requiredClearPairs known fullBits targeted).toFinset
  let proposed := (proposedPairs known fullBits).toFinset
  let target := targetedPair
    (Cryptopals.FaultOracle.coefficient 1 known) targeted
  have injective := proposed_input_pairs_injective key known fullBits
    knownLength canonical
  have subset : (↑clear : Set (Nat × Nat)) ⊆ (↑proposed : Set (Nat × Nat)) := by
    intro pair membership
    exact required_clear_subset_proposed known fullBits targeted
      (by simpa [clear] using membership)
  have clearInjective :
      Set.InjOn (fun pair => inputPair pair key) (↑clear : Set (Nat × Nat)) :=
    injective.mono subset
  have targetMember : target ∈ proposed := by
    exact targeted_pair_in_proposed known fullBits targeted
  have absent : target ∉ clear := by
    simpa [clear, target, fullBits] using
      targeted_pair_absent_from_required_clear known later
        actual targeted next different
  constructor
  · intro member
    obtain ⟨prior, priorMember, equal⟩ := Finset.mem_image.mp member
    have same := injective (subset priorMember) targetMember equal
    rw [same] at priorMember
    exact absent priorMember
  · exact Finset.card_image_of_injOn clearInjective

end Cryptopals.Fault66CurvePairEncoding
