import SEAElkiesReachedAddAllBounds
import SEAElkiesReachedRootNormalization

set_option autoImplicit false

/-! A valid recursive component stays valid when its inherited signed root
is reduced modulo the new factor. This closes the adder's array bound for
the effective root read by the Python constructor and C# Y getter. -/
namespace Cryptopals.SEAElkiesReachedNormalizedValid

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesReachedRootNormalization SEAElkiesReachedTrajectory
open SEAElkiesReachedAddAllBounds
open SchoofTorsionRing SchoofPairProjective
open SEAElkiesArrayReification SEAElkiesComponentReification
open SEAElkiesLeafTranscript SEAElkiesIncrementalBaseChange

theorem root_square_remainder_divisible {F : Type*} [Field F]
    (modulus root f : F[X]) (square : modulus ∣ root ^ 2 - f) :
    modulus ∣ (root %ₘ modulus) ^ 2 - f := by
  have difference : modulus ∣ (root %ₘ modulus) ^ 2 - root ^ 2 := by
    refine ⟨(modulus * (root /ₘ modulus) - 2 * root) *
      (root /ₘ modulus), ?_⟩
    rw [Polynomial.modByMonic_eq_sub_mul_div]
    ring
  convert dvd_add difference square using 1; ring

theorem valid_normalizeComponent {F : Type*} [Field F]
    (original f : F[X]) (component : RuntimeComponent F)
    (valid : Valid original f component) :
    Valid original f (normalizeComponent component) := by
  refine ⟨valid.monic, valid.positive, valid.divides, ?_⟩
  intro root selected
  cases chosen : component.yRoot with
  | none => simp [normalizeComponent, chosen] at selected
  | some inherited =>
      have equal : inherited %ₘ component.modulus = root := by
        simpa [normalizeComponent, chosen] using selected
      rw [← equal]
      exact root_square_remainder_divisible component.modulus inherited f
        (valid.sign inherited chosen)

theorem normalized_add_array_bounds (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (a : ZMod p) (steps : Nat) :
    let normalized := normalizeComponent component
    let arrays := reifyValidComponent p original curve normalized
      (valid_normalizeComponent original curve component valid)
    let left := qincrement normalized.modulus curve a
      (componentBase normalized) steps
    let right := componentBase normalized
    ((canonicalPair p left.z).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p left.z).timesY.length ≤ arrays.initial.length) ∧
    ((canonicalPair p right.z).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p right.z).timesY.length ≤ arrays.initial.length) ∧
    ((canonicalPair p (qcrossX normalized.modulus curve left right)).constant.length ≤
        arrays.initial.length ∧
      (canonicalPair p (qcrossX normalized.modulus curve left right)).timesY.length ≤
        arrays.initial.length) ∧
    ((canonicalPair p (qcrossY normalized.modulus curve left right)).constant.length ≤
        arrays.initial.length ∧
      (canonicalPair p (qcrossY normalized.modulus curve left right)).timesY.length ≤
        arrays.initial.length) ∧
    ((canonicalPair p left.y).constant.length ≤ arrays.initial.length ∧
      (canonicalPair p left.y).timesY.length ≤ arrays.initial.length) := by
  exact reached_add_array_bounds p original curve
    (normalizeComponent component)
    (valid_normalizeComponent original curve component valid)
    (normalizedComponent_rootNormalized component valid.monic) a steps

theorem normalizeComponent_weight_eq {F : Type*} [Field F]
    (component : RuntimeComponent F) :
    SchoofSplitComplexity.weight (normalizeComponent component) =
      SchoofSplitComplexity.weight component := by
  cases selected : component.yRoot <;>
    simp [SchoofSplitComplexity.weight, normalizeComponent, selected]

theorem preserved_normalizeSplit {F : Type*} [Field F]
    (original f : F[X]) {parent : RuntimeComponent F}
    (children : RuntimeSplit f parent)
    (preserved : SchoofIntegerSplitInvariant.Preserved original f children) :
    SchoofIntegerSplitInvariant.Preserved original f
      (normalizeSplit children) := by
  rcases preserved with ⟨leftValid, rightValid, weightEq⟩
  refine ⟨valid_normalizeComponent original f children.left leftValid,
    valid_normalizeComponent original f children.right rightValid, ?_⟩
  change SchoofSplitComplexity.weight (normalizeComponent children.left) +
    SchoofSplitComplexity.weight (normalizeComponent children.right) =
      SchoofSplitComplexity.weight (normalizeComponent parent)
  simpa only [normalizeComponent_weight_eq] using weightEq

end Cryptopals.SEAElkiesReachedNormalizedValid
