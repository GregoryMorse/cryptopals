import P256ScalarObservation
import P256InlineDouble

set_option autoImplicit false
set_option maxRecDepth 4096

/-! Exact finite observation certificates. A checked list is only that
list: coverage of every suffix in a signed-prefix region is a separate
obligation. The checker evaluates the complete mathematical raw API, not
an instrumentation flag or a proposed recovered secret. -/
namespace Cryptopals.P256ObservationCertificate

open P256PointAlgebra (Point)
open P256CarryFault P256ScalarGroupPrimitives P256ObservationCoordinates
open P256ScalarObservation

variable {F : Type*} [Field F] [DecidableEq F]

theorem normalize_equal_of_residues [CharP F prime] (left right : Point Nat)
    (x : left.x % prime = right.x % prime)
    (y : left.y % prime = right.y % prime)
    (z : left.z % prime = right.z % prime) :
    P256ObservationCoordinates.normalize (F := F) left = P256ObservationCoordinates.normalize right := by
  have same : imported (F := F) left = imported right := by
    apply SchoofProjective.Point.ext
    · exact (P256FieldPrimitives.decode_injective_mod _ _).2 x
    · exact (P256FieldPrimitives.decode_injective_mod _ _).2 y
    · exact (P256FieldPrimitives.decode_injective_mod _ _).2 z
  exact congrArg SchoofProjective.affine same

private theorem normalize_ordinate_residue [CharP F prime] (x y otherY z : Nat)
    (sameY : y % prime = otherY % prime) :
    P256ObservationCoordinates.normalize (F := F) (Point.mk x y z) =
      P256ObservationCoordinates.normalize (Point.mk x otherY z) :=
  normalize_equal_of_residues (F := F) (Point.mk x y z) (Point.mk x otherY z) rfl sameY rfl

theorem subtraction_ordinate_normalizes_identically [CharP F prime] (a b x z : Nat)
    (left : a < prime) (right : b < prime) :
    P256ObservationCoordinates.normalize (F := F) (Point.mk x (assemblySub a b) z) =
      P256ObservationCoordinates.normalize (Point.mk x (reducedSub a b) z) := by
  have sameY : assemblySub a b % prime = reducedSub a b % prime := by
    rw [assembly_sub_field_residue a b left right,
      Nat.mod_eq_of_lt (reduced_sub_lt_prime a b left right)]
  exact normalize_ordinate_residue (F := F) x (assemblySub a b) (reducedSub a b) z sameY

theorem triggered_subtraction_need_not_change_observation [CharP F prime] (a b x z : Nat)
    (left : a < prime) (right : b < prime) (trigger : carryTrigger a b) :
    assemblySub a b ≠ reducedSub a b ∧
      P256ObservationCoordinates.normalize (F := F) (Point.mk x (assemblySub a b) z) =
        P256ObservationCoordinates.normalize (Point.mk x (reducedSub a b) z) := by
  refine ⟨?_, subtraction_ordinate_normalizes_identically a b x z left right⟩
  rw [assembly_sub_eq_buggy a b left right]
  exact triggered_output_differs a b trigger

theorem divergent_infinity_ordinate_is_unobservable [CharP F prime] (d : Nat)
    (within : d < gap) (upper : gap ≤ 2 * d) :
    P256InlineDouble.inlineDouble (prime + d) % prime ≠ (2 * d) % prime ∧
      P256ObservationCoordinates.normalize (F := F) (Point.mk 0 (P256InlineDouble.inlineDouble (prime + d)) 0) =
        P256ObservationCoordinates.normalize (Point.mk 0 (2 * d) 0) := by
  refine ⟨P256InlineDouble.inlineDouble_noncanonical_wrong d within upper, ?_⟩
  have zero : (0 : Nat) % prime = 0 := Nat.zero_mod _
  rw [(normalize_infinity_iff _).2 zero, (normalize_infinity_iff _).2 zero]

def checkPattern {L : Type*} (candidates : List Nat) (label : Nat → L)
    (pattern : L → Bool) (outcome : Nat → Bool) : Bool :=
  candidates.all (fun scalar => outcome scalar == pattern (label scalar))

theorem check_pattern_iff {L : Type*} (candidates : List Nat) (label : Nat → L)
    (pattern : L → Bool) (outcome : Nat → Bool) :
    checkPattern candidates label pattern outcome = true ↔
      ∀ scalar ∈ candidates, outcome scalar = pattern (label scalar) := by
  simp [checkPattern, List.all_eq_true]

def survivors {L : Type*} (labels : List L) (pattern : L → Bool) (response : Bool) : List L :=
  labels.filter (fun value => pattern value == response)

theorem survivor_membership_iff {L : Type*} (labels : List L)
    (pattern : L → Bool) (response : Bool) (value : L) :
    value ∈ survivors labels pattern response ↔ value ∈ labels ∧ pattern value = response := by
  simp [survivors]

theorem checked_pattern_retains_actual_label {L : Type*}
    (candidates : List Nat) (label : Nat → L) (pattern : L → Bool)
    (outcome : Nat → Bool) (checked : checkPattern candidates label pattern outcome = true)
    (secret : Nat) (covered : secret ∈ candidates) (labels : List L)
    (included : label secret ∈ labels) :
    label secret ∈ survivors labels pattern (outcome secret) := by
  apply (survivor_membership_iff labels pattern (outcome secret) _).2
  exact ⟨included, ((check_pattern_iff candidates label pattern outcome).1 checked secret covered).symm⟩

theorem accepted_response_excludes_certified_false_label {L : Type*}
    (candidates : List Nat) (label : Nat → L) (pattern : L → Bool)
    (outcome : Nat → Bool) (checked : checkPattern candidates label pattern outcome = true)
    (secret : Nat) (covered : secret ∈ candidates) (target : L)
    (targetFalse : pattern target = false) (accepted : outcome secret = true) :
    label secret ≠ target := by
  intro same
  have exactPattern := (check_pattern_iff candidates label pattern outcome).1 checked secret covered
  rw [same, targetFalse, accepted] at exactPattern
  cases exactPattern

theorem rejected_response_excludes_certified_true_label {L : Type*}
    (candidates : List Nat) (label : Nat → L) (pattern : L → Bool)
    (outcome : Nat → Bool) (checked : checkPattern candidates label pattern outcome = true)
    (secret : Nat) (covered : secret ∈ candidates) (target : L)
    (targetTrue : pattern target = true) (rejected : outcome secret = false) :
    label secret ≠ target := by
  intro same
  have exactPattern := (check_pattern_iff candidates label pattern outcome).1 checked secret covered
  rw [same, targetTrue, rejected] at exactPattern
  cases exactPattern

def fullOutcome (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat) : Bool :=
  fullAgreement (normalizedRun input scalar) (AffinePointArithmetic.encode ((scalar : Int) • P))

def xOutcome (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat) : Bool :=
  xAgreement (normalizedRun input scalar) (AffinePointArithmetic.encode ((scalar : Int) • P))

structure Probe (b : F) (base : (AffinePointArithmetic.curve (-3) b).Point) where
  input : Point Nat
  inputBound : P256TableRaw.IntegerBound input
  multiplier : Nat
  inputRep : Rep b input ((multiplier : Int) • base)

def sharedFullResponse (b : F) (base : (AffinePointArithmetic.curve (-3) b).Point)
    (probe : Probe b base) (publicPoint : (AffinePointArithmetic.curve (-3) b).Point)
    (secret : Nat) : Bool :=
  fullAgreement (normalizedRun probe.input secret)
    (AffinePointArithmetic.encode ((probe.multiplier : Int) • publicPoint))

def sharedXResponse (b : F) (base : (AffinePointArithmetic.curve (-3) b).Point)
    (probe : Probe b base) (publicPoint : (AffinePointArithmetic.curve (-3) b).Point)
    (secret : Nat) : Bool :=
  xAgreement (normalizedRun probe.input secret)
    (AffinePointArithmetic.encode ((probe.multiplier : Int) • publicPoint))

theorem shared_full_response_eq_simulation (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (secret : Nat) (publicPoint : (AffinePointArithmetic.curve (-3) b).Point)
    (publicValue : publicPoint = (secret : Int) • base) :
    sharedFullResponse b base probe publicPoint secret =
      fullOutcome b probe.input ((probe.multiplier : Int) • base) secret := by
  rw [publicValue]
  exact known_log_full_comparison_exact b probe.input base probe.multiplier secret

theorem shared_x_response_eq_simulation (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (secret : Nat) (publicPoint : (AffinePointArithmetic.curve (-3) b).Point)
    (publicValue : publicPoint = (secret : Int) • base) :
    sharedXResponse b base probe publicPoint secret =
      xOutcome b probe.input ((probe.multiplier : Int) • base) secret := by
  rw [publicValue]
  exact known_log_x_comparison_exact b probe.input base probe.multiplier secret

theorem probe_scalar_domain (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (scalar : Nat) (bound : scalar < limbModulus) :
    P256ScalarComplete.Valid probe.input scalar :=
  ⟨probe.inputBound, bound⟩

theorem full_checked_pattern_retains_actual_label {L : Type*} (b : F)
    (input : Point Nat) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (candidates : List Nat) (label : Nat → L) (pattern : L → Bool)
    (checked : checkPattern candidates label pattern (fullOutcome b input P) = true)
    (secret : Nat) (covered : secret ∈ candidates) (labels : List L)
    (included : label secret ∈ labels) :
    label secret ∈ survivors labels pattern (fullOutcome b input P secret) :=
  checked_pattern_retains_actual_label candidates label pattern _ checked secret covered labels included

theorem x_checked_pattern_retains_actual_label {L : Type*} (b : F)
    (input : Point Nat) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (candidates : List Nat) (label : Nat → L) (pattern : L → Bool)
    (checked : checkPattern candidates label pattern (xOutcome b input P) = true)
    (secret : Nat) (covered : secret ∈ candidates) (labels : List L)
    (included : label secret ∈ labels) :
    label secret ∈ survivors labels pattern (xOutcome b input P secret) :=
  checked_pattern_retains_actual_label candidates label pattern _ checked secret covered labels included

end Cryptopals.P256ObservationCertificate
