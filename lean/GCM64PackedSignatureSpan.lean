import GCM64ExplicitSpan
import Mathlib.Data.Nat.Bitwise

set_option autoImplicit false

/-! The fallback's host integers use XOR, while the selector theorem uses
GF(2) vector addition. This file relates the two representations at an
arbitrary fixed public-signature width. -/
namespace Cryptopals.GCM64PackedSignatureSpan

def unpackBits (width value : Nat) : Fin width → ZMod 2 :=
  fun bit => if value.testBit bit.val then 1 else 0

theorem unpackBits_xor (width left right : Nat) :
    unpackBits width (left ^^^ right) =
      unpackBits width left + unpackBits width right := by
  funext bit
  simp only [unpackBits, Pi.add_apply, Nat.testBit_xor]
  cases left.testBit bit.val <;>
    cases right.testBit bit.val <;> decide

theorem unpackBits_injective_bounded (width left right : Nat)
    (leftBound : left < 2 ^ width) (rightBound : right < 2 ^ width)
    (same : unpackBits width left = unpackBits width right) :
    left = right := by
  apply Nat.eq_of_testBit_eq
  intro bit
  by_cases inside : bit < width
  · have atBit := congrFun same (⟨bit, inside⟩ : Fin width)
    simp only [unpackBits] at atBit
    cases leftBit : left.testBit bit <;>
      cases rightBit : right.testBit bit <;> simp_all
  · have beyond : width ≤ bit := by omega
    have leftSmall : left < 2 ^ bit :=
      lt_of_lt_of_le leftBound (Nat.pow_le_pow_right (by decide) beyond)
    have rightSmall : right < 2 ^ bit :=
      lt_of_lt_of_le rightBound (Nat.pow_le_pow_right (by decide) beyond)
    rw [Nat.testBit_eq_false_of_lt leftSmall,
      Nat.testBit_eq_false_of_lt rightSmall]

def packedStep (sums : Finset Nat) (value : Nat) : Finset Nat :=
  sums ∪ sums.image (fun previous => previous ^^^ value)

def packedSpan (values : List Nat) : Finset Nat :=
  values.foldl packedStep {0}

theorem unpackBits_image_step (width : Nat) (sums : Finset Nat)
    (value : Nat) :
    (packedStep sums value).image (unpackBits width) =
      GCM64ExplicitSpan.step (sums.image (unpackBits width))
        (unpackBits width value) := by
  unfold packedStep GCM64ExplicitSpan.step
  rw [Finset.image_union]
  congr 1
  simp only [Finset.image_image]
  congr 1
  funext previous
  exact unpackBits_xor width previous value

theorem unpackBits_image_fold (width : Nat) (values : List Nat)
    (sums : Finset Nat) :
    (values.foldl packedStep sums).image (unpackBits width) =
      (values.map (unpackBits width)).foldl
        GCM64ExplicitSpan.step (sums.image (unpackBits width)) := by
  induction values generalizing sums with
  | nil => rfl
  | cons value rest ih =>
      simp only [List.foldl_cons, List.map_cons]
      rw [ih, unpackBits_image_step]

theorem unpackBits_image_packedSpan (width : Nat) (values : List Nat) :
    (packedSpan values).image (unpackBits width) =
      GCM64ExplicitSpan.explicitSpan (values.map (unpackBits width)) := by
  rw [packedSpan, GCM64ExplicitSpan.explicitSpan]
  have initial : ({0} : Finset Nat).image (unpackBits width) =
      ({0} : Finset (Fin width → ZMod 2)) := by
    simp only [Finset.image_singleton]
    congr 1
    funext bit
    simp [unpackBits]
  rw [unpackBits_image_fold, initial]

theorem packedSpan_bounded (width : Nat) (values : List Nat)
    (valuesBounded : ∀ value ∈ values, value < 2 ^ width) :
    ∀ value ∈ packedSpan values, value < 2 ^ width := by
  have foldBound (rest : List Nat) (sums : Finset Nat)
      (restBounded : ∀ value ∈ rest, value < 2 ^ width)
      (initial : ∀ value ∈ sums, value < 2 ^ width) :
      ∀ value ∈ rest.foldl packedStep sums, value < 2 ^ width := by
    induction rest generalizing sums with
    | nil => simpa using initial
    | cons head tail ih =>
        have headBound : head < 2 ^ width :=
          restBounded head (by simp)
        have tailBound : ∀ value ∈ tail, value < 2 ^ width := by
          intro value member
          exact restBounded value (by simp [member])
        apply ih (packedStep sums head) tailBound
        intro value member
        rcases Finset.mem_union.mp member with old | shifted
        · exact initial value old
        · obtain ⟨previous, old, rfl⟩ := Finset.mem_image.mp shifted
          exact Nat.xor_lt_two_pow (initial previous old) headBound
  unfold packedSpan
  apply foldBound values {0} valuesBounded
  intro value member
  have zero : value = 0 := by simpa using member
  subst value
  positivity

theorem packedSpan_mem_iff_linear_span (width : Nat) (values : List Nat)
    (valuesBounded : ∀ value ∈ values, value < 2 ^ width)
    (target : Nat) (targetBound : target < 2 ^ width) :
    target ∈ packedSpan values ↔
      unpackBits width target ∈ Submodule.span (ZMod 2)
        ((values.map (unpackBits width)).toFinset :
          Set (Fin width → ZMod 2)) := by
  rw [← GCM64ExplicitSpan.explicitSpan_mem_iff_span]
  rw [← unpackBits_image_packedSpan]
  constructor
  · intro member
    exact Finset.mem_image.mpr ⟨target, member, rfl⟩
  · intro member
    obtain ⟨previous, inSpan, equal⟩ := Finset.mem_image.mp member
    have previousBound := packedSpan_bounded width values valuesBounded
      previous inSpan
    have same := unpackBits_injective_bounded width previous target
      previousBound targetBound equal
    simpa [same] using inSpan

def packedGreedy (selected sums : Finset Nat) : List Nat → Finset Nat
  | [] => selected
  | value :: rest =>
      if value ∈ sums then packedGreedy selected sums rest
      else packedGreedy (insert value selected) (packedStep sums value) rest

theorem packedGreedy_image_eq_explicitGreedy (width : Nat)
    (values : List Nat) (selected sums : Finset Nat)
    (valuesBounded : ∀ value ∈ values, value < 2 ^ width)
    (selectedBounded : ∀ value ∈ selected, value < 2 ^ width)
    (sumsBounded : ∀ value ∈ sums, value < 2 ^ width) :
    (packedGreedy selected sums values).image (unpackBits width) =
      GCM64ExplicitSpan.explicitGreedy
        (selected.image (unpackBits width))
        (sums.image (unpackBits width))
        (values.map (unpackBits width)) := by
  induction values generalizing selected sums with
  | nil => rfl
  | cons value rest ih =>
      have valueBound : value < 2 ^ width :=
        valuesBounded value (by simp)
      have restBound : ∀ item ∈ rest, item < 2 ^ width := by
        intro item member
        exact valuesBounded item (by simp [member])
      have memberIff : value ∈ sums ↔
          unpackBits width value ∈ sums.image (unpackBits width) := by
        constructor
        · intro member
          exact Finset.mem_image.mpr ⟨value, member, rfl⟩
        · intro member
          obtain ⟨previous, old, equal⟩ := Finset.mem_image.mp member
          have same := unpackBits_injective_bounded width previous value
            (sumsBounded previous old) valueBound equal
          simpa [same] using old
      by_cases member : value ∈ sums
      · have vectorMember := memberIff.mp member
        simp only [packedGreedy, member, ite_true, List.map_cons,
          GCM64ExplicitSpan.explicitGreedy, vectorMember]
        exact ih selected sums restBound selectedBounded sumsBounded
      · have vectorOutside : unpackBits width value ∉
            sums.image (unpackBits width) := by
          intro inside
          exact member (memberIff.mpr inside)
        have selectedNext : ∀ item ∈ insert value selected,
            item < 2 ^ width := by
          intro item itemMember
          rcases Finset.mem_insert.mp itemMember with rfl | old
          · exact valueBound
          · exact selectedBounded item old
        have sumsNext : ∀ item ∈ packedStep sums value,
            item < 2 ^ width := by
          intro item itemMember
          rcases Finset.mem_union.mp itemMember with old | shifted
          · exact sumsBounded item old
          · obtain ⟨previous, old, rfl⟩ := Finset.mem_image.mp shifted
            exact Nat.xor_lt_two_pow (sumsBounded previous old) valueBound
        simp only [packedGreedy, member, ite_false, List.map_cons,
          GCM64ExplicitSpan.explicitGreedy, vectorOutside]
        simpa only [Finset.image_insert, unpackBits_image_step] using
          ih (insert value selected) (packedStep sums value)
            restBound selectedNext sumsNext

theorem packedGreedy_finds_seventeen (width : Nat) (values : List Nat)
    (bounded : ∀ value ∈ values, value < 2 ^ width)
    (ranked : 17 ≤
      (GCM64ExplicitSpan.explicitGreedy ∅ {0}
        (values.map (unpackBits width))).card) :
    17 ≤ (packedGreedy ∅ {0} values).card := by
  have imageEq := packedGreedy_image_eq_explicitGreedy width values
    ∅ {0} bounded
    (by simp) (by simp)
  simp only [Finset.image_empty, Finset.image_singleton] at imageEq
  have zeroImage : unpackBits width 0 = 0 := by
    funext bit
    simp [unpackBits]
  rw [zeroImage] at imageEq
  rw [← imageEq] at ranked
  exact ranked.trans Finset.card_image_le

end Cryptopals.GCM64PackedSignatureSpan
