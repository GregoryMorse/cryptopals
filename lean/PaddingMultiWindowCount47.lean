import PaddingFastWindowReadout47
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

namespace Cryptopals.PaddingMultiWindowCount47

open PaddingFastWindowCount47 PaddingFastWindowReadout47

abbrev HalfOpenInterval := Nat × Nat

/-- Sorted, disjoint half-open candidate intervals. -/
def Separated (intervals : List HalfOpenInterval) : Prop :=
  intervals.Pairwise (fun first second => first.2 ≤ second.1)

def hitUnion (multiplier modulus lower upper : Nat) :
    List HalfOpenInterval → Finset Nat
  | [] => ∅
  | interval :: rest =>
      windowHitsBetween multiplier modulus lower upper interval.1 interval.2 ∪
        hitUnion multiplier modulus lower upper rest

def countMany (multiplier modulus lower upper : Nat) :
    List HalfOpenInterval → Nat
  | [] => 0
  | interval :: rest =>
      countBetween multiplier modulus lower upper interval.1 interval.2 +
        countMany multiplier modulus lower upper rest

theorem hitUnion_mem_iff (multiplier modulus lower upper candidate : Nat)
    (intervals : List HalfOpenInterval) :
    candidate ∈ hitUnion multiplier modulus lower upper intervals ↔
      ∃ interval ∈ intervals,
        candidate ∈ windowHitsBetween multiplier modulus lower upper
          interval.1 interval.2 := by
  induction intervals with
  | nil => simp [hitUnion]
  | cons head tail ih =>
    simp only [hitUnion, Finset.mem_union, ih, List.mem_cons]
    constructor
    · intro alternative
      rcases alternative with headHit | tailHit
      · exact ⟨head, Or.inl rfl, headHit⟩
      · obtain ⟨interval, member, hit⟩ := tailHit
        exact ⟨interval, Or.inr member, hit⟩
    · rintro ⟨interval, member, hit⟩
      rcases member with equal | inTail
      · subst interval
        exact Or.inl hit
      · exact Or.inr ⟨interval, inTail, hit⟩

theorem separated_head_disjoint (multiplier modulus lower upper : Nat)
    (head : HalfOpenInterval) (tail : List HalfOpenInterval)
    (before : ∀ interval ∈ tail, head.2 ≤ interval.1) :
    Disjoint
      (windowHitsBetween multiplier modulus lower upper head.1 head.2)
      (hitUnion multiplier modulus lower upper tail) := by
  apply Finset.disjoint_left.mpr
  intro candidate headHit tailHit
  have headBounds := (window_hits_between_mem multiplier modulus lower upper
    head.1 head.2 candidate).mp headHit
  obtain ⟨interval, member, hit⟩ :=
    (hitUnion_mem_iff multiplier modulus lower upper candidate tail).mp tailHit
  have tailBounds := (window_hits_between_mem multiplier modulus lower upper
    interval.1 interval.2 candidate).mp hit
  have beforeInterval := before interval member
  omega

theorem countMany_eq_card (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (ordered : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (separated : Separated intervals) :
    countMany multiplier modulus lower upper intervals =
      (hitUnion multiplier modulus lower upper intervals).card := by
  induction intervals with
  | nil => simp [countMany, hitUnion]
  | cons head tail ih =>
    have parts := List.pairwise_cons.mp separated
    have headOrdered := ordered head (by simp)
    have tailOrdered : ∀ interval ∈ tail, interval.1 ≤ interval.2 := by
      intro interval member
      exact ordered interval (List.mem_cons_of_mem _ member)
    have tailCount := ih tailOrdered parts.2
    have headCount := countBetween_eq_card multiplier modulus lower upper
      head.1 head.2 positive windowOrdered upperBound headOrdered
    have disjoint := separated_head_disjoint multiplier modulus lower upper
      head tail parts.1
    simp only [countMany, hitUnion, headCount, tailCount]
    exact (Finset.card_union_of_disjoint disjoint).symm

/-- Search only a component whose exact count is one. -/
def scanUnique (multiplier modulus lower upper : Nat) :
    List HalfOpenInterval → Option Nat
  | [] => none
  | interval :: rest =>
      if countBetween multiplier modulus lower upper interval.1 interval.2 = 1 then
        some (findUnique multiplier modulus lower upper interval.1 interval.2)
      else scanUnique multiplier modulus lower upper rest

/-- Reject empty and ambiguous unions before inspecting a singleton component. -/
def readoutMany (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) : Option Nat :=
  if countMany multiplier modulus lower upper intervals = 1 then
    scanUnique multiplier modulus lower upper intervals
  else none

theorem scanUnique_sound (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) (candidate : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (ordered : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (returned : scanUnique multiplier modulus lower upper intervals = some candidate) :
    candidate ∈ hitUnion multiplier modulus lower upper intervals := by
  induction intervals with
  | nil => simp [scanUnique] at returned
  | cons head tail ih =>
    have headOrdered := ordered head (by simp)
    have tailOrdered : ∀ interval ∈ tail, interval.1 ≤ interval.2 := by
      intro interval member
      exact ordered interval (List.mem_cons_of_mem _ member)
    by_cases headOne : countBetween multiplier modulus lower upper head.1 head.2 = 1
    · have cardinal :
          (windowHitsBetween multiplier modulus lower upper head.1 head.2).card = 1 := by
        rw [← countBetween_eq_card multiplier modulus lower upper head.1 head.2
          positive windowOrdered upperBound headOrdered]
        exact headOne
      have found := findUnique_mem multiplier modulus lower upper head.1 head.2
        positive windowOrdered upperBound cardinal
      have equal : findUnique multiplier modulus lower upper head.1 head.2 = candidate := by
        simpa [scanUnique, headOne] using returned
      subst candidate
      exact Finset.mem_union_left _ found
    · have tailReturn : scanUnique multiplier modulus lower upper tail = some candidate := by
        simpa [scanUnique, headOne] using returned
      exact Finset.mem_union_right _ (ih tailOrdered tailReturn)

theorem scanUnique_complete (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (ordered : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (one : countMany multiplier modulus lower upper intervals = 1) :
    ∃ candidate,
      scanUnique multiplier modulus lower upper intervals = some candidate ∧
        candidate ∈ hitUnion multiplier modulus lower upper intervals := by
  induction intervals with
  | nil => simp [countMany] at one
  | cons head tail ih =>
    have headOrdered := ordered head (by simp)
    have tailOrdered : ∀ interval ∈ tail, interval.1 ≤ interval.2 := by
      intro interval member
      exact ordered interval (List.mem_cons_of_mem _ member)
    have sumOne : countBetween multiplier modulus lower upper head.1 head.2 +
        countMany multiplier modulus lower upper tail = 1 := by
      simpa only [countMany] using one
    by_cases headOne : countBetween multiplier modulus lower upper head.1 head.2 = 1
    · have cardinal :
          (windowHitsBetween multiplier modulus lower upper head.1 head.2).card = 1 := by
        rw [← countBetween_eq_card multiplier modulus lower upper head.1 head.2
          positive windowOrdered upperBound headOrdered]
        exact headOne
      have found := findUnique_mem multiplier modulus lower upper head.1 head.2
        positive windowOrdered upperBound cardinal
      exact ⟨findUnique multiplier modulus lower upper head.1 head.2,
        by simp [scanUnique, headOne], Finset.mem_union_left _ found⟩
    · have tailOne : countMany multiplier modulus lower upper tail = 1 := by omega
      obtain ⟨candidate, returned, member⟩ := ih tailOrdered tailOne
      exact ⟨candidate, by simpa [scanUnique, headOne] using returned,
        Finset.mem_union_right _ member⟩

theorem readoutMany_sound (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval) (candidate : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (ordered : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (separated : Separated intervals)
    (returned : readoutMany multiplier modulus lower upper intervals = some candidate) :
    candidate ∈ hitUnion multiplier modulus lower upper intervals ∧
      (hitUnion multiplier modulus lower upper intervals).card = 1 := by
  by_cases one : countMany multiplier modulus lower upper intervals = 1
  · have scanReturn : scanUnique multiplier modulus lower upper intervals = some candidate := by
      simpa [readoutMany, one] using returned
    constructor
    · exact scanUnique_sound multiplier modulus lower upper intervals candidate
        positive windowOrdered upperBound ordered scanReturn
    · rw [← countMany_eq_card multiplier modulus lower upper intervals
        positive windowOrdered upperBound ordered separated]
      exact one
  · simp [readoutMany, one] at returned

theorem readoutMany_complete (multiplier modulus lower upper : Nat)
    (intervals : List HalfOpenInterval)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus)
    (ordered : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (separated : Separated intervals)
    (one : (hitUnion multiplier modulus lower upper intervals).card = 1) :
    ∃ candidate,
      readoutMany multiplier modulus lower upper intervals = some candidate ∧
        hitUnion multiplier modulus lower upper intervals = {candidate} := by
  have countOne : countMany multiplier modulus lower upper intervals = 1 := by
    rw [countMany_eq_card multiplier modulus lower upper intervals
      positive windowOrdered upperBound ordered separated]
    exact one
  obtain ⟨candidate, returned, member⟩ :=
    scanUnique_complete multiplier modulus lower upper intervals
      positive windowOrdered upperBound ordered countOne
  obtain ⟨witness, singleton⟩ := Finset.card_eq_one.mp one
  have same : candidate = witness := by
    rw [singleton] at member
    simpa using member
  subst candidate
  exact ⟨witness, by simp [readoutMany, countOne, returned], singleton⟩

end Cryptopals.PaddingMultiWindowCount47
