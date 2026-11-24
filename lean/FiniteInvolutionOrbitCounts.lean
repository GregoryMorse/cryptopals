import FiniteSignedSelection
import Mathlib.Algebra.BigOperators.Group.Finset.Basic

set_option autoImplicit false
set_option Elab.async false

/-! On a finite set closed under an involution, each fixed orbit has
weight one and each two-element orbit has weight two. These weights
give the exact counts before and after invariant predicates. -/
namespace Cryptopals.FiniteInvolutionOrbitCounts

open scoped BigOperators
open FiniteSignedSelection (canonical canonical_eq_iff)

variable {α : Type*} [LinearOrder α]

def representatives (flip : α → α) (points : Finset α) : Finset α :=
  points.image (canonical flip)

def orbitWeight (flip : α → α) (key : α) : Nat := if flip key = key then 1 else 2

private theorem canonical_mem (flip : α → α) (points : Finset α)
    (closed : ∀ x ∈ points, flip x ∈ points) (x : α) (member : x ∈ points) :
    canonical flip x ∈ points := by
  unfold canonical
  rcases min_choice x (flip x) with same | other
  · rwa [same]
  · rw [other]
    exact closed x member

private theorem canonical_idempotent (flip : α → α) (involution : Function.Involutive flip) (x : α) :
    canonical flip (canonical flip x) = canonical flip x := by
  rcases min_choice x (flip x) with same | other
  · exact congrArg (canonical flip) same
  · exact (congrArg (canonical flip) other).trans
      ((canonical_eq_iff flip involution x (flip x)).mpr (Or.inr rfl)).symm

theorem orbit_fiber (flip : α → α) (involution : Function.Involutive flip)
    (points : Finset α) (closed : ∀ x ∈ points, flip x ∈ points)
    (key : α) (represented : key ∈ representatives flip points) :
    (points.filter (fun x => canonical flip x = key)) = {key, flip key} := by
  obtain ⟨x, member, rfl⟩ := Finset.mem_image.mp represented
  have keyIn := canonical_mem flip points closed x member
  have keyCanonical := canonical_idempotent flip involution x
  ext other
  simp only [Finset.mem_filter, Finset.mem_insert, Finset.mem_singleton]
  constructor
  · rintro ⟨_, same⟩
    exact (canonical_eq_iff flip involution (canonical flip x) other).mp (keyCanonical.trans same.symm)
  · intro same
    exact ⟨same.elim (fun equal => equal.symm ▸ keyIn) (fun equal => equal.symm ▸ closed _ keyIn),
      ((canonical_eq_iff flip involution (canonical flip x) other).mpr same).symm.trans keyCanonical⟩

theorem orbit_fiber_count (flip : α → α) (involution : Function.Involutive flip)
    (points : Finset α) (closed : ∀ x ∈ points, flip x ∈ points)
    (key : α) (represented : key ∈ representatives flip points) :
    (points.filter (fun x => canonical flip x = key)).card = orbitWeight flip key := by
  rw [orbit_fiber flip involution points closed key represented, orbitWeight]
  by_cases fixed : flip key = key
  · simp [fixed]
  · simp [fixed, Ne.symm fixed]

theorem total_orbit_weight (flip : α → α) (involution : Function.Involutive flip)
    (points : Finset α) (closed : ∀ x ∈ points, flip x ∈ points) :
    (∑ key ∈ representatives flip points, orbitWeight flip key) = points.card := by
  calc
    _ = ∑ key ∈ representatives flip points, (points.filter (fun x => canonical flip x = key)).card :=
      Finset.sum_congr rfl (fun key member => (orbit_fiber_count flip involution points closed key member).symm)
    _ = _ := (Finset.card_eq_sum_card_fiberwise (fun x member => Finset.mem_image_of_mem _ member)).symm

theorem fixed_representatives (flip : α → α) (points : Finset α)
    (closed : ∀ x ∈ points, flip x ∈ points) :
    (representatives flip points).filter (fun x => flip x = x) = points.filter (fun x => flip x = x) := by
  ext key
  simp only [Finset.mem_filter]
  constructor
  · rintro ⟨represented, fixed⟩
    obtain ⟨x, inPoints, rfl⟩ := Finset.mem_image.mp represented
    exact ⟨canonical_mem flip points closed x inPoints, fixed⟩
  · rintro ⟨member, fixed⟩
    exact ⟨Finset.mem_image.mpr ⟨key, member, by simp [canonical, fixed]⟩, fixed⟩

theorem card_add_fixed (flip : α → α) (involution : Function.Involutive flip)
    (points : Finset α) (closed : ∀ x ∈ points, flip x ∈ points) :
    points.card + (points.filter (fun x => flip x = x)).card = 2 * (representatives flip points).card := by
  have fixedSum : (∑ key ∈ representatives flip points, if flip key = key then 1 else 0) =
      ((representatives flip points).filter (fun x => flip x = x)).card := by
    rw [Finset.card_eq_sum_ones, Finset.sum_filter]
  rw [← total_orbit_weight flip involution points closed, ← fixed_representatives flip points closed,
    ← fixedSum, ← Finset.sum_add_distrib]
  calc
    _ = ∑ _ ∈ representatives flip points, 2 :=
      Finset.sum_congr rfl (fun key _ => by by_cases fixed : flip key = key <;> simp [orbitWeight, fixed])
    _ = _ := by simp [Nat.mul_comm]

private theorem canonical_test (flip : α → α) (test : α → Prop)
    (invariant : ∀ x, test (flip x) ↔ test x) (x : α) :
    test (canonical flip x) ↔ test x := by
  unfold canonical
  rcases min_choice x (flip x) with same | other
  · rw [same]
  · rw [other, invariant]

theorem representatives_filter (flip : α → α) (points : Finset α)
    (test : α → Prop) [DecidablePred test] (invariant : ∀ x, test (flip x) ↔ test x) :
    representatives flip (points.filter test) = (representatives flip points).filter test := by
  ext key
  simp only [representatives, Finset.mem_image, Finset.mem_filter]
  constructor
  · rintro ⟨x, ⟨member, passes⟩, rfl⟩
    exact ⟨⟨x, member, rfl⟩, (canonical_test flip test invariant x).mpr passes⟩
  · rintro ⟨⟨x, member, rfl⟩, passes⟩
    exact ⟨x, ⟨member, (canonical_test flip test invariant x).mp passes⟩, rfl⟩

theorem event_count (flip : α → α) (involution : Function.Involutive flip) (points : Finset α)
    (closed : ∀ x ∈ points, flip x ∈ points) (test : α → Prop) [DecidablePred test]
    (invariant : ∀ x, test (flip x) ↔ test x) :
    (points.filter test).card =
      ∑ key ∈ (representatives flip points).filter test, orbitWeight flip key := by
  rw [← representatives_filter flip points test invariant]
  symm
  apply total_orbit_weight flip involution
  intro x inside
  obtain ⟨member, passes⟩ := Finset.mem_filter.mp inside
  exact Finset.mem_filter.mpr ⟨closed x member, (invariant x).mpr passes⟩

theorem conditional_count_bound_iff (flip : α → α) (involution : Function.Involutive flip) (points : Finset α)
    (closed : ∀ x ∈ points, flip x ∈ points) (history event : α → Prop)
    [DecidablePred history] [DecidablePred event] (scale budget : Nat)
    (historyInvariant : ∀ x, history (flip x) ↔ history x)
    (eventInvariant : ∀ x, event (flip x) ↔ event x) :
    scale * ((points.filter history).filter event).card ≤ budget * (points.filter history).card ↔
      scale * (∑ key ∈ ((representatives flip points).filter history).filter event, orbitWeight flip key) ≤
        budget * ∑ key ∈ (representatives flip points).filter history, orbitWeight flip key := by
  have priorClosed : ∀ x ∈ points.filter history, flip x ∈ points.filter history := by
    intro x member
    obtain ⟨inPoints, inHistory⟩ := Finset.mem_filter.mp member
    exact Finset.mem_filter.mpr ⟨closed x inPoints, (historyInvariant x).mpr inHistory⟩
  rw [event_count flip involution _ priorClosed event eventInvariant,
    representatives_filter flip points history historyInvariant,
    event_count flip involution points closed history historyInvariant]

private theorem canonical_fixed_iff (flip : α → α) (involution : Function.Involutive flip) (x : α) :
    flip (canonical flip x) = canonical flip x ↔ flip x = x := by
  unfold canonical
  rcases min_choice x (flip x) with same | other
  · rw [same]
  · rw [other, involution]
    exact eq_comm

theorem equal_fiber_counts_iff (flip : α → α) (involution : Function.Involutive flip) (points : Finset α)
    (closed : ∀ x ∈ points, flip x ∈ points) :
    (∀ x ∈ representatives flip points, ∀ y ∈ representatives flip points,
      (points.filter (fun z => canonical flip z = x)).card = (points.filter (fun z => canonical flip z = y)).card) ↔
      (∀ x ∈ points, flip x = x) ∨ (∀ x ∈ points, flip x ≠ x) := by
  classical
  constructor
  · intro uniform
    by_cases allFixed : ∀ x ∈ points, flip x = x
    · exact Or.inl allFixed
    · right
      intro x inPoints xFixed
      have fixedWeight : orbitWeight flip (canonical flip x) = 1 := by
        simp [orbitWeight, (canonical_fixed_iff flip involution x).mpr xFixed]
      apply allFixed
      intro y member
      have same := uniform (canonical flip x) (Finset.mem_image_of_mem _ inPoints)
        (canonical flip y) (Finset.mem_image_of_mem _ member)
      rw [orbit_fiber_count flip involution points closed _ (Finset.mem_image_of_mem _ inPoints),
        orbit_fiber_count flip involution points closed _ (Finset.mem_image_of_mem _ member), fixedWeight] at same
      by_contra notFixed
      have opposite : flip (canonical flip y) ≠ canonical flip y :=
        fun fixed => notFixed ((canonical_fixed_iff flip involution y).mp fixed)
      simp [orbitWeight, opposite] at same
  · rintro (fixed | free) x xRep y yRep <;>
      rw [orbit_fiber_count flip involution points closed x xRep, orbit_fiber_count flip involution points closed y yRep]
    all_goals
      obtain ⟨left, leftMem, rfl⟩ := Finset.mem_image.mp xRep
      obtain ⟨right, rightMem, rfl⟩ := Finset.mem_image.mp yRep
    · simp [orbitWeight, fixed _ (canonical_mem flip points closed left leftMem),
        fixed _ (canonical_mem flip points closed right rightMem)]
    · simp [orbitWeight, free _ (canonical_mem flip points closed left leftMem),
        free _ (canonical_mem flip points closed right rightMem)]

open FiniteSignedSelection (scan signed blind_scan_closed canonical_scan)

theorem signed_scan_count (flip : α → α) (involution : Function.Involutive flip)
    (seeds : Finset α) (tests : List (α → Bool))
    (invariant : ∀ test ∈ tests, ∀ x, test (flip x) = test x) :
    (scan (signed flip seeds) tests).card =
      ∑ key ∈ scan (representatives flip seeds) tests, orbitWeight flip key := by
  have closed : ∀ x ∈ scan (signed flip seeds) tests, flip x ∈ scan (signed flip seeds) tests :=
    fun _ member => blind_scan_closed flip involution seeds tests invariant member
  rw [← total_orbit_weight flip involution _ closed]
  have same := canonical_scan flip involution seeds tests invariant
  change representatives flip (scan (signed flip seeds) tests) = scan (representatives flip seeds) tests at same
  rw [same]

end Cryptopals.FiniteInvolutionOrbitCounts
