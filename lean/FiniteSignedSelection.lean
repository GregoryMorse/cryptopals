import Mathlib.Data.Finset.Card
import Mathlib.Data.Finset.Max

set_option autoImplicit false
set_option Elab.async false

/-! Exact finite selection under a supplied involution, with a separate
criterion for combining its two representatives. -/
namespace Cryptopals.FiniteSignedSelection

variable {α : Type*}

section Selection

variable [DecidableEq α]

def signed (flip : α → α) (seeds : Finset α) : Finset α :=
  seeds ∪ seeds.image flip

def scan (candidates : Finset α) : List (α → Bool) → Finset α
  | [] => candidates
  | test :: rest => scan (candidates.filter fun x => test x = true) rest

theorem mem_signed_iff (flip : α → α) (involution : Function.Involutive flip)
    (seeds : Finset α) (point : α) : point ∈ signed flip seeds ↔ point ∈ seeds ∨ flip point ∈ seeds := by
  rw [signed, Finset.mem_union, Finset.mem_image]
  constructor
  · rintro (seed | ⟨original, member, rfl⟩)
    · exact Or.inl seed
    · exact Or.inr (by rw [involution original]; exact member)
  · rintro (seed | opposite)
    · exact Or.inl seed
    · exact Or.inr ⟨flip point, opposite, involution point⟩

omit [DecidableEq α] in
theorem mem_scan_iff (candidates : Finset α) (tests : List (α → Bool)) (point : α) :
    point ∈ scan candidates tests ↔ point ∈ candidates ∧ ∀ test ∈ tests, test point = true := by
  induction tests generalizing candidates with
  | nil => simp [scan]
  | cons test rest ih => simp [scan, ih, and_assoc]

def Admissible (flip : α → α) (seeds : Finset α) (tests : List (α → Bool)) (point : α) : Prop :=
  (point ∈ seeds ∨ flip point ∈ seeds) ∧ ∀ test ∈ tests, test point = true

theorem mem_signed_scan_iff (flip : α → α) (involution : Function.Involutive flip)
    (seeds : Finset α) (tests : List (α → Bool)) (point : α) :
    point ∈ scan (signed flip seeds) tests ↔ Admissible flip seeds tests point := by
  rw [mem_scan_iff, mem_signed_iff flip involution]
  rfl

theorem blind_scan_closed (flip : α → α) (involution : Function.Involutive flip)
    (seeds : Finset α) (tests : List (α → Bool))
    (blind : ∀ test ∈ tests, ∀ point, test (flip point) = test point)
    {point : α} (member : point ∈ scan (signed flip seeds) tests) :
    flip point ∈ scan (signed flip seeds) tests := by
  obtain ⟨seed, passes⟩ := (mem_signed_scan_iff flip involution seeds tests point).mp member
  apply (mem_signed_scan_iff flip involution seeds tests (flip point)).mpr
  refine ⟨?_, fun test inTests => (blind test inTests point).trans (passes test inTests)⟩
  rw [involution point]
  exact seed.elim Or.inr Or.inl

end Selection

inductive Result (α : Type*) where
  | empty
  | unique (point : α)
  | ambiguous

variable [LinearOrder α]

def classify (candidates : Finset α) : Result α :=
  if nonempty : candidates.Nonempty then
    if candidates.card = 1 then .unique (candidates.min' nonempty) else .ambiguous
  else .empty

theorem classify_empty_iff (candidates : Finset α) : classify candidates = .empty ↔ candidates = ∅ := by
  by_cases nonempty : candidates.Nonempty
  · have notEmpty := Finset.nonempty_iff_ne_empty.mp nonempty
    rw [classify, dite_eq_left nonempty]
    split <;> simp [notEmpty]
  · have empty := not_not.mp (mt Finset.nonempty_iff_ne_empty.mpr nonempty)
    simp [empty, classify]

theorem classify_unique_iff (candidates : Finset α) (point : α) :
    classify candidates = .unique point ↔ candidates = {point} := by
  by_cases one : candidates.card = 1
  · obtain ⟨only, rfl⟩ := Finset.card_eq_one.mp one
    simp [classify]
  · have notSingleton : candidates ≠ {point} := fun same => one (by simp [same])
    by_cases nonempty : candidates.Nonempty
    · simp [classify, nonempty, one, notSingleton]
    · simp [classify, nonempty, notSingleton]

theorem classify_ambiguous_iff (candidates : Finset α) :
    classify candidates = .ambiguous ↔ 1 < candidates.card := by
  by_cases nonempty : candidates.Nonempty
  · rw [classify, dite_eq_left nonempty]
    by_cases one : candidates.card = 1
    · simp [one]
    · have positive := nonempty.card_pos
      have many : 1 < candidates.card := by omega
      simp [one, many]
  · have empty := not_not.mp (mt Finset.nonempty_iff_ne_empty.mpr nonempty)
    simp [empty, classify]

theorem signed_scan_outcomes (flip : α → α) (involution : Function.Involutive flip)
    (seeds : Finset α) (tests : List (α → Bool)) :
    let result := classify (scan (signed flip seeds) tests)
    (result = .empty ↔ ¬ ∃ point, Admissible flip seeds tests point) ∧
    (∀ point, result = .unique point ↔ Admissible flip seeds tests point ∧
      ∀ other, Admissible flip seeds tests other → other = point) ∧
    (result = .ambiguous ↔ ∃ first second, Admissible flip seeds tests first ∧
      Admissible flip seeds tests second ∧ first ≠ second) := by
  have admits := mem_signed_scan_iff flip involution seeds tests
  refine ⟨?_, fun point => ?_, ?_⟩
  · rw [classify_empty_iff, Finset.eq_empty_iff_forall_notMem, not_exists]
    simp only [admits]
  · rw [classify_unique_iff]
    constructor
    · intro singleton
      refine ⟨(admits point).mp (by simp [singleton]), fun other valid => ?_⟩
      have member := (admits other).mpr valid
      rwa [singleton, Finset.mem_singleton] at member
    · rintro ⟨valid, sole⟩
      ext other
      rw [Finset.mem_singleton]
      exact ⟨fun member => sole other ((admits other).mp member),
        fun identity => (admits other).mpr (identity.symm ▸ valid)⟩
  · rw [classify_ambiguous_iff, Finset.one_lt_card_iff]
    simp only [admits]

def canonical (flip : α → α) (point : α) : α := min point (flip point)

private theorem canonical_flip (flip : α → α) (involution : Function.Involutive flip) (point : α) :
    canonical flip (flip point) = canonical flip point := by
  unfold canonical
  rw [involution, min_comm]

theorem canonical_eq_iff (flip : α → α) (involution : Function.Involutive flip) (first second : α) :
    canonical flip first = canonical flip second ↔ second = first ∨ second = flip first := by
  constructor
  · intro same
    have choice (point : α) : canonical flip point = point ∨ canonical flip point = flip point := min_choice _ _
    rcases choice first with left | left <;> rcases choice second with right | right <;> rw [left, right] at same
    · exact Or.inl same.symm
    · exact Or.inr ((involution second).symm.trans (congrArg flip same.symm))
    · exact Or.inr same.symm
    · exact Or.inl (involution.injective same.symm)
  · rintro (rfl | rfl)
    · rfl
    · exact (canonical_flip flip involution first).symm

theorem canonical_scan (flip : α → α) (involution : Function.Involutive flip)
    (seeds : Finset α) (tests : List (α → Bool))
    (blind : ∀ test ∈ tests, ∀ point, test (flip point) = test point) :
    (scan (signed flip seeds) tests).image (canonical flip) = scan (seeds.image (canonical flip)) tests := by
  have commute (test : α → Bool) (member : test ∈ tests) (point : α) :
      test (canonical flip point) = test point := by
    rcases min_choice point (flip point) with direct | opposite
    · exact congrArg test direct
    · exact (congrArg test opposite).trans (blind test member point)
  ext key
  constructor
  · intro member
    obtain ⟨point, valid, rfl⟩ := Finset.mem_image.mp member
    obtain ⟨either, passes⟩ := (mem_signed_scan_iff flip involution seeds tests point).mp valid
    apply (mem_scan_iff _ _ _).mpr
    refine ⟨?_, fun test inTests => (commute test inTests point).trans (passes test inTests)⟩
    rcases either with seed | opposite
    · exact Finset.mem_image_of_mem _ seed
    · exact Finset.mem_image.mpr ⟨flip point, opposite, canonical_flip flip involution point⟩
  · intro member
    obtain ⟨seed, passes⟩ := (mem_scan_iff _ _ _).mp member
    obtain ⟨point, occurs, rfl⟩ := Finset.mem_image.mp seed
    apply Finset.mem_image_of_mem
    exact (mem_signed_scan_iff flip involution seeds tests point).mpr
      ⟨Or.inl occurs, fun test inTests => (commute test inTests point).symm.trans (passes test inTests)⟩

theorem one_orbit_exact (flip : α → α) (involution : Function.Involutive flip)
    (survivors : Finset α) (point : α) (member : point ∈ survivors)
    (closed : ∀ other ∈ survivors, flip other ∈ survivors) :
    survivors.image (canonical flip) = {canonical flip point} ↔ survivors = {point, flip point} := by
  constructor
  · intro orbit
    ext other
    simp only [Finset.mem_insert, Finset.mem_singleton]
    constructor
    · intro inside
      have canonicalMember := Finset.mem_image_of_mem (canonical flip) inside
      rw [orbit, Finset.mem_singleton] at canonicalMember
      exact (canonical_eq_iff flip involution point other).mp canonicalMember.symm
    · rintro (rfl | rfl)
      · exact member
      · exact closed point member
  · intro exactSet
    rw [exactSet, Finset.image_insert, Finset.image_singleton, canonical_flip flip involution]
    simp

theorem one_orbit_classification (flip : α → α) (involution : Function.Involutive flip)
    (survivors : Finset α) (point : α) (member : point ∈ survivors)
    (closed : ∀ other ∈ survivors, flip other ∈ survivors)
    (orbit : survivors.image (canonical flip) = {canonical flip point}) :
    (classify survivors = .unique point ↔ flip point = point) ∧
    (classify survivors = .ambiguous ↔ flip point ≠ point) := by
  have exactSet := (one_orbit_exact flip involution survivors point member closed).mp orbit
  constructor
  · rw [classify_unique_iff]
    constructor
    · intro unique
      have opposite := closed point member
      rwa [unique, Finset.mem_singleton] at opposite
    · intro fixed
      rw [exactSet, fixed]
      simp
  · rw [classify_ambiguous_iff, exactSet]
    by_cases fixed : flip point = point
    · simp [fixed]
    · have missing : point ∉ ({flip point} : Finset α) := by simpa only [Finset.mem_singleton] using Ne.symm fixed
      rw [Finset.card_insert_of_notMem missing, Finset.card_singleton]
      simp [fixed]

end Cryptopals.FiniteSignedSelection
