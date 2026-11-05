import SEAObservationMembershipWork
import SEAObservationDedupWork

set_option autoImplicit false

/-! The complete second normalization and stable distinct-key pass reached
after a successful source certification test. Every candidate is normalized
again, including candidates beyond the membership scan's first match. -/
namespace Cryptopals.SEAObservationCanonicalWork

open SEAFieldScalarWork

structure Report where
  values : List Int
  work : Nat

def normalizeAll (csharp : Bool) (ell : Nat) : List Int → Report
  | [] => ⟨[], 1⟩
  | candidate :: rest =>
      let tail := normalizeAll csharp ell rest
      ⟨normalize csharp ell candidate :: tail.values,
        normalizeCost csharp ell candidate + tail.work + 2⟩

theorem normalized_values (csharp : Bool) (ell : Nat) (candidates : List Int) :
    (normalizeAll csharp ell candidates).values = candidates.map (normalize csharp ell) := by
  induction candidates with
  | nil => rfl
  | cons candidate rest ih => simp only [normalizeAll, List.map_cons, ih]

theorem normalized_length (csharp : Bool) (ell : Nat) (candidates : List Int) :
    (normalizeAll csharp ell candidates).values.length = candidates.length := by
  rw [normalized_values, List.length_map]

theorem normalized_bits (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (candidates : List Int) :
    ∀ value ∈ (normalizeAll csharp ell candidates).values, value.natAbs.size ≤ ell.size := by
  intro value member
  rw [normalized_values] at member
  obtain ⟨candidate, _, rfl⟩ := List.mem_map.mp member
  exact normalize_bits csharp ell positive candidate

def normalizationBudget (ell inputBits count : Nat) : Nat :=
  count * (normalizeBudget ell inputBits + 2) + 1

theorem normalization_complete_cost (csharp : Bool) (ell inputBits : Nat)
    (positive : 0 < ell) (candidates : List Int)
    (bounded : ∀ c ∈ candidates, c.natAbs.size ≤ inputBits) :
    (normalizeAll csharp ell candidates).work ≤
      normalizationBudget ell inputBits candidates.length := by
  induction candidates with
  | nil => simp [normalizeAll, normalizationBudget]
  | cons candidate rest ih =>
      have first := normalize_complete_cost csharp ell inputBits positive candidate
        (bounded candidate (by simp))
      have tail := ih (fun c hc => bounded c (by simp [hc]))
      unfold normalizationBudget at tail ⊢
      simp only [normalizeAll, List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

def compute (csharp : Bool) (ell : Nat) (candidates : List Int) : Report :=
  let normalized := normalizeAll csharp ell candidates
  let distinct := SEAObservationDedupWork.compute normalized.values
  ⟨distinct.values, normalized.work + distinct.work + 5⟩

def budget (ell inputBits count : Nat) : Nat :=
  normalizationBudget ell inputBits count + SEAObservationDedupWork.budget ell.size count + 5

theorem compute_result (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (candidates : List Int) :
    (compute csharp ell candidates).values =
      (candidates.map (fun c => c % (ell : Int))).eraseDups := by
  change (SEAObservationDedupWork.compute (normalizeAll csharp ell candidates).values).values = _
  rw [SEAObservationDedupWork.compute_result, normalized_values]
  have normal : normalize csharp ell = fun c => c % (ell : Int) :=
    funext (normalize_exact csharp ell positive)
  rw [normal]

theorem compute_mem (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (candidates : List Int) (value : Int) :
    value ∈ (compute csharp ell candidates).values ↔
      value ∈ candidates.map (fun c => c % (ell : Int)) := by
  rw [compute_result csharp ell positive, List.mem_eraseDups]

theorem compute_nodup (csharp : Bool) (ell : Nat) (candidates : List Int) :
    (compute csharp ell candidates).values.Nodup :=
  SEAObservationDedupWork.compute_nodup _

theorem compute_length (csharp : Bool) (ell : Nat) (candidates : List Int) :
    (compute csharp ell candidates).values.length ≤ candidates.length := by
  exact (SEAObservationDedupWork.compute_length _).trans_eq
    (normalized_length csharp ell candidates)

theorem compute_canonical (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (candidates : List Int) :
    ∀ value ∈ (compute csharp ell candidates).values, 0 ≤ value ∧ value < (ell : Int) := by
  intro value member
  obtain ⟨candidate, _, rfl⟩ := List.mem_map.mp
    ((compute_mem csharp ell positive candidates value).mp member)
  have pos : (0 : Int) < ell := by exact_mod_cast positive
  exact ⟨Int.emod_nonneg _ (ne_of_gt pos), Int.emod_lt_of_pos _ pos⟩

theorem compute_bits (csharp : Bool) (ell : Nat) (positive : 0 < ell)
    (candidates : List Int) :
    ∀ value ∈ (compute csharp ell candidates).values, value.natAbs.size ≤ ell.size := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits value ell ell.size
    (compute_canonical csharp ell positive candidates value member) (Nat.le_refl _)

theorem complete_cost (csharp : Bool) (ell inputBits : Nat) (positive : 0 < ell)
    (candidates : List Int) (bounded : ∀ c ∈ candidates, c.natAbs.size ≤ inputBits) :
    (compute csharp ell candidates).work ≤ budget ell inputBits candidates.length := by
  have first := normalization_complete_cost csharp ell inputBits positive candidates bounded
  have second := SEAObservationDedupWork.complete_cost ell.size
    (normalizeAll csharp ell candidates).values (normalized_bits csharp ell positive candidates)
  rw [normalized_length] at second
  change _ + _ + 5 ≤ _
  unfold budget
  omega

theorem host_result_agreement (ell : Nat) (positive : 0 < ell) (candidates : List Int) :
    (compute false ell candidates).values = (compute true ell candidates).values := by
  rw [compute_result false ell positive, compute_result true ell positive]

end Cryptopals.SEAObservationCanonicalWork
