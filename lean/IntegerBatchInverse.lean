import ZeroAwareBatchInverse
import AffineCanonicalCoordinates

set_option autoImplicit false

/-! Reduced integer prefix/reverse passes with the actual manual Euclidean
inverse. Inputs are canonical denominators, as supplied by the reduced
Jacobian formulas. This premise is not a successful execution certificate. -/
namespace Cryptopals.IntegerBatchInverse

open Cryptopals.AffineCanonicalCoordinates

def advance (p product value : Nat) : Nat :=
  if value = 0 then product else normalize p ((product : Int) * value)

def forward (p product : Nat) : List Nat → List (Nat × Nat) × Nat
  | [] => ([], product)
  | value :: remaining =>
      let later := forward p (advance p product value) remaining
      ((value, product) :: later.1, later.2)

def backward (p : Nat) : List (Nat × Nat) → Nat → List Nat → Nat × List Nat
  | [], inverse, output => (inverse, output)
  | (value, prefixProduct) :: remaining, inverse, output =>
      if value = 0 then backward p remaining inverse (0 :: output)
      else backward p remaining (normalize p ((inverse : Int) * value))
        (normalize p ((inverse : Int) * prefixProduct) :: output)

def importEntries (p : Nat) (entries : List (Nat × Nat)) : List (ZMod p × ZMod p) :=
  entries.map (fun entry : Nat × Nat => ((entry.1 : ZMod p), (entry.2 : ZMod p)))

variable (p : Nat) [Fact (Nat.Prime p)]

def batch (values : List Nat) : Except Unit (List Nat) :=
  let prepared := forward p 1 values
  match AffineManualInverse.inverse p (prepared.2 : ZMod p) with
  | none => .error ()
  | some inverse => .ok (backward p prepared.1.reverse inverse.val []).2

theorem normalize_field (value : Int) : (normalize p value : ZMod p) = (value : ZMod p) := by
  rw [normalize_value, ZMod.natCast_zmod_val]

theorem canonical_zero (value : Nat) (within : value < p) : (value : ZMod p) = 0 ↔ value = 0 := by
  rw [← ZMod.val_eq_zero, ZMod.val_natCast, Nat.mod_eq_of_lt within]

theorem advance_field (product value : Nat) (within : value < p) :
    (advance p product value : ZMod p) =
      ZeroAwareBatchInverse.advance (product : ZMod p) (value : ZMod p) := by
  by_cases zero : value = 0
  · simp [advance, ZeroAwareBatchInverse.advance, zero]
  · have nonzero := (canonical_zero p value within).not.2 zero
    simp only [advance, zero, ↓reduceIte, normalize_field, Int.cast_mul, Int.cast_natCast,
      ZeroAwareBatchInverse.advance, nonzero]

omit [Fact (Nat.Prime p)] in
theorem forward_values (product : Nat) (values : List Nat) :
    ((forward p product values).1.map Prod.fst) = values := by
  induction values generalizing product with
  | nil => rfl
  | cons value remaining ih => simp only [forward, List.map_cons, ih]

theorem forward_field (product : Nat) (values : List Nat) (valid : ∀ value ∈ values, value < p) :
    (importEntries p (forward p product values).1, ((forward p product values).2 : ZMod p)) =
      ZeroAwareBatchInverse.forward (product : ZMod p) (values.map (fun value : Nat => (value : ZMod p))) := by
  induction values generalizing product with
  | nil => rfl
  | cons value remaining ih =>
      have current := valid value (by simp)
      have later := ih (advance p product value) (by intro entry member; exact valid entry (by simp [member]))
      have extended := congrArg (fun data : List (ZMod p × ZMod p) × ZMod p =>
        (((value : ZMod p), (product : ZMod p)) :: data.1, data.2)) later
      simpa only [forward, ZeroAwareBatchInverse.forward, importEntries, List.map_cons, advance_field p product value current] using extended

theorem backward_field (entries : List (Nat × Nat)) (inverse : Nat) (output : List Nat)
    (valid : ∀ entry ∈ entries, entry.1 < p) :
    (((backward p entries inverse output).1 : ZMod p),
      (backward p entries inverse output).2.map (fun value : Nat => (value : ZMod p))) =
      ZeroAwareBatchInverse.backward (importEntries p entries) (inverse : ZMod p)
        (output.map (fun value : Nat => (value : ZMod p))) := by
  induction entries generalizing inverse output with
  | nil => rfl
  | cons entry remaining ih =>
      rcases entry with ⟨value, prefixProduct⟩
      have current := valid (value, prefixProduct) (by simp)
      have tail : ∀ entry ∈ remaining, entry.1 < p := by
        intro entry member
        exact valid entry (by simp [member])
      by_cases zero : value = 0
      · have later := ih inverse (0 :: output) tail
        simpa only [backward, importEntries, List.map_cons, ZeroAwareBatchInverse.backward,
          zero, Nat.cast_zero, ↓reduceIte] using later
      · have nonzero := (canonical_zero p value current).not.2 zero
        have later := ih (normalize p ((inverse : Int) * value))
          (normalize p ((inverse : Int) * prefixProduct) :: output) tail
        simpa only [backward, importEntries, List.map_cons, ZeroAwareBatchInverse.backward,
          zero, nonzero, ↓reduceIte, normalize_field, Int.cast_mul, Int.cast_natCast] using later

theorem backward_canonical (entries : List (Nat × Nat)) (inverse : Nat) (output : List Nat)
    (inverseBound : inverse < p) (outputBound : ∀ value ∈ output, value < p) :
    (backward p entries inverse output).1 < p ∧ ∀ value ∈ (backward p entries inverse output).2, value < p := by
  induction entries generalizing inverse output with
  | nil => exact ⟨inverseBound, outputBound⟩
  | cons entry remaining ih =>
      rcases entry with ⟨value, prefixProduct⟩
      rw [backward]
      split
      · apply ih inverse (0 :: output) inverseBound
        simp only [List.forall_mem_cons]
        exact ⟨(Fact.out : Nat.Prime p).pos, outputBound⟩
      · apply ih _ _ (normalize_bounded p _)
        simp only [List.forall_mem_cons]
        exact ⟨normalize_bounded p _, outputBound⟩

omit [Fact (Nat.Prime p)] in
theorem import_entries_reverse (entries : List (Nat × Nat)) :
    importEntries p entries.reverse = (importEntries p entries).reverse := List.map_reverse

theorem canonical_roundtrip (values : List Nat) (valid : ∀ value ∈ values, value < p) :
    (values.map (fun value : Nat => (value : ZMod p))).map ZMod.val = values := by
  simp only [List.map_map]
  have same : values.map (ZMod.val ∘ fun value : Nat => (value : ZMod p)) = values.map id := by
    apply List.map_congr_left
    intro value member
    simpa only [Function.comp_apply, id_eq, ZMod.val_natCast] using Nat.mod_eq_of_lt (valid value member)
  exact same.trans (List.map_id values)

theorem batch_exact (values : List Nat) (valid : ∀ value ∈ values, value < p) :
    batch p values = .ok ((ZeroAwareBatchInverse.batch (values.map (fun value : Nat => (value : ZMod p)))).map ZMod.val) := by
  let prepared := forward p 1 values
  have meaning := forward_field p 1 values valid
  have entries := congrArg Prod.fst meaning
  have product := congrArg Prod.snd meaning
  simp only [Nat.cast_one] at entries product
  have nonzero : (prepared.2 : ZMod p) ≠ 0 := by
    have fieldNonzero := ZeroAwareBatchInverse.forward_product_nonzero (1 : ZMod p)
      (values.map (fun value : Nat => (value : ZMod p))) one_ne_zero
    rw [← product] at fieldNonzero
    exact fieldNonzero
  have validEntries : ∀ entry ∈ prepared.1.reverse, entry.1 < p := by
    intro entry member
    have original := List.mem_reverse.1 member
    have projected : entry.1 ∈ prepared.1.map Prod.fst := List.mem_map.2 ⟨entry, original, rfl⟩
    change entry.1 ∈ (forward p 1 values).1.map Prod.fst at projected
    rw [forward_values] at projected
    exact valid entry.1 projected
  have reverseMeaning := backward_field p prepared.1.reverse
    ((prepared.2 : ZMod p)⁻¹).val [] validEntries
  have outputMeaning := congrArg Prod.snd reverseMeaning
  simp only [List.map_nil, ZMod.natCast_zmod_val, import_entries_reverse] at outputMeaning
  change (backward p prepared.1.reverse ((prepared.2 : ZMod p)⁻¹).val []).2.map (fun value : Nat => (value : ZMod p)) =
    (ZeroAwareBatchInverse.backward (importEntries p prepared.1).reverse (prepared.2 : ZMod p)⁻¹ []).2 at outputMeaning
  have fieldResult : (backward p prepared.1.reverse ((prepared.2 : ZMod p)⁻¹).val []).2.map (fun value : Nat => (value : ZMod p)) =
      ZeroAwareBatchInverse.batch (values.map (fun value : Nat => (value : ZMod p))) := by
    rw [outputMeaning]
    change (ZeroAwareBatchInverse.backward (importEntries p (forward p 1 values).1).reverse
      ((forward p 1 values).2 : ZMod p)⁻¹ []).2 = _
    rw [entries, product]
    rfl
  have canonical := (backward_canonical p prepared.1.reverse ((prepared.2 : ZMod p)⁻¹).val []
    (ZMod.val_lt _) (by simp)).2
  have exactOutput := congrArg (fun array : List (ZMod p) => array.map ZMod.val) fieldResult
  rw [canonical_roundtrip p _ canonical] at exactOutput
  change (match AffineManualInverse.inverse p (prepared.2 : ZMod p) with
    | none => Except.error ()
    | some inverse => Except.ok (backward p prepared.1.reverse inverse.val []).2) = _
  rw [AffineManualInverse.inverse_nonzero p _ nonzero]
  exact congrArg Except.ok exactOutput

theorem batch_inverse_values (values : List Nat) (valid : ∀ value ∈ values, value < p) :
    batch p values = .ok (values.map (fun value : Nat => ((value : ZMod p)⁻¹).val)) := by
  rw [batch_exact p values valid, ZeroAwareBatchInverse.batch_exact, List.map_map, List.map_map]
  rfl

end Cryptopals.IntegerBatchInverse
