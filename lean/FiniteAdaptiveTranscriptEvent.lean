import FiniteAdaptiveStreamReplay
import Fault66FreshFunctionFibers

set_option autoImplicit false
set_option Elab.async false

/-! The exact event of observing a fixed transcript from a causal oracle is
    simply agreement at the slots that this transcript itself requests. This
    is the deterministic event identity needed before counting its finite
    uniform-source mass. -/
namespace Cryptopals.FiniteAdaptiveTranscriptEvent

open Cryptopals.FiniteAdaptiveStreamReplay
open Cryptopals.Fault66FreshFunctionFibers

def requestedSlots {Index α : Type*} (next : List α → Option Index)
    (history : List α) : List α → List Index
  | [] => []
  | value :: rest =>
      match next history with
      | none => []
      | some slot => slot :: requestedSlots next (history ++ [value]) rest

private theorem map_eq_iff_on_members {Index α : Type*}
    (indices : List Index) (first second : Index → α) :
    indices.map first = indices.map second ↔
      ∀ index ∈ indices, first index = second index := by
  induction indices with
  | nil => simp
  | cons head tail ih =>
      simp only [List.map_cons, List.cons.injEq]
      constructor
      · intro equal index member
        rcases List.mem_cons.mp member with same | inTail
        · subst index
          exact equal.1
        · exact (ih.mp equal.2) index inTail
      · intro equal
        refine ⟨equal head (by simp), ?_⟩
        apply ih.mpr
        intro index member
        exact equal index (by simp [member])

theorem fixed_transcript_fiber_fraction {Index α : Type*}
    [Fintype Index] [DecidableEq Index]
    [Fintype α] [DecidableEq α]
    (indices : List Index) (expected : Index → α) :
    Fintype.card (Index → α) =
      Fintype.card (indices.toFinset → α) *
        Fintype.card {source : Index → α //
          indices.map source = indices.map expected} := by
  classical
  let prior : Finset Index := ∅
  let fresh : Finset Index := indices.toFinset
  have separate : Disjoint prior fresh := by simp [prior]
  have compatible (source : Index → α) :
      PastCompatible prior expected source ∧
          FreshCompatible fresh (fun index => expected index.val) source ↔
        indices.map source = indices.map expected := by
    constructor
    · intro clauses
      apply (map_eq_iff_on_members indices source expected).mpr
      intro index member
      exact clauses.2 ⟨index, List.mem_toFinset.mpr member⟩
    · intro equal
      constructor
      · intro index member
        simp [prior] at member
      · intro index
        exact (map_eq_iff_on_members indices source expected).mp equal
          index.val (List.mem_toFinset.mp index.property)
  let pastEquiv : PastFiber prior expected ≃ (Index → α) := {
    toFun := Subtype.val
    invFun := fun source => ⟨source, by simp [PastCompatible, prior]⟩
    left_inv := by intro source; exact Subtype.ext rfl
    right_inv := by intro source; rfl
  }
  let eventEquiv :
      Fiber prior fresh expected (fun index => expected index.val) ≃
        {source : Index → α //
          indices.map source = indices.map expected} := {
    toFun := fun source => ⟨source.val,
      (compatible source.val).mp source.property⟩
    invFun := fun source => ⟨source.val,
      (compatible source.val).mpr source.property⟩
    left_inv := by intro source; exact Subtype.ext rfl
    right_inv := by intro source; exact Subtype.ext rfl
  }
  calc
    Fintype.card (Index → α) =
        Fintype.card (PastFiber prior expected) :=
          (Fintype.card_congr pastEquiv).symm
    _ = Fintype.card (fresh → α) *
          Fintype.card
            (Fiber prior fresh expected (fun index => expected index.val)) :=
              past_fiber_card_mul_fresh_fiber prior fresh expected
                separate (fun index => expected index.val)
    _ = Fintype.card (indices.toFinset → α) *
          Fintype.card {source : Index → α //
            indices.map source = indices.map expected} := by
              rw [show fresh = indices.toFinset from rfl,
                Fintype.card_congr eventEquiv]

def observedFromOracle {Index α : Type*} (next : List α → Option Index)
    (oracle : Index → α) (history : List α) : Nat → List α
  | 0 => []
  | fuel + 1 =>
      match next history with
      | none => []
      | some slot =>
          let value := oracle slot
          value :: observedFromOracle next oracle (history ++ [value]) fuel

theorem observed_length_le {Index α : Type*}
    (next : List α → Option Index)
    (oracle : Index → α) (history : List α) (fuel : Nat) :
    (observedFromOracle next oracle history fuel).length ≤ fuel := by
  induction fuel generalizing history with
  | zero => simp [observedFromOracle]
  | succ previous ih =>
      cases chosen : next history with
      | none => simp [observedFromOracle, chosen]
      | some slot =>
          simp only [observedFromOracle, chosen, List.length_cons]
          exact Nat.succ_le_succ (ih (history ++ [oracle slot]))

theorem observed_exact_iff_fixed_slots {Index α : Type*}
    (next : List α → Option Index) (oracle : Index → α)
    (history values : List α)
    (full : (requestedSlots next history values).length = values.length) :
    observedFromOracle next oracle history values.length = values ↔
      (requestedSlots next history values).map oracle = values := by
  induction values generalizing history with
  | nil => simp [observedFromOracle, requestedSlots]
  | cons value rest ih =>
      cases chosen : next history with
      | none => simp [requestedSlots, chosen] at full
      | some slot =>
          have tailFull :
              (requestedSlots next (history ++ [value]) rest).length =
                rest.length := by
            simpa [requestedSlots, chosen] using full
          have tailIff := ih (history ++ [value]) tailFull
          constructor
          · intro observed
            have first : oracle slot = value := by
              simpa [observedFromOracle, chosen] using
                congrArg List.head? observed
            have tailObserved :
                observedFromOracle next oracle (history ++ [value])
                  rest.length = rest := by
              simpa [observedFromOracle, chosen, first] using
                congrArg List.tail observed
            have tailFixed := tailIff.mp tailObserved
            simpa [requestedSlots, chosen, first] using tailFixed
          · intro fixed
            have first : oracle slot = value := by
              simpa [requestedSlots, chosen] using
                congrArg List.head? fixed
            have tailFixed :
                (requestedSlots next (history ++ [value]) rest).map oracle =
                  rest := by
              simpa [requestedSlots, chosen, first] using
                congrArg List.tail fixed
            have tailObserved := tailIff.mpr tailFixed
            simpa [observedFromOracle, chosen, first] using
              congrArg (value :: ·) tailObserved

theorem adaptive_exact_transcript_fraction {Index α : Type*}
    [Fintype Index] [DecidableEq Index]
    [Fintype α] [DecidableEq α]
    (next : List α → Option Index) (history values : List α)
    (full : (requestedSlots next history values).length = values.length)
    (expected : Index → α)
    (expectedValues :
      (requestedSlots next history values).map expected = values) :
    Fintype.card (Index → α) =
      Fintype.card ((requestedSlots next history values).toFinset → α) *
        Fintype.card {source : Index → α //
          observedFromOracle next source history values.length = values} := by
  classical
  let indices := requestedSlots next history values
  let eventEquiv :
      {source : Index → α // indices.map source = indices.map expected} ≃
        {source : Index → α //
          observedFromOracle next source history values.length = values} := {
    toFun := fun source => ⟨source.val, by
      apply (observed_exact_iff_fixed_slots next source.val history values full).mpr
      simpa [indices, expectedValues] using source.property⟩
    invFun := fun source => ⟨source.val, by
      have fixed :=
        (observed_exact_iff_fixed_slots next source.val history values full).mp
          source.property
      simpa [indices, expectedValues] using fixed⟩
    left_inv := by intro source; exact Subtype.ext rfl
    right_inv := by intro source; exact Subtype.ext rfl
  }
  calc
    Fintype.card (Index → α) =
        Fintype.card (indices.toFinset → α) *
          Fintype.card {source : Index → α //
            indices.map source = indices.map expected} :=
              fixed_transcript_fiber_fraction indices expected
    _ = _ := by rw [Fintype.card_congr eventEquiv]

theorem adaptive_exact_transcript_power {Index α : Type*}
    [Fintype Index] [DecidableEq Index]
    [Fintype α] [DecidableEq α]
    (next : List α → Option Index) (history values : List α)
    (full : (requestedSlots next history values).length = values.length)
    (distinct : (requestedSlots next history values).Nodup)
    (expected : Index → α)
    (expectedValues :
      (requestedSlots next history values).map expected = values) :
    Fintype.card (Index → α) =
      Fintype.card α ^ values.length *
        Fintype.card {source : Index → α //
          observedFromOracle next source history values.length = values} := by
  have count := adaptive_exact_transcript_fraction next history values
    full expected expectedValues
  have slotsCard :
      (requestedSlots next history values).toFinset.card = values.length :=
    (List.toFinset_card_of_nodup distinct).trans full
  simpa only [Fintype.card_fun, Fintype.card_coe, slotsCard] using count

end Cryptopals.FiniteAdaptiveTranscriptEvent
