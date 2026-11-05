import SEAMatchingSetupWork
import SEACrtMatchingWidths

set_option autoImplicit false
set_option Elab.async false

/-! Actual arithmetic preparation from R4's computed signed lists through
the paid three-scalar setup and complete left-bucket construction. The
public budget uses original observations and the public matching limit. -/
namespace Cryptopals.SEAMatchingPreparationWork

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion
open SEAControllerPrimePartition59 SEAPointBucketWork

structure Prepared (G : Type*) where
  context : SEAMatchingSetupWork.Context G
  table : List (Bucket G)
  crt : SEACrtPreparationProgram.State

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) : Report (Option (Prepared (curve (a : ZMod p) (b : ZMod p)).Point)) :=
  let crt := SEACrtPreparationProgram.compute csharp trace base observations limit
  match crt.result with
  | none => ⟨none, crt.work + 1⟩
  | some state =>
      let setup := SEAMatchingSetupWork.compute csharp p a b point trace base state.leftMod state.rightMod
      let built := SEAMatchingTableWork.build csharp p a b limit setup.value.q setup.value.g1 state.lefts []
      ⟨some ⟨setup.value, built.value, state⟩, crt.work + setup.work + built.work + 5⟩

def budget (p : Nat) (trace : Int) (base : Nat) (observations : List Observation) (limit : Nat) : Nat :=
  let grouped := SEACrtPreparationProgram.groups observations
  SEACrtPreparationWork.budget trace base observations limit +
    SEAMatchingSetupWork.budget p trace base (product grouped.left) (product grouped.right) +
    SEAMatchingTableWork.buildBudget p (product grouped.left).size limit limit + 5

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base)
    (nonempty : ∀ item ∈ observations, 1 ≤ item.candidates.length) :
    (compute csharp p a b point trace base observations limit).work ≤ budget p trace base observations limit := by
  have crt := SEACrtPreparationWork.complete_cost csharp trace base observations limit ready nonempty
  unfold compute
  dsimp only
  split
  · dsimp only [budget]; omega
  · rename_i state returned
    obtain ⟨leftMod, rightMod, leftWidths, _⟩ := SEACrtMatchingWidths.returned_widths csharp trace base observations limit ready state returned
    have lengths := SEACrtPreparationProgram.accepted_lengths csharp trace base observations limit ready state returned
    have setup := SEAMatchingSetupWork.complete_cost csharp p a b aCanonical bCanonical point trace base state.leftMod state.rightMod
    let context := (SEAMatchingSetupWork.compute csharp p a b point trace base state.leftMod state.rightMod).value
    have built := SEAMatchingTableWork.build_complete_cost csharp p a b limit aCanonical bCanonical
      context.q context.g1 state.lefts [] state.leftMod.size leftWidths (by simp; omega) (by simp [entries]; omega)
    have counted : SEAMatchingTableWork.buildBudget p state.leftMod.size limit state.lefts.length ≤
        SEAMatchingTableWork.buildBudget p state.leftMod.size limit limit := by
      unfold SEAMatchingTableWork.buildBudget
      exact Nat.add_le_add_right (Nat.mul_le_mul_right _ (by omega : state.lefts.length ≤ limit)) 1
    have table := built.trans counted
    rw [leftMod, rightMod] at setup
    rw [leftMod] at table
    dsimp only [budget]
    dsimp only [context] at table
    simp only [leftMod, rightMod] at table ⊢
    omega

theorem returned_crt (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (compute csharp p a b point trace base observations limit).value = some state) :
    (SEACrtPreparationProgram.compute csharp trace base observations limit).result = some state.crt := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · rename_i crt found
    have same := Option.some.inj returned
    rw [← same]
    exact found

theorem returned_context (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (compute csharp p a b point trace base observations limit).value = some state) :
    state.context.q = SEAMatchingSetupWork.qScalar p trace • point ∧
      state.context.g1 = SEAMatchingSetupWork.groupScalar base state.crt.rightMod • point ∧
      state.context.g2 = SEAMatchingSetupWork.groupScalar base state.crt.leftMod • point := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · have same := Option.some.inj returned
    rw [← same]
    exact SEAMatchingSetupWork.source_values csharp p a b point trace base _ _

theorem returned_buckets (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (compute csharp p a b point trace base observations limit).value = some state) :
    ∀ query, lookup query state.table = state.crt.lefts.filter (fun r => decide (query = state.context.q - r • state.context.g1)) := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · have same := Option.some.inj returned
    rw [← same]
    exact fun query => SEAMatchingTableWork.built_buckets_complete csharp p a b limit _ _ query _

theorem returned_counts (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (compute csharp p a b point trace base observations limit).value = some state) :
    entries state.table = state.crt.lefts.length ∧ state.table.length ≤ state.crt.lefts.length ∧ (state.table.map Bucket.key).Nodup := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · rename_i crt found
    have same := Option.some.inj returned
    rw [← same]
    refine ⟨?_, ?_, SEAMatchingTableWork.build_unique csharp p a b limit _ _ crt.lefts [] (by simp)⟩
    · simpa only [entries, Nat.zero_add] using SEAMatchingTableWork.build_entries csharp p a b limit _ _ crt.lefts []
    · simpa only [List.length_nil, Nat.zero_add] using SEAMatchingTableWork.build_length csharp p a b limit _ _ crt.lefts []

theorem returned_limits (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base)
    (state : Prepared (curve (a : ZMod p) (b : ZMod p)).Point)
    (returned : (compute csharp p a b point trace base observations limit).value = some state) :
    entries state.table ≤ limit ∧ state.table.length ≤ limit ∧ state.crt.lefts.length + state.crt.rights.length ≤ limit := by
  have crt := returned_crt csharp p a b point trace base observations limit state returned
  have lengths := SEACrtPreparationProgram.accepted_lengths csharp trace base observations limit ready state.crt crt
  obtain ⟨values, keys, _⟩ := returned_counts csharp p a b point trace base observations limit state returned
  exact ⟨by omega, by omega, lengths⟩

end Cryptopals.SEAMatchingPreparationWork
