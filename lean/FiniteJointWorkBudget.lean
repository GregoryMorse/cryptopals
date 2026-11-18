import FinitePrefixTailBudget
import FiniteRationalProgress
import UniformBelowAdaptive

set_option autoImplicit false

/-! Combine an unfinished-rank event and adaptive sampler exhaustion on one
finite stream, and account for all work even on exhausted outcomes. -/
namespace Cryptopals.FiniteJointWorkBudget

open FiniteStoppedWindow FinitePrefixBudget FinitePrefixTailBudget
open FiniteBlockProgress FiniteRationalProgress FiniteCappedSamplerCounts
open UniformBelowSource UniformBelowAdaptive
open UniformBelowSchedule (Request Run)
open scoped BigOperators

variable {Ω α : Type*} {total : Nat}

theorem bounded_by_two_events [Finite Ω] (failure first second : Ω → Prop) (bits : Nat)
    (contained : ∀ w, failure w → first w ∨ second w)
    (firstBound : (2 : Nat) ^ (bits + 1) * count first ≤ Nat.card Ω)
    (secondBound : (2 : Nat) ^ (bits + 1) * count second ≤ Nat.card Ω) :
    (2 : Nat) ^ bits * count failure ≤ Nat.card Ω := by
  let scale := (2 : Nat) ^ (bits + 1)
  have positive : 0 < scale := pow_pos (by decide) _
  have allocated : (2 : Nat) ^ bits * (1 * scale + 1 * scale) ≤ scale * scale := by
    simp only [one_mul, ← two_mul, ← Nat.mul_assoc]
    exact le_rfl
  have union := two_event_power_bound first second scale scale 1 1 bits positive positive
    (by simpa only [one_mul] using firstBound) (by simpa only [one_mul] using secondBound) allocated
  let includeEvent (w : {w // failure w}) : {w // first w ∨ second w} :=
    ⟨w.val, contained w.val w.property⟩
  have injective : Function.Injective includeEvent := by
    intro a b equal
    exact Subtype.ext (congrArg (fun w : {w // first w ∨ second w} => w.val) equal)
  exact (Nat.mul_le_mul_left _ (Nat.card_le_card_of_injective includeEvent injective)).trans union

/-- Charge the report actually returned by each request, including exhaustion. -/
def samplerWork (choose : List Sample → Request) (charge : Run → Sample → Nat) (words : List Nat) :
    Nat → Nat
  | 0 => 0
  | steps + 1 =>
    let prior := run choose words steps
    samplerWork choose charge words steps + charge prior (nextSample choose words prior)

theorem sampler_work_le (choose : List Sample → Request) (charge : Run → Sample → Nat)
    (words : List Nat) (steps fixedCost wordCost : Nat)
    (bounded : ∀ i < steps,
      let prior := run choose words i
      let report := nextSample choose words prior
      charge prior report ≤ fixedCost + wordCost * report.used) :
    samplerWork choose charge words steps ≤ steps * fixedCost + wordCost * (run choose words steps).used := by
  induction steps with
  | zero => simp [samplerWork, run]
  | succ i ih =>
    let prior := run choose words i
    let report := nextSample choose words prior
    have before := ih (fun j hj => bounded j (hj.trans (Nat.lt_succ_self i)))
    have next := bounded i (Nat.lt_succ_self i)
    change samplerWork choose charge words i + charge prior report ≤
      (i + 1) * fixedCost + wordCost * (prior.used + report.used)
    calc
      _ ≤ i * fixedCost + wordCost * prior.used + (fixedCost + wordCost * report.used) :=
        Nat.add_le_add before next
      _ = _ := by
        rw [Nat.succ_mul, Nat.mul_add]
        ac_rfl

theorem shared_stream_budget [Finite α] [Nonempty α] (encode : α → Nat)
    (choose : List Sample → Request) (requests maximum bits : Nat)
    (bounded : ∀ prior, (choose prior).attempts ≤ maximum)
    (available : requests * maximum ≤ total)
    (acceptance : ∀ i : Fin requests, ∀ prior : Reached encode choose i.val total,
      let request := choose prior.val.outputs
      2 * rejects encode request.bound ≤ Nat.card α ∧ bits + 1 + Nat.clog 2 requests ≤ request.attempts)
    (rank : Words α total → Nat → Nat) (blocks scale stall : Nat)
    {States : Fin blocks → Nat → Type*} [∀ index i, Fintype (States index i)]
    (rules : (index : Fin blocks) → (i : Nat) → Rule α total (States index i))
    (history : (index : Fin blocks) → (i : Nat) → States index i → Prop)
    (test : (index : Fin blocks) → (i : Nat) → (state : States index i) →
      Words α ((rules index i).width state) → Prop)
    (positiveProgress : stall < scale) (initial : ∀ w, rank w 0 ≤ blocks)
    (nonincreasing : ∀ w, Antitone (rank w))
    (advance : let width := blockSteps scale stall (bits + 1 + Nat.clog 2 blocks)
      ∀ index i, i < width → ∀ w,
        history index (i + 1) ((rules index (i + 1)).read w) ↔
          history index i ((rules index i).read w) ∧ (rules index i).event (test index i) w)
    (ends : let width := blockSteps scale stall (bits + 1 + Nat.clog 2 blocks)
      ∀ index w, history index width ((rules index width).read w) ↔ BlockStalls rank width index.val w)
    (localBound : let width := blockSteps scale stall (bits + 1 + Nat.clog 2 blocks)
      ∀ index i, i < width → ∀ state, history index i state →
        scale * count (test index i state) ≤ stall * Nat.card α ^ (rules index i).width state)
    (failure : Words α total → Prop)
    (contained : ∀ w, failure w → 0 < rank w (workSteps blocks scale stall (bits + 1)) ∨
      exhausted choose (List.ofFn fun i => encode (w i)) requests)
    (charge : Run → Sample → Nat) (fixedCost wordCost progressCost : Nat)
    (progressWork : Words α total → Nat → Nat)
    (progressBound : ∀ w i, i < workSteps blocks scale stall (bits + 1) → progressWork w i ≤ progressCost)
    (samplerBound : ∀ w : Words α total, ∀ i < requests,
      let words := List.ofFn fun j => encode (w j)
      let prior := run choose words i
      let report := nextSample choose words prior
      charge prior report ≤ fixedCost + wordCost * report.used) :
    let steps := workSteps blocks scale stall (bits + 1)
    (2 : Nat) ^ bits * count failure ≤ Nat.card (Words α total) ∧
      (∀ w : Words α total,
        let words := List.ofFn fun i => encode (w i)
        (run choose words requests).used ≤ requests * maximum ∧
          (∑ i ∈ Finset.range steps, progressWork w i) + samplerWork choose charge words requests ≤
            steps * progressCost + requests * (fixedCost + wordCost * maximum)) := by
  let steps := workSteps blocks scale stall (bits + 1)
  have progressRisk := prefix_rational_work_bound rank blocks scale stall (bits + 1) rules history test
    positiveProgress initial nonincreasing advance ends localBound
  have samplerRisk := half_acceptance_power_bound encode choose requests maximum (bits + 1)
    bounded available acceptance
  refine ⟨bounded_by_two_events failure _ _ bits contained progressRisk samplerRisk, ?_⟩
  intro w
  let words := List.ofFn fun i => encode (w i)
  have within := used_le_budget choose words requests maximum bounded
  have actual := sampler_work_le choose charge words requests fixedCost wordCost (samplerBound w)
  have progressTotal : (∑ i ∈ Finset.range steps, progressWork w i) ≤ steps * progressCost := by
    calc
      _ ≤ ∑ _ ∈ Finset.range steps, progressCost :=
        Finset.sum_le_sum fun i hi => progressBound w i (Finset.mem_range.mp hi)
      _ = _ := by simp
  refine ⟨within, ?_⟩
  calc
    _ ≤ steps * progressCost + (requests * fixedCost + wordCost * (run choose words requests).used) :=
      Nat.add_le_add progressTotal actual
    _ ≤ steps * progressCost + (requests * fixedCost + wordCost * (requests * maximum)) :=
      Nat.add_le_add_left (Nat.add_le_add_left (Nat.mul_le_mul_left _ within) _) _
    _ = _ := by
      rw [Nat.mul_add]
      ac_rfl

end Cryptopals.FiniteJointWorkBudget
