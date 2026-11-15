import CollisionDynamicDiamond
import CollisionDiamondController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionDynamicBuild

open CollisionJouxController CollisionDynamicDiamond CollisionDiamondMerge CollisionDiamondController

variable {State Payload : Type} [DecidableEq State]

/-- Preserve source order for the saved path table after dynamic pairing. -/
def canonicalize (edges : List (State × Payload)) : List State → Option (List (State × Payload))
  | [] => some []
  | child :: rest =>
      match CollisionDynamicDiamond.lookup child edges with
      | none => none
      | some value => (canonicalize edges rest).map (fun tail => (child, value) :: tail)

theorem canonicalize_sound (edges : List (State × Payload)) (current : List State) (ordered : List (State × Payload))
    (returned : canonicalize edges current = some ordered) :
    ordered.map Prod.fst = current ∧ ∀ entry ∈ ordered, entry ∈ edges := by
  induction current generalizing ordered with
  | nil =>
      simp only [canonicalize, Option.some.injEq] at returned
      subst ordered
      simp
  | cons child rest ih =>
      cases cached : CollisionDynamicDiamond.lookup child edges with
      | none => simp only [canonicalize, cached] at returned; cases returned
      | some value =>
          cases following : canonicalize edges rest with
          | none => simp only [canonicalize, cached, following, Option.map_none] at returned; cases returned
          | some tail =>
              simp only [canonicalize, cached, following, Option.map_some, Option.some.injEq] at returned
              subst ordered
              obtain ⟨keys, belongs⟩ := ih tail following
              refine ⟨by simp only [List.map_cons, keys], ?_⟩
              intro entry member
              rcases List.mem_cons.mp member with rfl | later
              · exact lookup_sound child edges value cached
              · exact belongs entry later

theorem canonicalize_total (edges : List (State × Payload)) (current : List State)
    (covered : ∀ child ∈ current, child ∈ edges.map Prod.fst) :
    ∃ ordered, canonicalize edges current = some ordered := by
  induction current with
  | nil => exact ⟨[], rfl⟩
  | cons child rest ih =>
      obtain ⟨value, cached⟩ := lookup_complete child edges (covered child (by simp))
      obtain ⟨tail, following⟩ := ih (fun state member => covered state (List.mem_cons_of_mem _ member))
      exact ⟨(child, value) :: tail, by simp only [canonicalize, cached, following, Option.map_some]⟩

def Admitted (population stride task : Nat) (current : List State) : Prop :=
  current.Nodup ∧ current.length ≤ population ∧ (task + 1) * stride * population ≤ 256 ^ 15

instance admittedDecidable (population stride task : Nat) (current : List State) :
    Decidable (Admitted population stride task current) := inferInstanceAs (Decidable (_ ∧ _ ∧ _))

def merge (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (task : Nat) (current : List State) : CollisionReliabilityController.Report (Level State) :=
  if Admitted population stride task current then
    let pool := level compress population stride task (min stride (perLine current.length)) current
    ⟨if pool.active = [] then (canonicalize pool.edges current).map (fun ordered => ⟨pool.parents, ordered⟩) else none,
      pool.calls⟩
  else ⟨none, 0⟩

theorem merge_sound (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (task : Nat) (current : List State) (output : Level State)
    (returned : (merge compress population stride perLine task current).outcome = some output) :
    Invariant compress current [] output := by
  by_cases allowed : Admitted population stride task current
  · let pool := level compress population stride task (min stride (perLine current.length)) current
    have valid := level_valid compress population stride task (min stride (perLine current.length)) current
    change Valid compress current pool at valid
    simp only [merge, ite_eq_left allowed] at returned
    change (if pool.active = [] then (canonicalize pool.edges current).map (fun ordered => ⟨pool.parents, ordered⟩) else none) = some output at returned
    by_cases completed : pool.active = []
    · rw [ite_eq_left completed] at returned
      cases saved : canonicalize pool.edges current with
      | none => simp only [saved, Option.map_none] at returned; cases returned
      | some ordered =>
          simp only [saved, Option.map_some, Option.some.injEq] at returned
          subst output
          have data := canonicalize_sound pool.edges current ordered saved
          have count := conserved_count compress current pool valid
          rw [completed] at count
          refine ⟨valid.parentsUnique, by simp, data.1, ?_, ?_⟩
          · simpa only [List.length_nil, Nat.zero_add] using count
          · intro edge member
            exact valid.edgesSound edge (data.2 edge member)
    · rw [ite_eq_right completed] at returned
      cases returned
  · simp only [merge, ite_eq_right allowed] at returned
    cases returned

theorem merge_returns_when_matched (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (task : Nat) (current : List State) (allowed : Admitted population stride task current)
    (completed : (level compress population stride task (min stride (perLine current.length)) current).active = []) :
    ∃ output, (merge compress population stride perLine task current).outcome = some output := by
  let pool := level compress population stride task (min stride (perLine current.length)) current
  have valid := level_valid compress population stride task (min stride (perLine current.length)) current
  have covers : ∀ child ∈ current, child ∈ pool.edges.map Prod.fst := by
    intro child member
    have inside := valid.partition.mem_iff.mp member
    simpa only [completed, List.nil_append] using inside
  obtain ⟨ordered, saved⟩ := canonicalize_total pool.edges current covers
  refine ⟨⟨pool.parents, ordered⟩, ?_⟩
  dsimp only [pool] at saved
  simp only [merge, ite_eq_left allowed, ite_eq_left completed, saved, Option.map_some]
  rfl

theorem merge_work (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (task : Nat) (current : List State) :
    (merge compress population stride perLine task current).calls ≤ min stride (perLine current.length) * current.length := by
  by_cases allowed : Admitted population stride task current
  · simpa only [merge, ite_eq_left allowed] using level_work compress population stride task (min stride (perLine current.length)) current
  · simp only [merge, ite_eq_right allowed]
    exact Nat.zero_le _

theorem merge_work_uniform (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (task : Nat) (current : List State) : (merge compress population stride perLine task current).calls ≤ stride * population := by
  by_cases allowed : Admitted population stride task current
  · exact (merge_work compress population stride perLine task current).trans
      (Nat.mul_le_mul (Nat.min_le_left _ _) allowed.2.1)
  · simp only [merge, ite_eq_right allowed]
    exact Nat.zero_le _

def build (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat) :
    Nat → Nat → List State → CollisionReliabilityController.Report (Diamond State)
  | 0, _, [root] => ⟨some ⟨root, []⟩, 0⟩
  | 0, _, _ => ⟨none, 0⟩
  | depth + 1, task, current =>
      let matched := merge compress population stride perLine task current
      match matched.outcome with
      | none => ⟨none, matched.calls⟩
      | some next =>
          let following := build compress population stride perLine depth (task + 1) next.parents
          ⟨following.outcome.map (fun diamond => ⟨diamond.root, next :: diamond.levels⟩), matched.calls + following.calls⟩

theorem build_certified (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (depth task : Nat) (current : List State) (diamond : Diamond State)
    (returned : (build compress population stride perLine depth task current).outcome = some diamond) :
    diamond.levels.length = depth ∧ Certified compress current diamond.levels diamond.root := by
  induction depth generalizing task current diamond with
  | zero =>
      cases current with
      | nil => simp only [build] at returned; cases returned
      | cons root rest =>
          cases rest with
          | nil =>
              simp only [build, Option.some.injEq] at returned
              subst diamond
              exact ⟨rfl, rfl⟩
          | cons state tail => simp only [build] at returned; cases returned
  | succ depth ih =>
      cases matched : (merge compress population stride perLine task current).outcome with
      | none => simp only [build, matched] at returned; cases returned
      | some next =>
          cases following : (build compress population stride perLine depth (task + 1) next.parents).outcome with
          | none => simp only [build, matched, following, Option.map_none] at returned; cases returned
          | some rest =>
              simp only [build, matched, following, Option.map_some, Option.some.injEq] at returned
              subst diamond
              obtain ⟨count, valid⟩ := ih (task + 1) next.parents rest following
              exact ⟨by simp only [List.length_cons, count], merge_sound compress population stride perLine task current next matched, valid⟩

def price (stride : Nat) (perLine : Nat → Nat) : Nat → Nat → Nat
  | 0, _ => 0
  | depth + 1, count => min stride (perLine count) * count + price stride perLine depth (count / 2)

theorem build_work_price (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (depth task : Nat) (current : List State) :
    (build compress population stride perLine depth task current).calls ≤ price stride perLine depth current.length := by
  induction depth generalizing task current with
  | zero => cases current with
      | nil => exact le_refl _
      | cons root rest => cases rest <;> exact le_refl _
  | succ depth ih =>
      have localWork := merge_work compress population stride perLine task current
      cases matched : (merge compress population stride perLine task current).outcome with
      | none =>
          simpa only [build, matched, price] using localWork.trans (Nat.le_add_right _ _)
      | some next =>
          have valid := merge_sound compress population stride perLine task current next matched
          have count : next.parents.length = current.length / 2 := by
            have doubled := valid.2.2.2.1
            omega
          have remaining := ih (task + 1) next.parents
          rw [count] at remaining
          simpa only [build, matched, price] using Nat.add_le_add localWork remaining

theorem build_work_uniform (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (depth task : Nat) (current : List State) :
    (build compress population stride perLine depth task current).calls ≤ depth * (stride * population) := by
  induction depth generalizing task current with
  | zero => cases current with
      | nil => simp [build]
      | cons root rest => cases rest <;> simp [build]
  | succ depth ih =>
      have localWork := merge_work_uniform compress population stride perLine task current
      cases matched : (merge compress population stride perLine task current).outcome with
      | none =>
          simp only [build, matched, Nat.succ_mul]
          omega
      | some next =>
          have remaining := ih (task + 1) next.parents
          simp only [build, matched, Nat.succ_mul]
          omega

end Cryptopals.CollisionDynamicBuild
