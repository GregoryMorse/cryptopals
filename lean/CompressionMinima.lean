import Mathlib.Data.List.Lex
import Mathlib.Data.List.Induction

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionMinima

variable {α σ : Type} [LinearOrder σ]

def minimum (score : α → σ) : List α → Option σ
  | [] => none
  | first :: rest => match minimum score rest with
      | none => some (score first)
      | some best => some (min (score first) best)

theorem minimum_none (score : α → σ) (items : List α) :
    minimum score items = none ↔ items = [] := by
  cases items with
  | nil => simp [minimum]
  | cons first rest => cases tail : minimum score rest <;> simp [minimum, tail]

theorem minimum_spec (score : α → σ) (items : List α) (best : σ)
    (computed : minimum score items = some best) :
    (∃ item ∈ items, score item = best) ∧ ∀ item ∈ items, best ≤ score item := by
  induction items generalizing best with
  | nil => simp [minimum] at computed
  | cons first rest ih =>
      cases tail : minimum score rest with
      | none =>
          have empty := (minimum_none score rest).mp tail
          subst rest
          simp only [minimum, Option.some.injEq] at computed
          subst best
          simp
      | some prior =>
          have known := ih prior tail
          simp only [minimum, tail, Option.some.injEq] at computed
          subst best
          constructor
          · by_cases left : score first ≤ prior
            · exact ⟨first, by simp, (min_eq_left left).symm⟩
            · obtain ⟨item, member, same⟩ := known.1
              exact ⟨item, by simp [member], same.trans (min_eq_right (le_of_not_ge left)).symm⟩
          · intro item member
            rcases List.mem_cons.mp member with same | later
            · subst item
              exact min_le_left _ _
            · exact le_trans (min_le_right _ _) (known.2 item later)

theorem minimum_of_spec (score : α → σ) (items : List α) (best : σ)
    (attained : ∃ item ∈ items, score item = best)
    (lower : ∀ item ∈ items, best ≤ score item) : minimum score items = some best := by
  cases computed : minimum score items with
  | none =>
      have empty := (minimum_none score items).mp computed
      simp [empty] at attained
  | some found =>
      have known := minimum_spec score items found computed
      obtain ⟨left, leftMember, leftScore⟩ := attained
      obtain ⟨right, rightMember, rightScore⟩ := known.1
      have a := known.2 left leftMember
      have b := lower right rightMember
      rw [leftScore] at a
      rw [rightScore] at b
      have same : found = best := le_antisymm a b
      simp [same]

theorem minimum_snoc (score : α → σ) (items : List α) (item : α) (best : σ)
    (computed : minimum score items = some best) :
    minimum score (items ++ [item]) = some (min best (score item)) := by
  have known := minimum_spec score items best computed
  apply minimum_of_spec
  · by_cases left : best ≤ score item
    · obtain ⟨witness, member, same⟩ := known.1
      exact ⟨witness, by simp [member], same.trans (min_eq_left left).symm⟩
    · exact ⟨item, by simp, (min_eq_right (le_of_not_ge left)).symm⟩
  · intro candidate present
    rcases List.mem_append.mp present with earlier | last
    · exact le_trans (min_le_left _ _) (known.2 candidate earlier)
    · have same : candidate = item := by simpa using last
      subst candidate
      exact min_le_right _ _

def atScore (score : α → σ) (best : σ) (items : List α) : List α :=
  items.filter fun item => decide (score item = best)

def reference (score : α → σ) (cap : Nat) (items : List α) : List α :=
  match minimum score items with
  | none => []
  | some best => (atScore score best items).take cap

def appendCapped (cap : Nat) (items : List α) (item : α) : List α :=
  if items.length < cap then items ++ [item] else items

theorem take_snoc (cap : Nat) (items : List α) (item : α) :
    (items ++ [item]).take cap = appendCapped cap (items.take cap) item := by
  by_cases fits : items.length < cap
  · have full : items.length ≤ cap := by omega
    have extended : (items ++ [item]).length ≤ cap := by simp; omega
    simp [appendCapped, List.take_of_length_le full, List.take_of_length_le extended, fits]
  · have full : cap ≤ items.length := by omega
    rw [List.take_append_of_le_length full]
    simp [appendCapped, List.length_take, Nat.min_eq_left full]

structure State (α σ : Type) where
  best : Option σ
  winners : List α

def initial : State α σ := ⟨none, []⟩

def push (score : α → σ) (cap : Nat) (state : State α σ) (item : α) : State α σ :=
  match state.best with
  | none => ⟨some (score item), [item]⟩
  | some best =>
      if score item < best then ⟨some (score item), [item]⟩
      else if score item = best then ⟨some best, appendCapped cap state.winners item⟩
      else state

def collect (score : α → σ) (cap : Nat) (items : List α) : State α σ :=
  items.foldl (push score cap) initial

def Expected (score : α → σ) (cap : Nat) (items : List α) (state : State α σ) : Prop :=
  state.best = minimum score items ∧ state.winners = reference score cap items

theorem at_score_snoc (score : α → σ) (best : σ) (items : List α) (item : α) :
    atScore score best (items ++ [item]) =
      atScore score best items ++ (if score item = best then [item] else []) := by
  simp only [atScore, List.filter_append]
  by_cases same : score item = best <;> simp [same]

theorem improved_erases_previous (score : α → σ) (items : List α) (best next : σ)
    (computed : minimum score items = some best) (improved : next < best) :
    atScore score next items = [] := by
  have known := (minimum_spec score items best computed).2
  apply List.filter_eq_nil_iff.mpr
  intro item member accepted
  have same : score item = next := of_decide_eq_true accepted
  have lower := known item member
  rw [same] at lower
  exact not_le_of_gt improved lower

theorem push_expected (score : α → σ) (cap : Nat) (positive : 0 < cap)
    (items : List α) (state : State α σ) (item : α) (expected : Expected score cap items state) :
    Expected score cap (items ++ [item]) (push score cap state item) := by
  obtain ⟨bestState, winnersState⟩ := expected
  have singleFits : ([item] : List α).length ≤ cap := by simp; omega
  cases computed : minimum score items with
  | none =>
      have empty := (minimum_none score items).mp computed
      subst items
      have stateBest : state.best = none := by simpa [minimum] using bestState
      simp [Expected, push, stateBest, minimum, reference, atScore,
        List.take_of_length_le singleFits]
  | some best =>
      have stateBest : state.best = some best := bestState.trans computed
      have stateWinners : state.winners = (atScore score best items).take cap := by
        simpa only [reference, computed] using winnersState
      have next := minimum_snoc score items item best computed
      by_cases improved : score item < best
      · have minValue : min best (score item) = score item := min_eq_right (le_of_lt improved)
        have empty := improved_erases_previous score items best (score item) computed improved
        have nextBest : minimum score (items ++ [item]) = some (score item) := by
          simpa only [minValue] using next
        have pushEq : push score cap state item = ⟨some (score item), [item]⟩ := by
          simp [push, stateBest, improved]
        change (push score cap state item).best = _ ∧ (push score cap state item).winners = _
        rw [pushEq]
        constructor
        · exact nextBest.symm
        · simp [reference, nextBest, at_score_snoc, empty, List.take_of_length_le singleFits]
      · by_cases same : score item = best
        · have minValue : min best (score item) = best := by rw [same, min_self]
          have nextBest : minimum score (items ++ [item]) = some best := by
            simpa only [minValue] using next
          have pushEq : push score cap state item = ⟨some best, appendCapped cap state.winners item⟩ := by
            simp [push, stateBest, same]
          change (push score cap state item).best = _ ∧ (push score cap state item).winners = _
          rw [pushEq]
          constructor
          · exact nextBest.symm
          · change appendCapped cap state.winners item = reference score cap (items ++ [item])
            simp only [reference, nextBest]
            rw [at_score_snoc, ite_eq_left same, take_snoc, ← stateWinners]
        · have minValue : min best (score item) = best := min_eq_left (le_of_not_gt improved)
          have nextBest : minimum score (items ++ [item]) = some best := by
            simpa only [minValue] using next
          have pushEq : push score cap state item = state := by simp [push, stateBest, improved, same]
          change (push score cap state item).best = _ ∧ (push score cap state item).winners = _
          rw [pushEq]
          constructor
          · exact stateBest.trans nextBest.symm
          · simp only [reference, nextBest]
            rw [at_score_snoc, ite_eq_right same, List.append_nil]
            exact stateWinners

theorem collect_expected (score : α → σ) (cap : Nat) (positive : 0 < cap) (items : List α) :
    Expected score cap items (collect score cap items) := by
  induction items using List.reverseRecOn with
  | nil => simp [Expected, collect, initial, minimum, reference]
  | append_singleton items item ih =>
      have next := push_expected score cap positive items (collect score cap items) item ih
      simpa only [collect, List.foldl_append, List.foldl_cons, List.foldl_nil] using next

theorem collector_matches_reference (score : α → σ) (cap : Nat) (positive : 0 < cap) (items : List α) :
    (collect score cap items).winners = reference score cap items :=
  (collect_expected score cap positive items).2

theorem reference_length (score : α → σ) (cap : Nat) (items : List α) :
    (reference score cap items).length ≤ cap := by
  unfold reference
  cases minimum score items <;> simp [List.length_take]

theorem reference_minimum (score : α → σ) (cap : Nat) (items : List α) (item : α)
    (present : item ∈ reference score cap items) :
    item ∈ items ∧ ∀ other ∈ items, score item ≤ score other := by
  unfold reference at present
  cases computed : minimum score items with
  | none => simp [computed] at present
  | some best =>
      simp only [computed] at present
      have selected := List.mem_of_mem_take present
      have found := List.mem_filter.mp selected
      have same : score item = best := of_decide_eq_true found.2
      exact ⟨found.1, fun other member => same ▸ (minimum_spec score items best computed).2 other member⟩

end Cryptopals.CompressionMinima
