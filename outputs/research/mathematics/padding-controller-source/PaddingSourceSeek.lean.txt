import PaddingBandProgress
import PaddingSourceScan

set_option autoImplicit false

namespace Cryptopals.PaddingSourceSeek
open PaddingIntervals PaddingOracleHostRefine PaddingOracleSourceTrace PaddingBandProgress

def window (interval : Interval) (modulus b quotient : Int) : Band :=
  ⟨ceilDiv (2 * b + quotient * modulus) interval.2,
    (3 * b - 1 + quotient * modulus) / interval.1, none, some quotient⟩

structure Seek where
  answer : Option Int
  skipped : List Band
  windows : Nat
deriving DecidableEq, Repr

/-- Skip only provably empty windows, recording every quotient in order. -/
def seek (interval : Interval) (modulus b first : Int) : Nat → Seek
  | 0 => ⟨none, [], 0⟩
  | fuel + 1 =>
      let current := window interval modulus b first
      if current.first ≤ current.last then ⟨some first, [], 1⟩
      else
        let later := seek interval modulus b (first + 1) fuel
        ⟨later.answer, current :: later.skipped, later.windows + 1⟩

def EmptyChain (interval : Interval) (modulus b first next : Int) : List Band → Prop
  | [] => first = next
  | current :: rest => current = window interval modulus b first ∧ current.last < current.first ∧
      EmptyChain interval modulus b (first + 1) next rest

theorem windows_le (interval : Interval) (modulus b first : Int) (fuel : Nat) :
    (seek interval modulus b first fuel).windows ≤ fuel := by
  induction fuel generalizing first with
  | zero => exact Nat.le_refl _
  | succ fuel ih =>
    rw [seek]
    dsimp only
    split
    · change 1 ≤ fuel + 1
      omega
    · change (seek interval modulus b (first + 1) fuel).windows + 1 ≤ fuel + 1
      exact Nat.add_le_add_right (ih (first + 1)) 1

theorem found_shape (interval : Interval) (modulus b first quotient : Int) (fuel : Nat)
    (found : (seek interval modulus b first fuel).answer = some quotient) :
    EmptyChain interval modulus b first quotient (seek interval modulus b first fuel).skipped ∧
    (window interval modulus b quotient).first ≤ (window interval modulus b quotient).last ∧
    (seek interval modulus b first fuel).windows = (seek interval modulus b first fuel).skipped.length + 1 := by
  induction fuel generalizing first with
  | zero => cases found
  | succ fuel ih =>
    by_cases valid : (window interval modulus b first).first ≤ (window interval modulus b first).last
    · rw [seek, ite_eq_left valid] at found ⊢
      have same := Option.some.inj found
      cases same
      exact ⟨rfl, valid, rfl⟩
    · rw [seek, ite_eq_right valid] at found ⊢
      have later := ih (first + 1) found
      exact ⟨⟨rfl, by omega, later.1⟩, later.2.1, by simpa only [List.length_cons] using congrArg (· + 1) later.2.2⟩

theorem chain_length (interval : Interval) (modulus b first next : Int) (skipped : List Band)
    (chain : EmptyChain interval modulus b first next skipped) : next = first + (skipped.length : Int) := by
  induction skipped generalizing first with
  | nil =>
    change first = next at chain
    simp only [List.length_nil, Int.natCast_zero, Int.add_zero]
    exact chain.symm
  | cons current rest ih =>
    have later := ih (first + 1) chain.2.2
    simp only [List.length_cons, Int.natCast_add, Int.natCast_one]
    omega

theorem skipped_empty (interval : Interval) (modulus b first : Int) (fuel : Nat) :
    ∀ current ∈ (seek interval modulus b first fuel).skipped,
      current.last < current.first ∧ current.accepted = none := by
  induction fuel generalizing first with
  | zero => intro current member; cases member
  | succ fuel ih =>
    rw [seek]
    dsimp only
    split
    · intro current member; cases member
    · rename_i invalid
      intro current member
      rcases List.mem_cons.mp member with same | later
      · subst current
        exact ⟨by omega, rfl⟩
      · exact ih (first + 1) current later

theorem skipped_responses (accepts : Int → Prop) (interval : Interval) (modulus b first : Int) (fuel : Nat) :
    ∀ current ∈ (seek interval modulus b first fuel).skipped, BandResponses accepts current := by
  intro current member
  obtain ⟨empty, noHit⟩ := skipped_empty interval modulus b first fuel current member
  unfold BandResponses rejectedEnd
  rw [noHit]
  change (∀ value, current.first ≤ value → value ≤ current.last → ¬accepts value) ∧ True
  exact ⟨by intro value lower upper; omega, trivial⟩

theorem skipped_query_count (interval : Interval) (modulus b first : Int) (fuel : Nat) :
    ((seek interval modulus b first fuel).skipped.map bandQueries).sum = 0 := by
  have every : ∀ current ∈ (seek interval modulus b first fuel).skipped, bandQueries current = 0 := by
    intro current member
    obtain ⟨empty, noHit⟩ := skipped_empty interval modulus b first fuel current member
    simp only [bandQueries, rejectedEnd, noHit, Option.toList_none, List.length_nil, Nat.add_zero]
    omega
  have sumZero : ∀ values : List Band, (∀ current ∈ values, bandQueries current = 0) →
      (values.map bandQueries).sum = 0 := by
    intro values
    induction values with
    | nil => intro allZero; rfl
    | cons current rest ih =>
      intro allZero
      simp only [List.map_cons, List.sum_cons]
      rw [allZero current (by simp), ih (by intro later member; exact allZero later (by simp [member]))]
  exact sumZero _ every

theorem seek_complete (interval : Interval) (modulus b first target : Int) (fuel : Nat)
    (range : first ≤ target ∧ target < first + (fuel : Int))
    (nonempty : (window interval modulus b target).first ≤ (window interval modulus b target).last) :
    (seek interval modulus b first fuel).answer ≠ none := by
  induction fuel generalizing first with
  | zero => omega
  | succ fuel ih =>
    rw [seek]
    dsimp only
    split
    · simp
    · rename_i invalid
      have different : target ≠ first := by intro same; subst target; exact invalid nonempty
      exact ih (first + 1) ⟨by omega, by omega⟩

theorem bounded_seek_complete (interval : Interval) (modulus b first : Int)
    (positiveB : 0 < b) (firstNonnegative : 0 ≤ first) (positiveModulus : 0 < modulus)
    (inside : 2 * b ≤ interval.1 ∧ interval.1 ≤ interval.2 ∧ interval.2 < 3 * b) :
    (seek interval modulus b first (3 * b).toNat).answer ≠ none := by
  let target := milestoneQuotient interval.1 first
  have range := quotient_milestone_bounds interval.1 first (by omega)
  have member := milestone_in_band interval.1 interval.2 first modulus b positiveB firstNonnegative positiveModulus inside
  have limits := (intRange_mem _ _ _).mp member
  apply seek_complete interval modulus b first target (3 * b).toNat
  · dsimp only [target]
    omega
  · exact Int.le_trans limits.1 limits.2

theorem chain_append_shape (interval : Interval) (modulus b first next hit : Int) (skipped bands : List Band)
    (chain : EmptyChain interval modulus b first next skipped)
    (tailShape : SingleShape modulus b interval next hit bands) :
    SingleShape modulus b interval first hit (skipped ++ bands) := by
  induction skipped generalizing first with
  | nil =>
    change first = next at chain
    subst first
    exact tailShape
  | cons current rest ih =>
    obtain ⟨same, _, later⟩ := chain
    subst current
    exact ⟨rfl, rfl, rfl, ih (first + 1) later⟩

end Cryptopals.PaddingSourceSeek
