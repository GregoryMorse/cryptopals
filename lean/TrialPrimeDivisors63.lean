import PolynomialMultiplicity63
import Mathlib.Data.Nat.Prime.Basic

set_option autoImplicit false

/-! The source's trial divisor loop and complete removal of repeated factors.
No primality library is called by the algorithm. Prime-divisor coverage is
an invariant of the actual shrinking remainder and increasing trial divisor. -/
namespace Cryptopals.TrialPrimeDivisors63

def strip (divisor : Nat) (atLeastTwo : 2 ≤ divisor) (value : Nat) : Nat :=
  if _active : value ≠ 0 ∧ value % divisor = 0 then strip divisor atLeastTwo (value / divisor) else value
  termination_by value
  decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero _active.1) (by omega)

theorem strip_le (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) : strip divisor two value ≤ value := by
  rw [strip]
  split
  · exact (strip_le divisor two _).trans (Nat.div_le_self _ _)
  · exact Nat.le_refl _
  termination_by value
  decreasing_by apply Nat.div_lt_self; all_goals omega

theorem strip_positive (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) (positive : 0 < value) : 0 < strip divisor two value := by
  rw [strip]
  split
  · rename_i active
    apply strip_positive
    exact Nat.div_pos (Nat.le_of_dvd positive (Nat.dvd_of_mod_eq_zero active.2)) (by omega)
  · exact positive
  termination_by value
  decreasing_by apply Nat.div_lt_self; all_goals omega

theorem strip_not_divisible (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) (positive : 0 < value) : ¬divisor ∣ strip divisor two value := by
  rw [strip]
  split
  · rename_i active
    apply strip_not_divisible
    exact Nat.div_pos (Nat.le_of_dvd positive (Nat.dvd_of_mod_eq_zero active.2)) (by omega)
  · rename_i inactive
    exact fun divides => inactive ⟨by omega, Nat.mod_eq_zero_of_dvd divides⟩
  termination_by value
  decreasing_by apply Nat.div_lt_self; all_goals omega

theorem strip_divides (divisor : Nat) (two : 2 ≤ divisor) (value : Nat) : strip divisor two value ∣ value := by
  rw [strip]
  split
  · rename_i active
    exact (strip_divides divisor two _).trans ⟨divisor, (Nat.div_mul_cancel (Nat.dvd_of_mod_eq_zero active.2)).symm⟩
  · exact dvd_rfl
  termination_by value
  decreasing_by apply Nat.div_lt_self; all_goals omega

theorem strip_preserves_other_primes (divisor : Nat) (two : 2 ≤ divisor) (primeDivisor : Nat.Prime divisor)
    (value prime : Nat) (primeProof : Nat.Prime prime) (different : prime ≠ divisor) :
    prime ∣ strip divisor two value ↔ prime ∣ value := by
  rw [strip]
  split
  · rename_i active
    rw [strip_preserves_other_primes divisor two primeDivisor _ prime primeProof different]
    have notDivisor : ¬prime ∣ divisor := fun divides => different ((Nat.prime_dvd_prime_iff_eq primeProof primeDivisor).mp divides)
    have identity := (Nat.mul_div_cancel' (Nat.dvd_of_mod_eq_zero active.2)).symm
    conv_rhs => rw [identity]
    simp only [primeProof.dvd_mul, notDivisor, false_or]
  · rfl
  termination_by value
  decreasing_by apply Nat.div_lt_self; all_goals omega

structure State (original : Nat) where
  remaining : Nat
  positive : 0 < remaining
  divisor : Nat
  two : 2 ≤ divisor
  found : List Nat
  primes : ∀ prime ∈ found, Nat.Prime prime
  coverage : ∀ prime, Nat.Prime prime → (prime ∣ original ↔ prime ∈ found ∨ prime ∣ remaining)
  noSmall : ∀ prime, Nat.Prime prime → prime < divisor → ¬prime ∣ remaining

theorem trial_is_prime {original : Nat} (state : State original) (divides : state.divisor ∣ state.remaining) : Nat.Prime state.divisor := by
  by_contra composite
  have prime := Nat.minFac_prime (by have := state.two; omega : state.divisor ≠ 1)
  have bound := Nat.minFac_le (by have := state.two; omega : 0 < state.divisor)
  have smaller : state.divisor.minFac < state.divisor := by
    have different : state.divisor.minFac ≠ state.divisor := fun same => composite (same ▸ prime)
    omega
  exact state.noSmall _ prime smaller ((Nat.minFac_dvd _).trans divides)

def next {original : Nat} (state : State original) : State original := by
  if divides : state.divisor ∣ state.remaining then
    have prime := trial_is_prime state divides
    exact {
      remaining := strip state.divisor state.two state.remaining
      positive := strip_positive _ _ _ state.positive
      divisor := state.divisor + 1
      two := by have := state.two; omega
      found := state.found ++ [state.divisor]
      primes := by intro p member; rcases List.mem_append.mp member with earlier | current
                   · exact state.primes p earlier
                   · have same := List.mem_singleton.mp current; exact same ▸ prime
      coverage := by
        intro p pp
        rw [state.coverage p pp]
        by_cases same : p = state.divisor
        · subst p; simp [divides]
        · simp only [List.mem_append, List.mem_singleton, same, or_false,
            strip_preserves_other_primes _ _ prime _ p pp same]
      noSmall := by
        intro p pp bound
        by_cases same : p = state.divisor
        · subst p; exact strip_not_divisible _ _ _ state.positive
        · have smaller : p < state.divisor := by omega
          exact fun dividesNew => state.noSmall p pp smaller (dividesNew.trans (strip_divides _ _ _)) }
  else exact {
    state with
    divisor := state.divisor + 1
    two := by have := state.two; omega
    noSmall := by
      intro p pp bound
      by_cases same : p = state.divisor
      · exact same ▸ divides
      · exact state.noSmall p pp (by omega) }

theorem next_divisor {original : Nat} (state : State original) : (next state).divisor = state.divisor + 1 := by
  unfold next
  split <;> rfl

theorem next_remaining_le {original : Nat} (state : State original) : (next state).remaining ≤ state.remaining := by
  unfold next
  split
  · exact strip_le _ _ _
  · exact Nat.le_refl _

def measure {original : Nat} (state : State original) : Nat := state.remaining - state.divisor

theorem next_strict {original : Nat} (state : State original) (active : state.divisor * state.divisor ≤ state.remaining) :
    measure (next state) < measure state := by
  have trial := state.two
  have smaller := next_remaining_le state
  have divisor := next_divisor state
  have before : state.divisor < state.remaining := by nlinarith
  unfold measure
  omega

def loop {original : Nat} (state : State original) : State original :=
  if state.divisor * state.divisor ≤ state.remaining then loop (next state) else state
  termination_by measure state
  decreasing_by apply next_strict; assumption

theorem loop_stopped {original : Nat} (state : State original) : ¬(loop state).divisor * (loop state).divisor ≤ (loop state).remaining := by
  rw [loop]
  split
  · exact loop_stopped (next state)
  · assumption
  termination_by measure state
  decreasing_by apply next_strict; assumption

theorem terminal_prime {original : Nat} (state : State original) (nonunit : 1 < (loop state).remaining) : Nat.Prime (loop state).remaining := by
  let terminal := loop state
  change 1 < terminal.remaining at nonunit
  by_contra composite
  have minPrime := Nat.minFac_prime (by omega : terminal.remaining ≠ 1)
  have minSquare := Nat.minFac_sq_le_self terminal.positive composite
  have stopped := loop_stopped state
  have small : terminal.remaining.minFac < terminal.divisor := by
    change ¬terminal.divisor * terminal.divisor ≤ terminal.remaining at stopped
    nlinarith
  exact terminal.noSmall _ minPrime small (Nat.minFac_dvd _)

def initial (original : Nat) (positive : 0 < original) : State original where
  remaining := original
  positive := positive
  divisor := 2
  two := by decide
  found := []
  primes := by simp
  coverage := by intro prime _; simp
  noSmall := by intro prime pp smaller; have := pp.two_le; omega

def primes (original : Nat) (positive : 0 < original) : List Nat :=
  let terminal := loop (initial original positive)
  terminal.found ++ if 1 < terminal.remaining then [terminal.remaining] else []

theorem primes_are_prime (original : Nat) (positive : 0 < original) : ∀ prime ∈ primes original positive, Nat.Prime prime := by
  intro prime member
  rcases List.mem_append.mp member with earlier | last
  · exact (loop (initial original positive)).primes prime earlier
  · split at last
    · have same := List.mem_singleton.mp last
      subst prime
      exact terminal_prime _ (by assumption)
    · cases last

theorem primes_complete (original : Nat) (positive : 0 < original) (prime : Nat) :
    prime ∈ primes original positive ↔ Nat.Prime prime ∧ prime ∣ original := by
  let terminal := loop (initial original positive)
  constructor
  · intro member
    have pp := primes_are_prime original positive prime member
    refine ⟨pp, (terminal.coverage prime pp).mpr ?_⟩
    rcases List.mem_append.mp member with earlier | last
    · exact Or.inl earlier
    · split at last
      · right; have same := List.mem_singleton.mp last; rw [same]
      · cases last
  · rintro ⟨pp, divides⟩
    rcases (terminal.coverage prime pp).mp divides with earlier | last
    · exact List.mem_append_left _ earlier
    · have large : 1 < terminal.remaining := lt_of_lt_of_le pp.one_lt (Nat.le_of_dvd terminal.positive last)
      have equal := (Nat.prime_dvd_prime_iff_eq pp (terminal_prime _ large)).mp last
      change prime ∈ terminal.found ++ (if 1 < terminal.remaining then [terminal.remaining] else [])
      apply List.mem_append_right
      simp only [large, ite_true, List.mem_singleton]
      exact equal

theorem division_guard (remaining divisor : Nat) (two : 2 ≤ divisor) :
    divisor ≤ remaining / divisor ↔ divisor * divisor ≤ remaining := Nat.le_div_iff_mul_le (by omega)

def rounds {original : Nat} (state : State original) : Nat :=
  if state.divisor * state.divisor ≤ state.remaining then rounds (next state) + 1 else 0
  termination_by measure state
  decreasing_by apply next_strict; assumption

theorem rounds_bound {original : Nat} (state : State original) : rounds state ≤ measure state := by
  rw [rounds]
  split
  · rename_i active
    have next := rounds_bound (next state)
    have smaller := next_strict state active
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by apply next_strict; assumption

end Cryptopals.TrialPrimeDivisors63
