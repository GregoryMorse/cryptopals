import P256SignedRecovery

set_option autoImplicit false

/-! Completion is derived from the actual signed word and observations.
The good-data condition describes individual recorded responses and rival
separation, not a successful scan, a recovered prefix or a proposed key. -/
namespace Cryptopals.P256SignedRecoveryWord

open P256SignedSequence P256SignedCompatibility P256SignedCandidateScan P256SignedRecovery

def Region (order : Nat) (known : List Int) (scalar : Nat) : Prop :=
  scalar < order ∧ ∃ rest, visible scalar = known ++ rest

def ready (order : Nat) (known : List Int) (accumulator : Int) (word : List Int) : Bool :=
  (stageCandidates order known accumulator).any
    (fun digit : Int => decide (extend accumulator digit = evaluate accumulator word))

def GoodAlong {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) : S → List Int → Int → List Int → Prop
  | _, _, _, [] => True
  | state, known, accumulator, actual :: rest =>
      if ready order known accumulator (actual :: rest) then True else
      let scanned := stageScan order budget source state known accumulator
      (∀ observation ∈ scanned.observations, observation.Agrees actual) ∧
      (rest ≠ [] → ∀ rival ∈ stageCandidates order known accumulator, rival ≠ actual →
        ∃ observation ∈ scanned.observations, ¬ observation.Agrees rival) ∧
      GoodAlong order budget source scanned.state (known ++ [actual]) (extend accumulator actual) rest

theorem ready_iff (order : Nat) (known : List Int) (accumulator : Int) (word : List Int) :
    ready order known accumulator word = true ↔
      ∃ digit ∈ stageCandidates order known accumulator,
        extend accumulator digit = evaluate accumulator word := by
  simp [ready, List.any_eq_true]

theorem region_initial (order scalar : Nat) : Region order [] scalar ↔ scalar < order := by
  simp [Region]

theorem region_after_digit (order scalar : Nat) (known : List Int) (digit : Int) :
    Region order (known ++ [digit]) scalar ↔
      scalar < order ∧ ∃ rest, visible scalar = known ++ digit :: rest := by
  simp only [Region, List.append_assoc, List.singleton_append]

theorem region_step_covers_true_scalar (order scalar : Nat) (known : List Int)
    (digit : Int) (rest : List Int) (canonical : scalar < order)
    (word : visible scalar = known ++ digit :: rest) : Region order (known ++ [digit]) scalar :=
  (region_after_digit order scalar known digit).2 ⟨canonical, rest, word⟩

theorem complete_prefix_value (scalar : Nat) (width : scalar < 2 ^ 256)
    (known rest : List Int) (word : visible scalar = known ++ rest) :
    evaluate (evaluate 0 known) rest = (scalar : Int) := by
  rw [← evaluate_append, ← word, visible_value scalar width]

theorem complete_prefix_length (scalar : Nat) (known rest : List Int)
    (word : visible scalar = known ++ rest) : known.length + rest.length ≤ 52 := by
  have bound := visible_length scalar
  simpa only [word, List.length_append] using bound

theorem append_numeric_value (known : List Int) (accumulator digit : Int)
    (same : evaluate 0 known = accumulator) :
    evaluate 0 (known ++ [digit]) = extend accumulator digit := by
  rw [evaluate_append, same]
  rfl

theorem next_positive (accumulator digit : Int) (lower : -16 ≤ digit)
    (start : 1 ≤ accumulator ∨ accumulator = 0 ∧ 1 ≤ digit) :
    1 ≤ extend accumulator digit := by
  rcases start with positive | ⟨zero, first⟩
  · exact step_positive accumulator digit positive lower
  · simpa only [extend, zero, mul_zero, zero_add] using first

theorem true_digit_admissible (order secret : Nat) (accumulator digit : Int)
    (rest : List Int) (canonical : secret < order)
    (bounded : Bounded (digit :: rest))
    (whole : evaluate accumulator (digit :: rest) = (secret : Int))
    (start : 1 ≤ accumulator ∨ accumulator = 0 ∧ 1 ≤ digit) :
    digit ∈ admissible order accumulator := by
  have headBounds := bounded_head digit rest bounded
  have positive := next_positive accumulator digit headBounds.1 start
  have below := next_prefix_le_value accumulator digit rest (bounded_tail digit rest bounded) positive
  rw [whole] at below
  apply (admissible_membership order accumulator digit).2
  refine ⟨?_, by omega, ?_⟩
  · by_cases zero : accumulator = 0
    · rw [zero]
      apply (alphabet_initial_iff digit).2
      refine ⟨?_, headBounds.2⟩
      rcases start with previous | first
      · omega
      · exact first.2
    · exact (alphabet_later_iff accumulator digit zero).2 headBounds
  · have orderBound : (secret : Int) < (order : Int) := by exact_mod_cast canonical
    change 32 * accumulator + digit < (order : Int)
    omega

theorem run_stop_success {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (fuel : Nat) (state : S) (known : List Int) (accumulator : Int) (secret : Nat)
    (stopped : (step order budget source check state known accumulator).decision = .stop (some secret)) :
    (run order budget source check (fuel + 1) state known accumulator).key = some secret := by
  simp only [run, stopped]

theorem run_proceed_key {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (fuel : Nat) (state : S) (known : List Int) (accumulator : Int)
    (nextState : S) (nextKnown : List Int) (nextValue : Int)
    (proceeds : (step order budget source check state known accumulator).decision =
      .proceed nextState nextKnown nextValue) :
    (run order budget source check (fuel + 1) state known accumulator).key =
      (run order budget source check fuel nextState nextKnown nextValue).key := by
  simp only [run, proceeds]

theorem run_complete_word {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (secret : Nat) (canonical : secret < order)
    (accepts : check secret = true) (sound : ∀ value, check value = true → value = secret)
    (fuel : Nat) (state : S) (known : List Int) (accumulator digit : Int) (rest : List Int)
    (enough : (digit :: rest).length ≤ fuel) (bounded : Bounded (digit :: rest))
    (whole : evaluate accumulator (digit :: rest) = (secret : Int))
    (start : 1 ≤ accumulator ∨ accumulator = 0 ∧ 1 ≤ digit)
    (path : Path 0 (known ++ digit :: rest) 0)
    (good : GoodAlong order budget source state known accumulator (digit :: rest)) :
    (run order budget source check fuel state known accumulator).key = some secret := by
  induction fuel generalizing state known accumulator digit rest with
  | zero => simp at enough
  | succ fuel ih =>
      let scanned := stageScan order budget source state known accumulator
      have numeric := true_digit_admissible order secret accumulator digit rest canonical bounded whole start
      obtain ⟨boundary, before, afterDigit, crossing, _⟩ := (path_append 0 known (digit :: rest) 0).1 path
      have feasible : compatible (known ++ [digit]) = true := by
        apply (compatible_iff _).2
        exact ⟨afterDigit, (path_append 0 known [digit] afterDigit).2 ⟨boundary, before, afterDigit, crossing, rfl⟩⟩
      have included := (stage_candidates_membership order known accumulator digit).2 ⟨numeric, feasible⟩
      cases found : (findPublic check accumulator (stageCandidates order known accumulator)).key with
      | some value =>
          have exactKey := sound value (find_public_sound check accumulator _ value found)
          subst value
          exact run_stop_success order budget source check fuel state known accumulator secret
            ((step_success_iff _ _ _ _ _ _ _ _).2 found)
      | none =>
          cases rest with
          | nil =>
              have exactValue : extend accumulator digit = (secret : Int) := by
                simpa only [evaluate, extend] using whole
              have exactNat : (extend accumulator digit).toNat = secret := by rw [exactValue]; rfl
              have present := find_public_exact check accumulator _ secret sound digit included exactNat accepts
              rw [found] at present
              cases present
          | cons next later =>
              have notReady : ready order known accumulator (digit :: next :: later) ≠ true := by
                intro early
                obtain ⟨candidate, member, exactValue⟩ := (ready_iff _ _ _ _).1 early
                have exactKey : (extend accumulator candidate).toNat = secret := by
                  rw [exactValue, whole]
                  rfl
                have present := find_public_exact check accumulator _ secret sound candidate member exactKey accepts
                rw [found] at present
                cases present
              have data := good
              change (if ready order known accumulator (digit :: next :: later) then True else
                (∀ observation ∈ scanned.observations, observation.Agrees digit) ∧
                ((next :: later) ≠ [] → ∀ rival ∈ stageCandidates order known accumulator, rival ≠ digit →
                  ∃ observation ∈ scanned.observations, ¬ observation.Agrees rival) ∧
                GoodAlong order budget source scanned.state (known ++ [digit])
                  (extend accumulator digit) (next :: later)) at data
              rw [ite_eq_right notReady] at data
              have singleton : scanned.candidates = [digit] :=
                separated_scan_is_singleton _ _ _ _ digit (stage_candidates_nodup order known accumulator) included data.1
                  (data.2.1 (by simp))
              have proceeds := step_proceeds order budget source check state known accumulator digit found singleton
              rw [run_proceed_key order budget source check fuel state known accumulator
                scanned.state (known ++ [digit]) (extend accumulator digit) proceeds]
              apply ih scanned.state (known ++ [digit]) (extend accumulator digit) next later
              · simp only [List.length_cons] at enough ⊢
                omega
              · exact bounded_tail digit _ bounded
              · exact whole
              · exact Or.inl (next_positive accumulator digit (bounded_head digit _ bounded).1 start)
              · simpa only [List.append_assoc, List.singleton_append] using path
              · exact data.2.2

theorem recover_complete {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (secret : Nat) (canonical : secret < order) (width : secret < 2 ^ 256)
    (accepts : check secret = true) (sound : ∀ value, check value = true → value = secret)
    (good : GoodAlong order budget source state [] 0 (visible secret)) :
    (recover order budget source check state).key = some secret := by
  cases zero : check 0 with
  | true =>
      have same := sound 0 zero
      simp only [recover, zero, ↓reduceIte]
      exact congrArg some same
  | false =>
      have nonzero : secret ≠ 0 := by
        intro same
        rw [same, zero] at accepts
        cases accepts
      cases shape : visible secret with
      | nil => exact False.elim (nonzero ((visible_empty_iff secret width).1 shape))
      | cons digit rest =>
          have enough : (digit :: rest).length ≤ 52 := by simpa only [shape] using visible_length secret
          have bounded : Bounded (digit :: rest) := shape ▸ visible_bounded secret
          have whole : evaluate 0 (digit :: rest) = (secret : Int) := by simpa only [shape] using visible_value secret width
          have first := (visible_first_positive secret width digit rest shape).1
          simp only [recover, zero, Bool.false_eq_true, ↓reduceIte]
          exact run_complete_word order budget source check secret canonical accepts sound 52 state [] 0 digit rest
            enough bounded whole (Or.inr ⟨rfl, first⟩)
            (by simpa only [List.nil_append, shape] using visible_source_path secret width) (shape ▸ good)

end Cryptopals.P256SignedRecoveryWord
