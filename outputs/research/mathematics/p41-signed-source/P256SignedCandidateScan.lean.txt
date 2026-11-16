import P256SignedSequence

set_option autoImplicit false

/-! Finite adaptive next-digit elimination. The source state can contain
the complete prior history; no independence or truthful-response law is
built into the algorithm. Empty and singleton sets stop immediately. -/
namespace Cryptopals.P256SignedCandidateScan

structure Observation where
  prediction : Int → Bool
  response : Bool
  available : Bool

def Observation.Agrees (observation : Observation) (digit : Int) : Prop :=
  observation.available = true → observation.prediction digit = observation.response

def Observation.keeps (observation : Observation) (digit : Int) : Bool :=
  if observation.available then decide (observation.prediction digit = observation.response) else true

def skipped : Observation := ⟨fun _ => false, false, false⟩

structure ScanResult (S : Type*) where
  state : S
  candidates : List Int
  observations : List Observation

def scan {S : Type*} (next : S → Observation × S) : Nat → S → List Int → ScanResult S
  | 0, state, candidates => ⟨state, candidates, []⟩
  | fuel + 1, state, candidates =>
      if candidates.length ≤ 1 then ⟨state, candidates, []⟩ else
        let current := next state
        let later := scan next fuel current.2 (candidates.filter current.1.keeps)
        ⟨later.state, later.candidates, current.1 :: later.observations⟩

def alphabet (accumulator : Int) : List Int :=
  if accumulator = 0 then (List.range 16).map (fun index : Nat => (index : Int) + 1)
  else (List.range 33).map (fun index : Nat => (index : Int) - 16)

def extend (accumulator digit : Int) : Int := 32 * accumulator + digit

def admissible (order : Nat) (accumulator : Int) : List Int :=
  (alphabet accumulator).filter (fun digit => decide (0 ≤ extend accumulator digit ∧ extend accumulator digit < (order : Int)))

@[simp] theorem keeps_iff (observation : Observation) (digit : Int) :
    observation.keeps digit = true ↔ observation.Agrees digit := by
  cases present : observation.available <;> simp [Observation.keeps, Observation.Agrees, present]

theorem scan_membership {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) (digit : Int) :
    digit ∈ (scan next fuel state candidates).candidates ↔
      digit ∈ candidates ∧ ∀ observation ∈ (scan next fuel state candidates).observations,
        observation.Agrees digit := by
  induction fuel generalizing state candidates with
  | zero => simp [scan]
  | succ fuel ih =>
      by_cases short : candidates.length ≤ 1
      · simp [scan, short]
      · cases current : next state with
        | mk observation nextState =>
            simpa [scan, short, current, keeps_iff, and_assoc] using
              ih nextState (candidates.filter observation.keeps)

theorem scan_observation_bound {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) :
    (scan next fuel state candidates).observations.length ≤ fuel := by
  induction fuel generalizing state candidates with
  | zero => simp [scan]
  | succ fuel ih =>
      by_cases short : candidates.length ≤ 1
      · simp [scan, short]
      · cases current : next state with
        | mk observation nextState =>
            simpa [scan, short, current] using
              Nat.succ_le_succ (ih nextState (candidates.filter observation.keeps))

theorem scan_candidate_bound {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) :
    (scan next fuel state candidates).candidates.length ≤ candidates.length := by
  induction fuel generalizing state candidates with
  | zero => exact le_refl _
  | succ fuel ih =>
      by_cases short : candidates.length ≤ 1
      · simp [scan, short]
      · cases current : next state with
        | mk observation nextState =>
            simpa only [scan, short, ↓reduceIte, current] using
              (ih nextState (candidates.filter observation.keeps)).trans (List.length_filter_le _ _)

theorem scan_nodup {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) (unique : candidates.Nodup) :
    (scan next fuel state candidates).candidates.Nodup := by
  induction fuel generalizing state candidates with
  | zero => exact unique
  | succ fuel ih =>
      by_cases short : candidates.length ≤ 1
      · simpa only [scan, short, ↓reduceIte] using unique
      · cases current : next state with
        | mk observation nextState =>
            simpa only [scan, short, ↓reduceIte, current] using
              ih nextState (candidates.filter observation.keeps) (List.Nodup.filter _ unique)

theorem unresolved_uses_full_budget {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int)
    (unresolved : 2 ≤ (scan next fuel state candidates).candidates.length) :
    (scan next fuel state candidates).observations.length = fuel := by
  induction fuel generalizing state candidates with
  | zero => rfl
  | succ fuel ih =>
      by_cases short : candidates.length ≤ 1
      · simp only [scan, short, ↓reduceIte] at unresolved
        omega
      · cases current : next state with
        | mk observation nextState =>
            have later : 2 ≤ (scan next fuel nextState (candidates.filter observation.keeps)).candidates.length := by
              simpa only [scan, short, ↓reduceIte, current] using unresolved
            simpa only [scan, short, ↓reduceIte, current, List.length_cons] using
              congrArg Nat.succ (ih nextState (candidates.filter observation.keeps) later)

theorem retains_true_digit {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) (actual : Int)
    (included : actual ∈ candidates)
    (truth : ∀ observation ∈ (scan next fuel state candidates).observations,
      observation.Agrees actual) :
    actual ∈ (scan next fuel state candidates).candidates :=
  (scan_membership next fuel state candidates actual).2 ⟨included, truth⟩

theorem rejects_witnessed_digit {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) (digit : Int)
    (observation : Observation) (used : observation ∈ (scan next fuel state candidates).observations)
    (different : ¬ observation.Agrees digit) :
    digit ∉ (scan next fuel state candidates).candidates := by
  intro remains
  exact different (((scan_membership next fuel state candidates digit).1 remains).2 observation used)

private theorem singleton_of_unique_member (values : List Int) (actual : Int)
    (unique : values.Nodup) (present : actual ∈ values)
    (only : ∀ value ∈ values, value = actual) : values = [actual] := by
  cases values with
  | nil => simp at present
  | cons first rest =>
      have same : first = actual := only first (by simp)
      subst first
      cases rest with
      | nil => rfl
      | cons second later =>
          have equal : second = actual := only second (by simp)
          have absent := (List.nodup_cons.mp unique).1
          exact False.elim (absent (by simp [equal]))

theorem separated_scan_is_singleton {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) (actual : Int)
    (unique : candidates.Nodup) (included : actual ∈ candidates)
    (truth : ∀ observation ∈ (scan next fuel state candidates).observations,
      observation.Agrees actual)
    (separates : ∀ rival ∈ candidates, rival ≠ actual →
      ∃ observation ∈ (scan next fuel state candidates).observations,
        ¬ observation.Agrees rival) :
    (scan next fuel state candidates).candidates = [actual] := by
  apply singleton_of_unique_member _ actual (scan_nodup next fuel state candidates unique)
    (retains_true_digit next fuel state candidates actual included truth)
  intro rival remaining
  by_contra different
  have prior := ((scan_membership next fuel state candidates rival).1 remaining).1
  obtain ⟨observation, used, rejects⟩ := separates rival prior different
  exact rejects_witnessed_digit next fuel state candidates rival observation used rejects remaining

theorem alphabet_initial_iff (digit : Int) : digit ∈ alphabet 0 ↔ 1 ≤ digit ∧ digit ≤ 16 := by
  simp only [alphabet, ↓reduceIte, List.mem_map, List.mem_range]
  constructor
  · rintro ⟨index, within, rfl⟩
    omega
  · intro within
    refine ⟨(digit - 1).toNat, ?_, ?_⟩
    · omega
    · omega

theorem alphabet_later_iff (accumulator digit : Int) (nonzero : accumulator ≠ 0) :
    digit ∈ alphabet accumulator ↔ -16 ≤ digit ∧ digit ≤ 16 := by
  simp only [alphabet, nonzero, ↓reduceIte, List.mem_map, List.mem_range]
  constructor
  · rintro ⟨index, within, rfl⟩
    omega
  · intro within
    refine ⟨(digit + 16).toNat, ?_, ?_⟩ <;> omega

theorem alphabet_bound (accumulator : Int) : (alphabet accumulator).length ≤ 33 := by
  by_cases zero : accumulator = 0 <;> simp [alphabet, zero]

theorem alphabet_nodup (accumulator : Int) : (alphabet accumulator).Nodup := by
  by_cases zero : accumulator = 0
  · simp only [alphabet, zero, ↓reduceIte]
    have injective : Function.Injective (fun index : Nat => (index : Int) + 1) := by
      intro a b equal
      change (a : Int) + 1 = (b : Int) + 1 at equal
      omega
    exact List.Nodup.map injective (show (List.range 16).Nodup from List.nodup_range)
  · simp only [alphabet, zero, ↓reduceIte]
    have injective : Function.Injective (fun index : Nat => (index : Int) - 16) := by
      intro a b equal
      change (a : Int) - 16 = (b : Int) - 16 at equal
      omega
    exact List.Nodup.map injective (show (List.range 33).Nodup from List.nodup_range)

theorem admissible_membership (order : Nat) (accumulator digit : Int) :
    digit ∈ admissible order accumulator ↔ digit ∈ alphabet accumulator ∧
      0 ≤ extend accumulator digit ∧ extend accumulator digit < (order : Int) := by
  simp [admissible]

theorem admissible_bound (order : Nat) (accumulator : Int) : (admissible order accumulator).length ≤ 33 :=
  (List.length_filter_le _ _).trans (alphabet_bound accumulator)

theorem admissible_nodup (order : Nat) (accumulator : Int) : (admissible order accumulator).Nodup :=
  List.Nodup.filter _ (alphabet_nodup accumulator)

end Cryptopals.P256SignedCandidateScan
