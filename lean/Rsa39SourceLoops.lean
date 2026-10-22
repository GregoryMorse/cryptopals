import Rsa39BoundedSampler
import Rsa39SourcePairLaw
import RSAProductPrime

/-!
Challenge 39 source-loop refinement. A preallocated trial is `none` when its
bounded sampler or nested prime search aborts, and `some value` otherwise.
The imperative Python/C# loops consume trials left to right and stop on the
first accepted value; `abort` is distinct from normal cap exhaustion.
-/

namespace Cryptopals.Rsa39SourceLoops

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

open Cryptopals.Rsa39FirstPrimeLaw
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39PrimeBands
open Cryptopals.Rsa39PairPopulation

inductive ScanResult (α : Type*) where
  | abort
  | exhausted
  | found (value : α)
deriving DecidableEq, Repr

def scanAbortable (good : α → Bool) : List (Option α) → ScanResult α
  | [] => .exhausted
  | none :: _ => .abort
  | some value :: rest =>
      if good value then .found value else scanAbortable good rest

def resultOfFirstGood (result : Option α) : ScanResult α :=
  match result with
  | none => .exhausted
  | some value => .found value

/-- On a fault-free table the source-shaped scan is exactly the ideal
first-good scan, including its first-match tie behavior and finite cap. -/
theorem scan_clean (good : α → Bool) (draws : List α) :
    scanAbortable good (draws.map some) =
      resultOfFirstGood (firstGood good draws) := by
  induction draws with
  | nil => rfl
  | cons value rest ih =>
      simp only [List.map_cons, scanAbortable, firstGood]
      split_ifs <;> simp [resultOfFirstGood, ih]

/-- If the randomized test agrees with the mathematical predicate on every
preallocated trial, its early-exit trace and outcome are identical. This
isolates Miller–Rabin false acceptance as a separate failure event. -/
theorem scan_congr_on (reported truth : α → Bool)
    (draws : List (Option α))
    (hAgree : ∀ value, some value ∈ draws → reported value = truth value) :
    scanAbortable reported draws = scanAbortable truth draws := by
  induction draws with
  | nil => rfl
  | cons trial rest ih =>
      cases trial with
      | none => rfl
      | some value =>
          have hHead := hAgree value (List.mem_cons_self)
          have hTail : ∀ candidate, some candidate ∈ rest →
              reported candidate = truth candidate := by
            intro candidate hMember
            exact hAgree candidate (List.mem_cons_of_mem _ hMember)
          by_cases h : truth value = true
          · simp [scanAbortable, hHead, h]
          · simp [scanAbortable, hHead, h, ih hTail]

theorem scan_found_good (good : α → Bool)
    (draws : List (Option α)) (value : α)
    (h : scanAbortable good draws = .found value) : good value = true := by
  induction draws with
  | nil => simp [scanAbortable] at h
  | cons trial rest ih =>
      cases trial with
      | none => simp [scanAbortable] at h
      | some candidate =>
          by_cases hc : good candidate = true
          · simp [scanAbortable, hc] at h
            subst value
            exact hc
          · simp [scanAbortable, hc] at h
            exact ih h

theorem scan_found_member (good : α → Bool)
    (draws : List (Option α)) (value : α)
    (h : scanAbortable good draws = .found value) : some value ∈ draws := by
  induction draws with
  | nil => simp [scanAbortable] at h
  | cons trial rest ih =>
      cases trial with
      | none => simp [scanAbortable] at h
      | some candidate =>
          by_cases hc : good candidate = true
          · simp [scanAbortable, hc] at h
            subst value
            exact List.mem_cons_self
          · simp [scanAbortable, hc] at h
            exact List.mem_cons_of_mem _ (ih h)

/-- A hard abort can only arise from a consumed failed nested sampler/search;
it cannot be confused with hitting the finite retry cap. -/
theorem scan_abort_implies_fault (good : α → Bool)
    (draws : List (Option α))
    (h : scanAbortable good draws = .abort) : none ∈ draws := by
  induction draws with
  | nil => simp [scanAbortable] at h
  | cons trial rest ih =>
      cases trial with
      | none => simp
      | some candidate =>
          by_cases hc : good candidate = true
          · simp [scanAbortable, hc] at h
          · simp [scanAbortable, hc] at h
            exact List.mem_cons_of_mem _ (ih h)

/-- Normal cap exhaustion means every preallocated trial returned and all
of their values failed the predicate. -/
theorem scan_exhausted_iff (good : α → Bool)
    (draws : List (Option α)) :
    scanAbortable good draws = .exhausted ↔
      ∀ trial ∈ draws, ∃ value, trial = some value ∧ good value = false := by
  induction draws with
  | nil => simp [scanAbortable]
  | cons trial rest ih =>
      cases trial with
      | none => simp [scanAbortable]
      | some candidate =>
          by_cases hc : good candidate = true
          · simp [scanAbortable, hc]
          · have hcFalse : good candidate = false := Bool.eq_false_iff.mpr hc
            simp [scanAbortable, hcFalse, ih]

def primeGood (core : Core) : Bool := decide (core ∈ primeCores)

def sourcePrimeSearch (draws : List (Option Core)) : ScanResult Core :=
  scanAbortable primeGood draws

/-- Each trial carries the actual Miller–Rabin report. The source branches
on that report after its e=3 gcd gate; the truth model branches on primality. -/
def observedPrimeSearch (draws : List (Option (Core × Bool))) :
    ScanResult (Core × Bool) :=
  scanAbortable (fun trial => trial.2) draws

def truePrimeSearch (draws : List (Option (Core × Bool))) :
    ScanResult (Core × Bool) :=
  scanAbortable (fun trial => primeGood trial.1) draws

theorem observedPrimeSearch_agrees (draws : List (Option (Core × Bool)))
    (hNoMisclassification : ∀ trial, some trial ∈ draws →
      trial.2 = primeGood trial.1) :
    observedPrimeSearch draws = truePrimeSearch draws := by
  exact scan_congr_on (fun trial : Core × Bool => trial.2)
    (fun trial : Core × Bool => primeGood trial.1) draws hNoMisclassification

theorem observedPrimeSearch_found_prime
    (draws : List (Option (Core × Bool))) (trial : Core × Bool)
    (hNoMisclassification : ∀ candidate, some candidate ∈ draws →
      candidate.2 = primeGood candidate.1)
    (hFound : observedPrimeSearch draws = .found trial) :
    trial.1 ∈ primeCores := by
  rw [observedPrimeSearch_agrees draws hNoMisclassification] at hFound
  change scanAbortable (fun candidate : Core × Bool => primeGood candidate.1)
    draws = .found trial at hFound
  have hGood : primeGood trial.1 = true :=
    scan_found_good (fun candidate : Core × Bool => primeGood candidate.1)
      draws trial hFound
  simpa only [primeGood, decide_eq_true_eq] using hGood

def coreResult : ScanResult (Core × Bool) → ScanResult Core
  | .abort => .abort
  | .exhausted => .exhausted
  | .found trial => .found trial.1

theorem sourcePrimeSearch_clean (draws : List Core) :
    sourcePrimeSearch (draws.map some) =
      resultOfFirstGood (firstGood primeGood draws) :=
  scan_clean primeGood draws

theorem sourcePrimeSearch_found_prime (draws : List (Option Core))
    (core : Core) (h : sourcePrimeSearch draws = .found core) :
    core ∈ primeCores := by
  have hGood := scan_found_good primeGood draws core h
  simpa [primeGood] using hGood

/-- A forced prime with residue two modulo three passes the host's e=3
gcd gate, so a true prime cannot be rejected by that preliminary filter. -/
theorem e3_coprime_of_mod_three_two (p : Nat) (hMod : p % 3 = 2) :
    Nat.gcd (p - 1) 3 = 1 := by
  have hPrevious : (p - 1) % 3 = 1 := by omega
  have hForm : p - 1 = 1 + 3 * ((p - 1) / 3) := by
    have hDecomp := Nat.mod_add_div (p - 1) 3
    omega
  have hCoprime : Nat.Coprime (p - 1) 3 := by
    rw [hForm]
    exact (Nat.coprime_add_mul_left_left 1 3 _).mpr (by decide)
  exact hCoprime

theorem sourcePrimeSearch_found_coprime (draws : List (Option Core))
    (core : Core) (h : sourcePrimeSearch draws = .found core) :
    Nat.gcd (candidate core - 1) 3 = 1 := by
  have hMember := sourcePrimeSearch_found_prime draws core h
  have hMod := (Finset.mem_filter.mp hMember).2.2
  exact e3_coprime_of_mod_three_two (candidate core) hMod

/-- Combining the two bounded prime searches in a key-pair round. A failed
prime search aborts key generation rather than silently skipping the round. -/
def pairTrial : ScanResult Core → ScanResult Core → Option (Core × Core)
  | .found p, .found q => some (p, q)
  | _, _ => none

def observedPairTrial (first second : List (Option (Core × Bool))) :
    Option (Core × Core) :=
  pairTrial (coreResult (observedPrimeSearch first))
    (coreResult (observedPrimeSearch second))

/-- A failed pair trial has a concrete reason in one of its two prime scans:
either a bounded sampler aborted, or every returned candidate was rejected.
This classifies ordinary cap exhaustion separately from sampler failure. -/
theorem observedPairTrial_none_modes
    (first second : List (Option (Core × Bool)))
    (hNone : observedPairTrial first second = none) :
    none ∈ first ∨
      (∀ trial ∈ first, ∃ value, trial = some value ∧ value.2 = false) ∨
      none ∈ second ∨
      (∀ trial ∈ second, ∃ value, trial = some value ∧ value.2 = false) := by
  cases hFirst : observedPrimeSearch first with
  | abort =>
      exact Or.inl (scan_abort_implies_fault (fun trial : Core × Bool => trial.2)
        first hFirst)
  | exhausted =>
      exact Or.inr (Or.inl ((scan_exhausted_iff
        (fun trial : Core × Bool => trial.2) first).mp hFirst))
  | found p =>
      cases hSecond : observedPrimeSearch second with
      | abort =>
          exact Or.inr (Or.inr (Or.inl
            (scan_abort_implies_fault (fun trial : Core × Bool => trial.2)
              second hSecond)))
      | exhausted =>
          exact Or.inr (Or.inr (Or.inr ((scan_exhausted_iff
            (fun trial : Core × Bool => trial.2) second).mp hSecond)))
      | found q =>
          simp [observedPairTrial, hFirst, hSecond, coreResult, pairTrial] at hNone

theorem observedPairTrial_primes
    (first second : List (Option (Core × Bool))) (pair : Core × Core)
    (hFirst : ∀ trial, some trial ∈ first →
      trial.2 = primeGood trial.1)
    (hSecond : ∀ trial, some trial ∈ second →
      trial.2 = primeGood trial.1)
    (hPair : observedPairTrial first second = some pair) :
    pair.1 ∈ primeCores ∧ pair.2 ∈ primeCores := by
  unfold observedPairTrial at hPair
  cases hP : observedPrimeSearch first with
  | abort => simp [coreResult, pairTrial, hP] at hPair
  | exhausted => simp [coreResult, pairTrial, hP] at hPair
  | found p =>
      cases hQ : observedPrimeSearch second with
      | abort => simp [coreResult, pairTrial, hP, hQ] at hPair
      | exhausted => simp [coreResult, pairTrial, hP, hQ] at hPair
      | found q =>
          simp [coreResult, pairTrial, hP, hQ] at hPair
          subst pair
          exact ⟨observedPrimeSearch_found_prime first p hFirst hP,
            observedPrimeSearch_found_prime second q hSecond hQ⟩

def pairGood (pair : Core × Core) : Bool :=
  decide (pair.1 ≠ pair.2 ∧
    2^2048 ≤ 2 * (candidate pair.1 * candidate pair.2))

/-- The manual Python/C# candidate expression is exactly the Lean
forced-bit candidate for the middle 1022 bits of a sampled word. -/
theorem source_manual_candidate (word : Fin (2^1024)) :
    2^1023 + 2 * ((word.val / 2) % 2^1022) + 1 =
      candidate ⟨(word.val / 2) % 2^1022,
        Nat.mod_lt _ (by positivity)⟩ := rfl

def sourceKeySearch (rounds : List (Option (Core × Core))) :
    ScanResult (Core × Core) := scanAbortable pairGood rounds

abbrev PrimeDraws := List (Option (Core × Bool))
abbrev KeyRound := PrimeDraws × PrimeDraws

def sourceKeyFromObserved (rounds : List KeyRound) :
    ScanResult (Core × Core) :=
  sourceKeySearch (rounds.map
    (fun round => observedPairTrial round.1 round.2))

/-- A returned key pair is made of genuine primes when no Miller–Rabin
report in the preallocated trace misclassifies its candidate. The source
also enforces distinctness and the requested 2048-bit modulus width. -/
theorem sourceKeyFromObserved_found_sound
    (rounds : List KeyRound) (pair : Core × Core)
    (hNoMisclassification : ∀ round ∈ rounds,
      (∀ trial, some trial ∈ round.1 → trial.2 = primeGood trial.1) ∧
      (∀ trial, some trial ∈ round.2 → trial.2 = primeGood trial.1))
    (hFound : sourceKeyFromObserved rounds = .found pair) :
    pair.1 ∈ primeCores ∧ pair.2 ∈ primeCores ∧
      pair.1 ≠ pair.2 ∧
      2^2048 ≤ 2 * (candidate pair.1 * candidate pair.2) := by
  change scanAbortable pairGood
    (rounds.map (fun round => observedPairTrial round.1 round.2)) =
      .found pair at hFound
  have hMember := scan_found_member pairGood
    (rounds.map (fun round => observedPairTrial round.1 round.2)) pair hFound
  obtain ⟨round, hRound, hPair⟩ := List.mem_map.mp hMember
  have hMR := hNoMisclassification round hRound
  have hPrime := observedPairTrial_primes round.1 round.2 pair
    hMR.1 hMR.2 hPair
  have hGood := scan_found_good pairGood
    (rounds.map (fun round => observedPairTrial round.1 round.2)) pair hFound
  have hValid : pair.1 ≠ pair.2 ∧
      2^2048 ≤ 2 * (candidate pair.1 * candidate pair.2) := by
    simpa only [pairGood, decide_eq_true_eq] using hGood
  exact ⟨hPrime.1, hPrime.2, hValid.1, hValid.2⟩

/-- The two returned prime factors also make the e=3 inverse in
`from_primes` well defined: its totient is coprime to the public exponent. -/
theorem sourceKeyFromObserved_found_totient_coprime
    (rounds : List KeyRound) (pair : Core × Core)
    (hNoMisclassification : ∀ round ∈ rounds,
      (∀ trial, some trial ∈ round.1 → trial.2 = primeGood trial.1) ∧
      (∀ trial, some trial ∈ round.2 → trial.2 = primeGood trial.1))
    (hFound : sourceKeyFromObserved rounds = .found pair) :
    Nat.gcd ((candidate pair.1 - 1) * (candidate pair.2 - 1)) 3 = 1 := by
  have hPrime := sourceKeyFromObserved_found_sound rounds pair
    hNoMisclassification hFound
  have hModP := (Finset.mem_filter.mp hPrime.1).2.2
  have hModQ := (Finset.mem_filter.mp hPrime.2.1).2.2
  have hCoprimeP := e3_coprime_of_mod_three_two (candidate pair.1) hModP
  have hCoprimeQ := e3_coprime_of_mod_three_two (candidate pair.2) hModQ
  exact (Nat.coprime_mul_iff_left).mpr ⟨hCoprimeP, hCoprimeQ⟩

theorem sourceKeyFromObserved_found_modulus_width
    (rounds : List KeyRound) (pair : Core × Core)
    (hNoMisclassification : ∀ round ∈ rounds,
      (∀ trial, some trial ∈ round.1 → trial.2 = primeGood trial.1) ∧
      (∀ trial, some trial ∈ round.2 → trial.2 = primeGood trial.1))
    (hFound : sourceKeyFromObserved rounds = .found pair) :
    2^2047 ≤ candidate pair.1 * candidate pair.2 ∧
      candidate pair.1 * candidate pair.2 < 2^2048 := by
  have hSound := sourceKeyFromObserved_found_sound rounds pair
    hNoMisclassification hFound
  have hp := (candidate_in_range pair.1).2
  have hq := (candidate_in_range pair.2).2
  have hqPositive : 0 < candidate pair.2 := by
    have hLower := (candidate_in_range pair.2).1
    omega
  have hUpper : candidate pair.1 * candidate pair.2 <
      2^1024 * 2^1024 :=
    (Nat.mul_lt_mul_of_pos_right hp hqPositive).trans
      (Nat.mul_lt_mul_of_pos_left hq (by positivity))
  have hPower : 2^1024 * 2^1024 = 2^2048 := by decide
  have hHalf : 2^2048 = 2 * 2^2047 := by decide
  constructor
  · omega
  · simpa only [hPower] using hUpper

/-- Under the explicit no-misclassification and successful-search premises,
the actual source-shaped fresh key decrypts *every* integer below its
modulus, including nonunits. The private exponent is the repository's
proved extended-Euclidean inverse, matching the manual Python/C# route. -/
theorem sourceKeyFromObserved_roundtrip
    (rounds : List KeyRound) (pair : Core × Core) (message : Nat)
    (hNoMisclassification : ∀ round ∈ rounds,
      (∀ trial, some trial ∈ round.1 → trial.2 = primeGood trial.1) ∧
      (∀ trial, some trial ∈ round.2 → trial.2 = primeGood trial.1))
    (hFound : sourceKeyFromObserved rounds = .found pair)
    (hInside : message < candidate pair.1 * candidate pair.2) :
    Cryptopals.ModularArithmetic.powMod
      (Cryptopals.ModularArithmetic.powMod message 3
        (candidate pair.1 * candidate pair.2))
      (Cryptopals.RSA.inverse 3
        ((candidate pair.1 - 1) * (candidate pair.2 - 1))).toNat
      (candidate pair.1 * candidate pair.2) = message := by
  have hSound := sourceKeyFromObserved_found_sound rounds pair
    hNoMisclassification hFound
  have hp := (Finset.mem_filter.mp hSound.1).2.1
  have hq := (Finset.mem_filter.mp hSound.2.1).2.1
  have hDistinct : candidate pair.1 ≠ candidate pair.2 :=
    candidate_injective.ne hSound.2.2.1
  have hCoprime := sourceKeyFromObserved_found_totient_coprime
    rounds pair hNoMisclassification hFound
  apply Cryptopals.RSA.computed_rsa_roundtrip
    (candidate pair.1) (candidate pair.2) 3 message
    hp hq hDistinct hInside
  simpa only [Nat.gcd_comm] using hCoprime

/-- A source key-generation abort witnesses a prime-search failure in some
round. Unvisited preallocated rounds may also contain faults; counting all
of them gives a conservative union bound. -/
theorem sourceKeyFromObserved_abort_implies_prime_failure
    (rounds : List KeyRound)
    (hAbort : sourceKeyFromObserved rounds = .abort) :
    ∃ round ∈ rounds, observedPairTrial round.1 round.2 = none := by
  change scanAbortable pairGood
    (rounds.map (fun round => observedPairTrial round.1 round.2)) =
      .abort at hAbort
  have hFault := scan_abort_implies_fault pairGood
    (rounds.map (fun round => observedPairTrial round.1 round.2)) hAbort
  exact List.mem_map.mp hFault

theorem sourceKeyFromObserved_exhausted_iff
    (rounds : List KeyRound) :
    sourceKeyFromObserved rounds = .exhausted ↔
      ∀ round ∈ rounds, ∃ pair,
        observedPairTrial round.1 round.2 = some pair ∧
        pairGood pair = false := by
  change scanAbortable pairGood
    (rounds.map (fun round => observedPairTrial round.1 round.2)) =
      .exhausted ↔ _
  rw [scan_exhausted_iff]
  constructor
  · intro h round hRound
    exact h (observedPairTrial round.1 round.2)
      (List.mem_map.mpr ⟨round, hRound, rfl⟩)
  · intro h trial hTrial
    obtain ⟨round, hRound, rfl⟩ := List.mem_map.mp hTrial
    exact h round hRound

theorem sourceKeySearch_clean (rounds : List (Core × Core)) :
    sourceKeySearch (rounds.map some) =
      resultOfFirstGood (firstGood pairGood rounds) :=
  scan_clean pairGood rounds

theorem sourceKeySearch_found_valid (rounds : List (Option (Core × Core)))
    (pair : Core × Core) (h : sourceKeySearch rounds = .found pair) :
    pair.1 ≠ pair.2 ∧
      2^2048 ≤ 2 * (candidate pair.1 * candidate pair.2) := by
  have hGood := scan_found_good pairGood rounds pair h
  simpa [pairGood] using hGood

/-- Every distinct upper-quarter/upper-third pair belongs to the host's
actual distinct/full-width acceptance condition. The symmetric orientation
follows from `pairGood_swap`. -/
theorem upper_band_pairGood (first second : Core)
    (hFirst : first ∈ upperQuarter) (hSecond : second ∈ upperThird)
    (hDistinct : first ≠ second) : pairGood (first, second) = true := by
  have hSound := (band_pair_properties first second hFirst hSecond hDistinct).2.2
  simpa [pairGood] using hSound

theorem pairGood_swap (first second : Core) :
    pairGood (first, second) = pairGood (second, first) := by
  simp only [pairGood, ne_comm, Nat.mul_comm]

/-- Generic finite-set bridge avoids expanding the enormous source
prime-core set while proving that every rectangle member is accepted. -/
theorem rectangle_pairGood (A B : Finset Core)
    (hA : A ⊆ upperQuarter) (hB : B ⊆ upperThird)
    (pair : Core × Core) (hPair : pair ∈ acceptedRectangle A B) :
    pairGood pair = true := by
  rcases acceptedRectangle_members A B pair hPair with
    ⟨hFirst, hSecond, hDistinct⟩ |
    ⟨hSecond, hNotFirst, hFirst⟩
  · exact upper_band_pairGood pair.1 pair.2
      (hA hFirst) (hB hSecond) hDistinct
  · have hDistinct : pair.2 ≠ pair.1 := by
      intro equality
      exact hNotFirst (by simpa [equality] using hFirst)
    have hSwap := upper_band_pairGood pair.2 pair.1
      (hA hFirst) (hB hSecond) hDistinct
    simpa only [pairGood_swap] using hSwap

end Cryptopals.Rsa39SourceLoops
