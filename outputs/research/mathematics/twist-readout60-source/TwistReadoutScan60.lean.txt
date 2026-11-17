import TwistUnsignedOracle
import SignedCrtRepresentatives

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistReadoutScan60

variable {Tag : Type} [DecidableEq Tag]

/-- The public candidate-tag function and observed tag are the only inputs.
The program never receives the secret or its unsigned residue. -/
def scanFrom (guessTag : Nat → Tag) (observed : Tag) : Nat → Nat → Option Nat × Nat
  | 0, _ => (none, 0)
  | fuel + 1, start =>
      if guessTag start = observed then (some start, 1)
      else
        let later := scanFrom guessTag observed fuel (start + 1)
        (later.1, later.2 + 1)

theorem scan_work (guessTag : Nat → Tag) (observed : Tag) (fuel start : Nat) :
    (scanFrom guessTag observed fuel start).2 ≤ fuel := by
  induction fuel generalizing start with
  | zero => exact Nat.zero_le _
  | succ fuel ih =>
      simp only [scanFrom]
      split
      · simp
      · exact Nat.add_le_add_right (ih _) 1

theorem scan_hit (guessTag : Nat → Tag) (observed : Tag) (fuel start target : Nat)
    (afterStart : start ≤ target) (beforeEnd : target < start + fuel)
    (hit : guessTag target = observed)
    (earlier : ∀ guess, start ≤ guess → guess < target → guessTag guess ≠ observed) :
    (scanFrom guessTag observed fuel start).1 = some target := by
  induction fuel generalizing start with
  | zero => omega
  | succ fuel ih =>
      by_cases matched : guessTag start = observed
      · have same : start = target := by
          by_contra different
          exact earlier start (le_refl _) (by omega) matched
        subst start
        simp only [scanFrom, hit, ↓reduceIte]
      · have later : start + 1 ≤ target := by
          by_contra notLater
          have same : start = target := by omega
          exact matched (by simpa only [same] using hit)
        have tail := ih (start + 1) later (by omega)
          (fun guess above before => earlier guess (by omega) before)
        simpa only [scanFrom, matched, ↓reduceIte] using tail

def halfBudget (order : Nat) : Nat := order / 2 + 1

def collect (guessTag : Nat → Nat → Tag) (observed : Nat → Tag) :
    List Nat → Option (List SubgroupCrt57.Congruence) × Nat
  | [] => (some [], 0)
  | order :: rest =>
      let first := scanFrom (guessTag order) (observed order) (halfBudget order) 0
      match first.1 with
      | none => (none, first.2)
      | some residue =>
          let later := collect guessTag observed rest
          (later.1.map (fun inputs => ((residue : Int), order) :: inputs), first.2 + later.2)

theorem collection_work (guessTag : Nat → Nat → Tag) (observed : Nat → Tag) (orders : List Nat) :
    (collect guessTag observed orders).2 ≤ (orders.map halfBudget).sum := by
  induction orders with
  | nil => exact Nat.zero_le _
  | cons order rest ih =>
      have first := scan_work (guessTag order) (observed order) (halfBudget order) 0
      simp only [collect]
      split <;> simp only [List.map_cons, List.sum_cons] <;> omega

theorem collected_length (guessTag : Nat → Nat → Tag) (observed : Nat → Tag)
    (orders : List Nat) (inputs : List SubgroupCrt57.Congruence)
    (returned : (collect guessTag observed orders).1 = some inputs) : inputs.length = orders.length := by
  induction orders generalizing inputs with
  | nil =>
      have same : [] = inputs := by simpa only [collect, Option.some.injEq] using returned
      subst inputs
      rfl
  | cons order rest ih =>
      cases first : (scanFrom (guessTag order) (observed order) (halfBudget order) 0).1 with
      | none => simp only [collect, first] at returned; cases returned
      | some residue =>
          cases later : (collect guessTag observed rest).1 with
          | none => simp only [collect, first, later, Option.map_none] at returned; cases returned
          | some tail =>
              have same : ((residue : Int), order) :: tail = inputs := by
                simpa only [collect, first, later, Option.map_some, Option.some.injEq] using returned
              subst inputs
              simp only [List.length_cons, ih tail later]

/-- The supplied residues occur only in this theorem, never in `collect`. -/
theorem collection_from_scans (guessTag : Nat → Nat → Tag) (observed : Nat → Tag)
    (orders : List Nat) (residue : Nat → Nat)
    (scans : ∀ order ∈ orders,
      (scanFrom (guessTag order) (observed order) (halfBudget order) 0).1 = some (residue order)) :
    (collect guessTag observed orders).1 = some (orders.map fun order => ((residue order : Int), order)) := by
  induction orders with
  | nil => rfl
  | cons order rest ih =>
      have first := scans order (by simp)
      have later := ih (fun value member => scans value (by simp [member]))
      simp only [collect, first, later, Option.map_some, List.map_cons]

theorem group_scan_unsigned {G : Type} [AddCommGroup G] (base : G) (order secret : Nat)
    (tag : G → Tag) (observed : Tag) (positive : 0 < order) (exactOrder : addOrderOf base = order)
    (tagNeg : ∀ point, tag (-point) = tag point) (honest : observed = tag (secret • base))
    (separated : ∀ guess < halfBudget order, guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
      tag (guess • base) ≠ observed) :
    (scanFrom (fun guess => tag (guess • base)) observed (halfBudget order) 0).1 =
      some (TwistUnsignedOracle.unsignedResidue order secret) := by
  have within := TwistUnsignedOracle.unsigned_within_half order secret positive
  apply scan_hit _ _ _ _ _ (Nat.zero_le _) (by simpa only [Nat.zero_add, halfBudget] using within)
  · exact (TwistUnsignedOracle.unsigned_tag_matches base order secret tag positive exactOrder tagNeg).trans honest.symm
  · intro guess _ before
    exact separated guess (by change guess < order / 2 + 1; omega) (by omega)

def unsignedRecords (secret : Nat) (orders : List Nat) : List SubgroupCrt57.Congruence :=
  orders.map fun order => ((TwistUnsignedOracle.unsignedResidue order secret : Int), order)

theorem records_positive (secret : Nat) (orders : List Nat) (positive : ∀ order ∈ orders, 0 < order) :
    GeneralizedCrtCorrectness.PositiveModuli (unsignedRecords secret orders) := by
  intro input member
  obtain ⟨order, present, rfl⟩ := List.mem_map.mp member
  exact positive order present

theorem records_period (secret : Nat) (orders : List Nat) :
    SubgroupCrt57.periodFrom (unsignedRecords secret orders) 1 = orders.foldl Nat.lcm 1 :=
  SubgroupCrt57.period_of_mapped_records orders (fun order => (TwistUnsignedOracle.unsignedResidue order secret : Int)) 1

theorem records_signed (secret : Nat) (orders : List Nat) (positive : ∀ order ∈ orders, 0 < order) :
    SignedCongruenceEnumeration.SignedSatisfies (secret : Int) (unsignedRecords secret orders) := by
  intro input member
  obtain ⟨order, present, rfl⟩ := List.mem_map.mp member
  have within := Nat.mod_lt secret (positive order present)
  have reduction : (secret : Int) ≡ (secret % order : Nat) [ZMOD (order : Int)] := by
    simpa only [Int.natCast_mod] using (Int.mod_modEq (secret : Int) (order : Int)).symm
  by_cases lower : secret % order ≤ order - secret % order
  · exact Or.inl (by simpa only [TwistUnsignedOracle.unsignedResidue, min_eq_left lower] using reduction)
  · have smaller : order - secret % order ≤ secret % order := by omega
    have complement : -(↑(order - secret % order) : Int) = (secret % order : Nat) - (order : Int) := by omega
    have factorZero : (order : Int) ≡ 0 [ZMOD (order : Int)] := by simp [Int.ModEq]
    have shifted : (secret % order : Nat) ≡ (secret % order : Nat) - (order : Int) [ZMOD (order : Int)] := by
      simpa only [sub_zero] using ((Int.ModEq.refl ((secret % order : Nat) : Int)).sub factorZero).symm
    exact Or.inr (by simpa only [TwistUnsignedOracle.unsignedResidue, min_eq_right smaller, complement] using reduction.trans shifted)

theorem raw_representatives_complete (secret : Nat) (orders : List Nat) (nonempty : orders ≠ [])
    (positive : ∀ order ∈ orders, 0 < order) :
    secret % orders.foldl Nat.lcm 1 ∈ SignedCrtRepresentatives.rawRepresentatives (unsignedRecords secret orders) := by
  have present := (SignedCrtRepresentatives.raw_exact (unsignedRecords secret orders) secret
    (by simpa [unsignedRecords] using nonempty) (records_positive secret orders positive)).mpr
      (records_signed secret orders positive)
  simpa only [records_period] using present

theorem actual_branch_budget (guessTag : Nat → Nat → Tag) (observed : Nat → Tag)
    (orders : List Nat) (inputs : List SubgroupCrt57.Congruence)
    (returned : (collect guessTag observed orders).1 = some inputs) :
    (SignedCrtRepresentatives.rawRepresentatives inputs).length ≤ 2 ^ orders.length := by
  simpa only [collected_length guessTag observed orders inputs returned] using
    SignedCrtRepresentatives.raw_count_le inputs

end Cryptopals.TwistReadoutScan60
