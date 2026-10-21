import Solution8_66

/-! A finite-search bridge for the deterministic Challenge 66 fault oracle. -/
namespace Cryptopals.FaultOracle

variable {G : Type}

/-- Search candidate points in order. `target` is the branch whose *next*
doubling would fault; a successful full oracle call excludes that branch. -/
def scan (target : G → Option Bool) (observe : G → Bool) :
    List G → Option Bool
  | [] => none
  | point :: rest =>
      match target point with
      | none => scan target observe rest
      | some bit =>
          if observe point then some (!bit) else scan target observe rest

theorem scan_sound (target : G → Option Bool) (observe : G → Bool)
    (actual : Bool) (points : List G)
    (valid : ∀ point bit, target point = some bit →
      observe point = true → actual = !bit) :
    ∀ recovered, scan target observe points = some recovered →
      recovered = actual := by
  induction points with
  | nil => simp [scan]
  | cons point rest ih =>
      intro recovered result
      cases h : target point with
      | none =>
          simp only [scan, h] at result
          exact ih recovered result
      | some bit =>
          cases clear : observe point with
          | false =>
              simp only [scan, h, clear, Bool.false_eq_true, ↓reduceIte] at result
              exact ih recovered result
          | true =>
              simp only [scan, h, clear, ↓reduceIte] at result
              cases result
              exact (valid point bit h clear).symm

theorem scan_complete (target : G → Option Bool) (observe : G → Bool)
    (points : List G)
    (witness : ∃ point ∈ points, ∃ bit,
      target point = some bit ∧ observe point = true) :
    (scan target observe points).isSome := by
  induction points with
  | nil => simp at witness
  | cons point rest ih =>
      rcases witness with ⟨found, membership, bit, aimed, clear⟩
      simp only [List.mem_cons] at membership
      rcases membership with same | later
      · subst found
        simp [scan, aimed, clear]
      · cases h : target point with
        | none =>
            simp only [scan, h]
            exact ih ⟨found, later, bit, aimed, clear⟩
        | some candidate =>
            cases seen : observe point with
            | false =>
                simp only [scan, h, seen, Bool.false_eq_true, ↓reduceIte]
                exact ih ⟨found, later, bit, aimed, clear⟩
            | true => simp [scan, h, seen]

variable [AddCommGroup G]

/-- The soundness premise follows from the executable group oracle, not from
an assumed random-fault distribution. A receipt supplies finite witnesses. -/
theorem scan_recovers_after_prefix
    (fault : G → G → Bool) (known : List Bool)
    (actual next : Bool) (later : List Bool)
    (target : G → Option Bool) (points : List G)
    (targeted_faults : ∀ point bit, target point = some bit →
      fault (advance point (afterPrefix point point known) bit)
        (advance point (afterPrefix point point known) bit) = true)
    (witness : ∃ point ∈ points, ∃ bit, target point = some bit ∧
      oracle fault point point (known ++ actual :: next :: later) = true) :
    scan target
      (fun point => oracle fault point point
        (known ++ actual :: next :: later)) points = some actual := by
  let observe := fun point => oracle fault point point
    (known ++ actual :: next :: later)
  have complete := scan_complete target observe points witness
  obtain ⟨recovered, result⟩ := Option.isSome_iff_exists.mp complete
  have sound := scan_sound target observe actual points (by
    intro point bit aimed clear
    exact no_fault_recovers_bit_after_prefix fault point known
      actual bit next later (targeted_faults point bit aimed) clear)
  have equal : recovered = actual := sound recovered result
  subst recovered
  simpa [observe] using result

/-- The x values and targeted branches in the checked host receipt. The
cryptographic predicate behind each target remains a host-verified premise. -/
def officialX : List Nat :=
  [17, 72, 214, 294, 514, 673, 699, 771, 1052, 1079,
   1349, 1641, 1739, 2372, 2987, 3216, 4185, 4199, 4559, 4714,
   4879, 5037, 5541, 5646, 5761, 5773, 6144, 6611, 6996, 7134]

def officialTargets : List Bool :=
  [false, true, false, true, true, false, false, false, true, false,
   true, true, false, true, false, false, true, false, false, true,
   false, false, false, false, true, true, false, false, false, true]

theorem official_receipt_shape :
    officialX.length = officialTargets.length ∧
    officialX.length = 30 ∧
    officialX.Pairwise (· < ·) ∧
    officialX.all (· ≤ 2 ^ 20) = true := by decide

/-- Algebraic reconstruction of the 32-bit fixture from the targeted branch
sequence and the final public-key bit. The SHA/curve target checks are in the
independent receipt verifier rather than this kernel computation. -/
theorem official_recovered_scalar :
    2 * coefficient 1 (officialTargets.map fun bit => !bit) + 1 =
      0xD3A5B79D := by decide

end Cryptopals.FaultOracle
