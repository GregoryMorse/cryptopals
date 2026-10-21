import SchoofTraceCRT

set_option autoImplicit false

/-! The deterministic completion branch shared by the Python and C# SEA
controllers.  A multivalued Atkin observation is replaced by an exact Schoof
residue; a singleton observation is retained.  The final CRT loop uses the
same state update as the hosts. -/
namespace Cryptopals.SEAControllerFallback

open SchoofTraceCRT

structure Observation where
  ell : Int
  candidates : List Int

/-- The source controllers refine exactly the observations with more than one
candidate.  Empty lists are excluded by the `Retains` precondition below. -/
def refine (schoof : Int → Int) (o : Observation) : Observation :=
  if 1 < o.candidates.length then
    { o with candidates := [schoof o.ell] }
  else o

def refineAll (schoof : Int → Int) (observations : List Observation) :
    List Observation := observations.map (refine schoof)

/-- Every accepted observation must retain the true residue. -/
def Retains (actual : Int) (o : Observation) : Prop :=
  o.candidates ≠ [] ∧
    actual % o.ell ∈ o.candidates.map (fun candidate => candidate % o.ell)

def chosen (o : Observation) : Int := o.candidates.head?.getD 0

theorem refined_singleton_correct (actual : Int) (schoof : Int → Int)
    (o : Observation) (retains : Retains actual o)
    (exact : actual % o.ell = schoof o.ell % o.ell) :
    ∃ residue, (refine schoof o).candidates = [residue] ∧
      actual % o.ell = residue % o.ell := by
  by_cases multiple : 1 < o.candidates.length
  · exact ⟨schoof o.ell, by simp [refine, multiple], exact⟩
  · have positive : 0 < o.candidates.length :=
      List.length_pos_iff.mpr retains.1
    have one : o.candidates.length = 1 := by omega
    obtain ⟨residue, singleton⟩ := List.length_eq_one_iff.mp one
    have member : actual % o.ell = residue % o.ell := by
      simpa [Retains, singleton] using retains.2
    exact ⟨residue, by simp [refine, singleton], member⟩

theorem chosen_refined_correct (actual : Int) (schoof : Int → Int)
    (o : Observation) (retains : Retains actual o)
    (exact : actual % o.ell = schoof o.ell % o.ell) :
    actual % o.ell = chosen (refine schoof o) % o.ell := by
  obtain ⟨residue, singleton, correct⟩ :=
    refined_singleton_correct actual schoof o retains exact
  simpa [chosen, singleton] using correct

/-- After the finite refinement loop, every accepted observation has exactly
one residue.  The controllers can therefore take their singleton-only CRT
branch on the final call to `resolve`. -/
theorem refineAll_singletons (actual : Int) (schoof : Int → Int)
    (observations : List Observation)
    (retains : ∀ o ∈ observations, Retains actual o)
    (exact : ∀ o ∈ observations,
      actual % o.ell = schoof o.ell % o.ell) :
    ∀ o ∈ refineAll schoof observations, o.candidates.length = 1 := by
  intro refined member
  obtain ⟨original, originalMember, equal⟩ := List.mem_map.mp member
  subst refined
  obtain ⟨residue, singleton, _⟩ := refined_singleton_correct
    actual schoof original (retains original originalMember)
      (exact original originalMember)
  simp [singleton]

theorem refineAll_preserves_auxiliaries (schoof : Int → Int)
    (observations : List Observation) :
    (refineAll schoof observations).map Observation.ell =
      observations.map Observation.ell := by
  simp only [refineAll, List.map_map]
  apply List.map_congr_left
  intro o _
  dsimp
  by_cases h : 1 < o.candidates.length <;> simp [refine, h]

/-- The arithmetic facts checked by auxiliary-prime selection and modular
inversion.  This deliberately does not assume residue correctness. -/
def ArithmeticReady (inverse : Int → Int → Int) :
    List Observation → Int × Int → Prop
  | [], _ => True
  | o :: rest, (trace, modulus) =>
      0 < o.ell ∧
      modulus.natAbs.Coprime o.ell.natAbs ∧
      modulus * inverse modulus o.ell ≡ 1 [ZMOD o.ell] ∧
      ArithmeticReady inverse rest
        (crtStep trace modulus o.ell (chosen o) (inverse modulus o.ell),
          modulus * o.ell)

/-- Build the exact ordered CRT instruction stream from the observations.
The inverse is evaluated at the current accumulated modulus. -/
def instructions (inverse : Int → Int → Int) :
    List Observation → Int × Int → List TraceInstruction
  | [], _ => []
  | o :: rest, (trace, modulus) =>
      { ell := o.ell, residue := chosen o,
        inverse := inverse modulus o.ell } ::
        instructions inverse rest
          (crtStep trace modulus o.ell (chosen o) (inverse modulus o.ell),
            modulus * o.ell)

theorem refined_instructions_valid (actual : Int)
    (schoof : Int → Int) (inverse : Int → Int → Int)
    (observations : List Observation)
    (retains : ∀ o ∈ observations, Retains actual o)
    (exact : ∀ o ∈ observations,
      actual % o.ell = schoof o.ell % o.ell)
    (ready : ArithmeticReady inverse (refineAll schoof observations) (0, 1)) :
    ValidInstructions actual
      (instructions inverse (refineAll schoof observations) (0, 1)) (0, 1) := by
  have validFrom (remaining : List Observation) (state : Int × Int)
      (kept : ∀ o ∈ remaining, Retains actual o)
      (schoofExact : ∀ o ∈ remaining,
        actual % o.ell = schoof o.ell % o.ell)
      (arithmetic : ArithmeticReady inverse
        (refineAll schoof remaining) state) :
      ValidInstructions actual
        (instructions inverse (refineAll schoof remaining) state) state := by
    induction remaining generalizing state with
    | nil => trivial
    | cons o rest ih =>
        rcases state with ⟨trace, modulus⟩
        rcases arithmetic with ⟨positive, coprime, inverseCorrect, tailReady⟩
        have residueCorrect := chosen_refined_correct actual schoof o
          (kept o (by simp)) (schoofExact o (by simp))
        have residueCorrect' :
            actual % (refine schoof o).ell =
              chosen (refine schoof o) % (refine schoof o).ell := by
          have ellEq : (refine schoof o).ell = o.ell := by
            by_cases h : 1 < o.candidates.length <;> simp [refine, h]
          simpa only [ellEq] using residueCorrect
        simp only [refineAll, List.map_cons, instructions,
          ValidInstructions]
        exact ⟨positive, coprime, residueCorrect', inverseCorrect,
          ih _ (fun item member => kept item (by simp [member]))
            (fun item member => schoofExact item (by simp [member]))
            tailReady⟩
  exact validFrom observations (0, 1) retains exact ready

/-- The host fallback cannot exhaust the selected prefix without obtaining
the actual trace, provided its exact Schoof calls return correct residues,
the auxiliary-prime arithmetic is valid, and the product exceeds the Hasse
width.  All ambiguous observations are resolved before this endpoint. -/
theorem complete_fallback_recovers_actual (actual : Int)
    (schoof : Int → Int) (inverse : Int → Int → Int)
    (observations : List Observation) (bound : Nat)
    (retains : ∀ o ∈ observations, Retains actual o)
    (exact : ∀ o ∈ observations,
      actual % o.ell = schoof o.ell % o.ell)
    (ready : ArithmeticReady inverse (refineAll schoof observations) (0, 1))
    (wide : 2 * bound <
      (accumulate
        (instructions inverse (refineAll schoof observations) (0, 1))
        (0, 1)).2.toNat)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound) :
    centeredTrace
      (accumulate
        (instructions inverse (refineAll schoof observations) (0, 1))
        (0, 1)).1.toNat
      (accumulate
        (instructions inverse (refineAll schoof observations) (0, 1))
        (0, 1)).2.toNat bound = actual := by
  exact accumulated_trace_recovers_actual actual _ bound
    (refined_instructions_valid actual schoof inverse observations
      retains exact ready) wide lower upper

end Cryptopals.SEAControllerFallback
