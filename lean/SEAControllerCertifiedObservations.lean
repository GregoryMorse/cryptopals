import SEAControllerExactCompletion

set_option autoImplicit false

/-! The default independent Schoof cross-check for every SEA
observation. A candidate set is retained only if it contains the exact
Schoof residue; otherwise the observation is replaced by that singleton.
The unchecked fast SEA route remains available, while this route needs no eta
soundness premise for observation retention. -/
namespace Cryptopals.SEAControllerCertifiedObservations

open SEAControllerFallback SchoofTraceCRT
open SEAControllerExactCompletion SchoofSourceCRT

def canonicalCandidates (o : Observation) : List Int :=
  (o.candidates.map (fun c => c % o.ell)).eraseDups

def certify (schoof : Int → Int) (o : Observation) : Observation :=
  if schoof o.ell % o.ell ∈ canonicalCandidates o then
    { o with candidates := canonicalCandidates o }
  else { o with candidates := [schoof o.ell] }

def certifyAll (schoof : Int → Int) (observations : List Observation) :
    List Observation := observations.map (certify schoof)

theorem certify_ell (schoof : Int → Int) (o : Observation) :
    (certify schoof o).ell = o.ell := by
  unfold certify
  split <;> rfl

theorem certify_retains (actual : Int) (schoof : Int → Int)
    (o : Observation)
    (exact : actual % o.ell = schoof o.ell % o.ell) :
    Retains actual (certify schoof o) := by
  unfold certify
  split
  · rename_i kept
    refine ⟨?_, ?_⟩
    · exact List.ne_nil_of_mem kept
    · apply List.mem_map.mpr
      refine ⟨schoof o.ell % o.ell, kept, ?_⟩
      simpa using exact.symm
  · simp [Retains, exact]

/-- The literal host finish guard tests raw canonical membership, rather
than membership only after another modulus operation. The manual Schoof
backend returns a canonical residue, so the guard also succeeds. -/
theorem certify_contains_actual (actual : Int) (schoof : Int → Int)
    (o : Observation) (exact : actual % o.ell = schoof o.ell) :
    actual % o.ell ∈ (certify schoof o).candidates := by
  have canonical : schoof o.ell % o.ell = schoof o.ell := by
    rw [← exact]
    simp
  unfold certify
  split
  · rename_i kept
    simpa only [exact, canonical] using kept
  · simp only [exact, List.mem_singleton]

theorem refined_contains_actual (actual : Int) (schoof : Int → Int)
    (o : Observation) (exact : actual % o.ell = schoof o.ell) :
    actual % o.ell ∈ (refine schoof (certify schoof o)).candidates := by
  by_cases multiple : 1 < (certify schoof o).candidates.length
  · simp [refine, multiple, certify_ell, exact]
  · simpa [refine, multiple] using certify_contains_actual actual schoof o exact

theorem refined_certify_ell (schoof : Int → Int) (o : Observation) :
    (refine schoof (certify schoof o)).ell = o.ell := by
  by_cases multiple : 1 < (certify schoof o).candidates.length
  · simp [refine, multiple, certify_ell]
  · simp [refine, multiple, certify_ell]

theorem certified_refined_finish_guard (actual : Int) (schoof : Int → Int)
    (observations : List Observation)
    (exact : ∀ o ∈ observations, actual % o.ell = schoof o.ell) :
    ∀ o ∈ refineAll schoof (certifyAll schoof observations),
      actual % o.ell ∈ o.candidates := by
  intro o member
  obtain ⟨checked, checkedMember, rfl⟩ := List.mem_map.mp member
  obtain ⟨original, originalMember, rfl⟩ := List.mem_map.mp checkedMember
  rw [refined_certify_ell]
  exact refined_contains_actual actual schoof original
    (exact original originalMember)

theorem certifyAll_retains (actual : Int) (schoof : Int → Int)
    (observations : List Observation)
    (exact : ∀ o ∈ observations,
      actual % o.ell = schoof o.ell % o.ell) :
    ∀ o ∈ certifyAll schoof observations, Retains actual o := by
  intro o member
  obtain ⟨original, originalMember, rfl⟩ := List.mem_map.mp member
  exact certify_retains actual schoof original
    (exact original originalMember)

theorem certifyAll_preserves_auxiliaries (schoof : Int → Int)
    (observations : List Observation) :
    (certifyAll schoof observations).map Observation.ell =
      observations.map Observation.ell := by
  simp only [certifyAll, List.map_map]
  apply List.map_congr_left
  intro o _
  exact certify_ell schoof o

theorem complete_certified_fallback_recovers_actual
    (actual : Int) (schoof : Int → Int)
    (inverse : Int → Int → Int)
    (observations : List Observation) (bound : Nat)
    (exact : ∀ o ∈ observations,
      actual % o.ell = schoof o.ell % o.ell)
    (ready : ArithmeticReady inverse
      (refineAll schoof (certifyAll schoof observations)) (0, 1))
    (wide : 2 * bound <
      (accumulate
        (instructions inverse
          (refineAll schoof (certifyAll schoof observations)) (0, 1))
        (0, 1)).2.toNat)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound) :
    centeredTrace
      (accumulate
        (instructions inverse
          (refineAll schoof (certifyAll schoof observations)) (0, 1))
        (0, 1)).1.toNat
      (accumulate
        (instructions inverse
          (refineAll schoof (certifyAll schoof observations)) (0, 1))
        (0, 1)).2.toNat bound = actual := by
  apply complete_fallback_recovers_actual actual schoof inverse
    (certifyAll schoof observations) bound
  · apply certifyAll_retains actual schoof observations
    exact exact
  · intro o member
    obtain ⟨original, originalMember, rfl⟩ := List.mem_map.mp member
    simpa [certify_ell] using exact original originalMember
  · exact ready
  · exact wide
  · exact lower
  · exact upper

/-- On the bounded selected prime prefix, the independent Schoof check
eliminates the separate SEA observation-soundness premise. The verified
manual CRT and auxiliary-prime selector then recover the bounded trace. -/
theorem selected_prefix_certified_recovers_actual
    (actual : Int) (schoof : Int → Int) (field bound : Nat)
    (observations : List Observation) (selectedPrimes : List Nat) (final : Nat)
    (selected : SchoofPrimeSearch.selectPrefix field bound
      (Nat.size (2 * bound)) 2 1 = some (selectedPrimes, final))
    (samePrefix : observations.map (fun o => o.ell.toNat) = selectedPrimes)
    (positive : ∀ o ∈ observations, 0 < o.ell)
    (exact : ∀ o ∈ observations,
      actual % o.ell = schoof o.ell % o.ell)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound)
    (accepted : actual.natAbs ≤ bound) :
    recover (sourceResidues schoof (certifyAll schoof observations))
      bound bound = some actual := by
  have preserved := certifyAll_preserves_auxiliaries schoof observations
  have sameCertified :
      (certifyAll schoof observations).map (fun o => o.ell.toNat) =
        selectedPrimes := by
    have cast := congrArg (List.map Int.toNat) preserved
    simpa [List.map_map, Function.comp_def, samePrefix] using cast
  apply selected_prefix_fallback_recovers_actual actual schoof field bound
    (certifyAll schoof observations) selectedPrimes final selected
    sameCertified
  · intro o member
    obtain ⟨original, originalMember, rfl⟩ := List.mem_map.mp member
    simpa [certify_ell] using positive original originalMember
  · exact certifyAll_retains actual schoof observations
      exact
  · intro o member
    obtain ⟨original, originalMember, rfl⟩ := List.mem_map.mp member
    simpa [certify_ell] using exact original originalMember
  · exact lower
  · exact upper
  · exact accepted

end Cryptopals.SEAControllerCertifiedObservations
